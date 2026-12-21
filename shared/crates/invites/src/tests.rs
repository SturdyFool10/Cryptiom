use super::*;
use shared_core::{IssuerId, SubjectId};

fn make() -> (SigningKey, Invite, InviteSecret) {
    let device = SigningKey::generate().unwrap();
    let (invite, secret) = Invite::create(
        &device,
        NewInvite {
            guild_id: GuildId::new_v7(),
            issuer: AccountRef::new(IssuerId::random(), SubjectId::random()),
            roles: vec![[7; 16]],
            max_uses: 3,
            expires_at: UtcMicros::from_unix_micros(1_000),
            requires_approval: false,
            server_installation: InstallationId::from_installation_key(b"srv"),
            address: "chat.example.org:7443".into(),
        },
    )
    .unwrap();
    (device, invite, secret)
}

#[test]
fn sign_encode_verify() {
    let (device, invite, _) = make();
    let back = Invite::decode(&invite.encode()).unwrap();
    assert_eq!(back, invite);
    assert!(back.verify_signature(&device.verifying_key()).is_ok());
    assert!(back.verify_signature(&SigningKey::generate().unwrap().verifying_key()).is_err());
    let mut forged = back;
    forged.max_uses = 0;
    assert!(forged.verify_signature(&device.verifying_key()).is_err(), "cannot lift max_uses");
}

#[test]
fn secret_is_checked_against_the_hash_only() {
    let (_, invite, secret) = make();
    assert!(invite.check_secret(&secret).is_ok());
    assert_eq!(invite.check_secret(&InviteSecret([0; 32])), Err(InviteError::BadSecret));
    assert!(!invite.encode().windows(32).any(|w| w == secret.0), "the secret is never in the invite");
}

#[test]
fn expiry() {
    let (_, invite, _) = make();
    assert!(!invite.is_expired(UtcMicros::from_unix_micros(999)));
    assert!(invite.is_expired(UtcMicros::from_unix_micros(1_000)));
}

#[test]
fn link_round_trip_and_rejection() {
    let (_, invite, secret) = make();
    let link = invite.link(&secret);
    assert!(link.starts_with("cryptiom://join/chat.example.org:7443/"));
    let p = parse_link(&link).unwrap();
    assert_eq!((p.invite_id, p.installation, p.secret.clone(), p.guild), (invite.invite_id, invite.server_installation, secret, invite.guild_id));
    assert_eq!(p.address, "chat.example.org:7443");
    for bad in ["", "http://join/a/b/c#d", "cryptiom://join/host/AAAA/BBBB/CCCC", "cryptiom://join//aa/bb#cc", "cryptiom://join/h/zz/yy#xx", &link.replace('#', "/")] {
        assert_eq!(parse_link(bad), Err(InviteError::BadLink), "{bad}");
    }
}

fn make_coded(home: Option<(String, InstallationId)>, preview: Option<Vec<u8>>) -> (SigningKey, Invite, InviteCode) {
    let device = SigningKey::generate().unwrap();
    let (invite, code) = Invite::create_coded(
        &device,
        NewInvite {
            guild_id: GuildId::new_v7(),
            issuer: AccountRef::new(IssuerId::random(), SubjectId::random()),
            roles: vec![],
            max_uses: 0,
            expires_at: UtcMicros::from_unix_micros(i64::MAX),
            requires_approval: false,
            server_installation: InstallationId::from_installation_key(b"srv"),
            address: "chat.example.org:7443".into(),
        },
        InviteExtras { preview, home },
    )
    .unwrap();
    (device, invite, code)
}

#[test]
fn a_code_is_typed_in_any_case_with_look_alikes_and_a_typo_is_caught() {
    let (_, _, code) = make_coded(None, None);
    let text = code.text();
    assert_eq!(text.len(), 23, "{text}");
    assert_eq!(text.matches('-').count(), 2);
    assert_eq!(InviteCode::parse(&text).unwrap(), code);
    assert_eq!(InviteCode::parse(&text.to_lowercase().replace('-', " ")).unwrap(), code);
    assert_eq!(InviteCode::parse(&text.replace('0', "o").replace('1', "l")).unwrap(), code);
    // Changing any one character is noticed.
    for i in (0..text.len()).filter(|i| text.as_bytes().get(*i) != Some(&b'-')) {
        let mut bad: Vec<u8> = text.bytes().collect();
        let c = bad.get(i).copied().unwrap();
        if let Some(b) = bad.get_mut(i) {
            *b = if c == b'7' { b'8' } else { b'7' };
        }
        assert!(InviteCode::parse(&String::from_utf8(bad).unwrap()).is_err(), "{i}");
    }
    assert!(InviteCode::parse("").is_err() && InviteCode::parse("0000000-0000000-000000").is_err());
}

#[test]
fn the_code_alone_vouches_for_the_invite_and_nothing_else_does() {
    let home = Some(("realm.example:7443".to_owned(), InstallationId::from_installation_key(b"realm")));
    let (device, invite, code) = make_coded(home, Some(b"The Guild".to_vec()));
    assert!(invite.verify_signature(&device.verifying_key()).is_ok());
    assert_eq!(Invite::decode(&invite.encode()).unwrap(), invite);
    assert!(invite.check_code(&code).is_ok());
    assert!(invite.check_secret(&code.secret()).is_ok(), "the guild's own check of an admission still works");
    assert_eq!(invite.invite_id, code.id());
    assert!(!invite.encode().windows(32).any(|w| w == code.secret().0), "the proof is never in the invite");
    // Another code does not.
    let other = InviteCode::random().unwrap();
    assert!(invite.check_code(&other).is_err());
    // Someone who sits between and re-signs the invite for their own server (or realm, or guild) cannot make it match the code, which they do not hold.
    for tamper in [|i: &mut Invite| i.server_installation = InstallationId::from_installation_key(b"evil"), |i: &mut Invite| i.guild_id = GuildId::new_v7(), |i: &mut Invite| i.home = None, |i: &mut Invite| i.home = Some(("evil:1".into(), InstallationId::from_installation_key(b"x")))] {
        let mut forged = invite.clone();
        tamper(&mut forged);
        assert!(forged.check_code(&code).is_err());
    }
    // The preview opens with the code and with nothing else.
    assert_eq!(invite.open_preview(&code).as_deref(), Some(b"The Guild".as_slice()));
    assert_eq!(invite.open_preview(&other), None);
    assert!(!invite.encode().windows(9).any(|w| w == b"The Guild"));
    // An invite from before codes (no pin) cannot be joined with one.
    let mut old = invite.clone();
    old.pin = None;
    assert!(old.check_code(&code).is_err());
}

#[test]
fn short_links_leave_out_the_usual_port_and_read_back() {
    let (_, invite, code) = make_coded(None, None);
    let link = invite.short_link(&code);
    assert_eq!(link, format!("chat.example.org/{}", code.text()));
    assert!(link.len() <= 40, "{}", link.len());
    let p = parse_short_link(&link).unwrap();
    assert_eq!((p.address.as_str(), p.code.clone()), ("chat.example.org:7443", code.clone()));
    assert_eq!(parse_short_link(&format!("cryptiom://host:9000/{}", code.text())).unwrap().address, "host:9000");
    assert_eq!(parse_short_link(&format!("[::1]/{}", code.text())).unwrap().address, "[::1]:7443");
    for bad in ["", "host", "/AAAA", &format!("/{}", code.text()), "cryptiom://join/h/a/b/c#d", "cryptiom://share/AAAA", &format!("a b/{}", code.text()), "host/not-a-code"] {
        assert!(parse_short_link(bad).is_err(), "{bad}");
    }
}

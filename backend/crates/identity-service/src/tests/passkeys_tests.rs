//! Turning passkeys on and off for the server.

use super::*;

#[test]
fn the_team_can_turn_passkeys_on_and_off_while_the_server_runs() {
    let (f, _admin, token) = with_admin();
    assert!(f.svc.passkey_relying_party().is_none(), "off until the team turns them on");
    assert!(!f.svc.team_passkeys(&token).unwrap().enabled);
    let policy = passkeys::PasskeyPolicy { enabled: true, rp_id: "Chat.Example.com".into(), origins: vec![" https://chat.example.com/ ".into(), "https://chat.example.com".into(), "".into()] };
    f.svc.team_set_passkeys(&token, &policy).unwrap();
    let rp = f.svc.passkey_relying_party().expect("on now");
    assert_eq!((rp.rp_id.as_str(), rp.origins.as_slice()), ("chat.example.com", ["https://chat.example.com".to_owned()].as_slice()), "lower-cased, trimmed, and no repeats");
    assert!(f.svc.team_passkeys(&token).unwrap().enabled);
    // A bad choice changes nothing.
    let bad = passkeys::PasskeyPolicy { enabled: true, rp_id: "https://x".into(), origins: vec!["https://x".into()] };
    assert_eq!(code(f.svc.team_set_passkeys(&token, &bad)), ErrorCode::Forbidden);
    assert_eq!(f.svc.passkey_relying_party().unwrap().rp_id, "chat.example.com");
    // Off.
    f.svc.team_set_passkeys(&token, &passkeys::PasskeyPolicy { enabled: false, rp_id: String::new(), origins: vec![] }).unwrap();
    assert!(f.svc.passkey_relying_party().is_none());
}

#[test]
fn what_the_team_chose_for_passkeys_wins_over_the_configuration_file_after_a_restart() {
    let (f, _admin, token) = with_admin();
    let from_file = RelyingParty { rp_id: "file.example.com".into(), origins: vec!["https://file.example.com".into()] };
    f.svc.init_passkeys(Some(from_file.clone())).unwrap();
    assert_eq!(f.svc.passkey_relying_party(), Some(from_file.clone()), "the file stands until the team chooses");
    // The team chooses its own, and a start-up with the same file (as after a restart: `init_passkeys` is all start-up calls) keeps the team's.
    let theirs = passkeys::PasskeyPolicy { enabled: true, rp_id: "team.example.com".into(), origins: vec!["https://team.example.com".into()] };
    f.svc.team_set_passkeys(&token, &theirs).unwrap();
    f.svc.init_passkeys(Some(from_file.clone())).unwrap();
    assert_eq!(f.svc.passkey_relying_party().unwrap().rp_id, "team.example.com");
    // Turned off by the team: a start-up does not turn them back on from the file.
    f.svc.team_set_passkeys(&token, &passkeys::PasskeyPolicy { enabled: false, rp_id: String::new(), origins: vec![] }).unwrap();
    f.svc.init_passkeys(Some(from_file)).unwrap();
    assert!(f.svc.passkey_relying_party().is_none(), "the team's choice to turn them off stands over the file");
}

#[test]
fn only_the_team_can_change_passkeys_for_the_server() {
    let (f, _admin, token) = with_admin();
    f.svc.team_set_registration(&token, registration::Mode::InviteOnly, &[]).unwrap();
    let invite = f.svc.team_invite(&token, 1, 1).unwrap();
    let other = register(&f, "other", Some(invite.as_bytes()), None).unwrap();
    let t = other.login(&f).unwrap().1.access;
    let policy = passkeys::PasskeyPolicy { enabled: true, rp_id: "chat.example.com".into(), origins: vec!["https://chat.example.com".into()] };
    assert_eq!(code(f.svc.team_set_passkeys(&t, &policy)), ErrorCode::Forbidden);
    assert_eq!(code(f.svc.team_passkeys(&t)), ErrorCode::Forbidden);
}

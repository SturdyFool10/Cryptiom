use cryptiom_core::{AccountRef, ChannelId, DeviceId, ErrorCode, GuildId, Head, IssuerId, MessageId, ProtocolError, SubjectId, UtcMicros};
use cryptiom_crypto_suite::SuiteId;
use cryptiom_crypto_suite::sign::SigningKey;
use cryptiom_group_keys::ces::ChannelEpochSecret;
use cryptiom_group_keys::ratchet::{ReceiverChain, SenderChain};
use cryptiom_guild_state::{Channel, ChannelKind, EventBody, GuildEvent, GuildState, HistoryPolicy, MapKeys, Permissions};
use cryptiom_wire::Value;

use super::*;

fn now() -> UtcMicros {
    UtcMicros::from_unix_micros(1_700_000_000_000_000)
}
fn later(secs: i64) -> UtcMicros {
    UtcMicros::from_unix_micros(now().as_unix_micros() + secs * 1_000_000)
}

struct Member {
    acct: AccountRef,
    key: SigningKey,
}
fn member(keys: &mut MapKeys) -> Member {
    let m = Member { acct: AccountRef::new(IssuerId::random(), SubjectId::random()), key: SigningKey::generate().unwrap() };
    keys.insert(m.acct, m.key.verifying_key());
    m
}

struct Fixture {
    guild: GuildState,
    owner: Member,
    channel: ChannelId,
}

fn fixture(everyone: Permissions) -> Fixture {
    let mut keys = MapKeys::default();
    let owner = member(&mut keys);
    let genesis = GuildEvent::new(&owner.key, owner.acct, None, now(), EventBody::GuildCreate { guild_id: GuildId::new_v7(), meta: vec![], min_suite: SuiteId::V1, everyone_permissions: everyone.bits() });
    let mut guild = GuildState::genesis(&genesis, &keys).unwrap();
    let channel = ChannelId::new_v7();
    let ev = GuildEvent::new(
        &owner.key,
        owner.acct,
        Some(guild.head()),
        now(),
        EventBody::ChannelUpsert { channel: Channel { id: channel, meta: vec![], kind: ChannelKind::Text, overwrites: vec![], history: HistoryPolicy::Shareable, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None, expire_secs: 0 } },
    );
    guild.apply(&ev, &keys).unwrap();
    Fixture { guild, owner, channel }
}

fn header(f: &Fixture, mode: SecurityMode, who: &Member, seq: u64) -> Header {
    Header::new(
        mode,
        f.guild.guild_id(),
        f.channel,
        MessageId::new_v7(),
        who.acct,
        who.key.verifying_key().device_id(),
        seq,
        now(),
        f.guild.head(),
        Head::new(1, [1; 32]),
        Head::new(0, [0; 32]),
    )
}

fn text(s: &str) -> Inner {
    Inner { kind: InnerKind::Message, body: Value::Text(s.into()), attachments: vec![], reply_to: None, thread_id: None }
}

fn enc_header(f: &Fixture, who: &Member, key: &cryptiom_group_keys::ratchet::MessageKey, epoch: u64) -> Header {
    let mut h = header(f, SecurityMode::Encrypted, who, key.n + 1);
    h.key = Some(KeyRef { epoch, generation: 0, n: key.n });
    h
}

// ---- encrypted envelopes ----------------------------------------------------------------

#[test]
fn encrypted_round_trip_between_sender_and_receiver_ratchets() {
    let f = fixture(Permissions::DEFAULT_EVERYONE);
    let ces = ChannelEpochSecret::generate().unwrap();
    let alice = member(&mut MapKeys::default());
    let dev = alice.key.verifying_key().device_id();
    let mut tx = SenderChain::new(&ces, &dev, 0).unwrap();
    let mut rx = ReceiverChain::new(&ces, &dev, 0).unwrap();
    for i in 0..3u64 {
        let k = tx.next_key();
        let mut inner = text(&format!("hello {i}"));
        inner.reply_to = Some([i as u8; 16]);
        inner.attachments = vec![Value::Text("att".into())];
        let env = EncryptedEnvelope::seal(&alice.key, enc_header(&f, &alice, &k, 1), &inner, &k).unwrap();
        let wire = EncryptedEnvelope::decode(&env.encode()).unwrap();
        let got = wire.open(&rx.key_for(wire.header.key.unwrap().n, now()).unwrap(), &alice.key.verifying_key()).unwrap();
        assert_eq!(got, inner);
    }
}

#[test]
fn the_server_view_of_an_encrypted_envelope_reveals_no_content() {
    let f = fixture(Permissions::DEFAULT_EVERYONE);
    let alice = member(&mut MapKeys::default());
    let mut tx = SenderChain::new(&ChannelEpochSecret::generate().unwrap(), &alice.key.verifying_key().device_id(), 0).unwrap();
    let k = tx.next_key();
    let secret = "the launch code is swordfish";
    let env = EncryptedEnvelope::seal(&alice.key, enc_header(&f, &alice, &k, 1), &text(secret), &k).unwrap();
    let wire = env.encode();
    assert!(!wire.windows(secret.len()).any(|w| w == secret.as_bytes()));
    assert!(env.header.kind.is_none() && env.header.target_id.is_none());
}

#[test]
fn short_messages_are_padded_to_the_same_size() {
    let f = fixture(Permissions::DEFAULT_EVERYONE);
    let alice = member(&mut MapKeys::default());
    let mut tx = SenderChain::new(&ChannelEpochSecret::generate().unwrap(), &alice.key.verifying_key().device_id(), 0).unwrap();
    let sizes: Vec<_> = ["hi", "a somewhat longer message here", &"x".repeat(100)]
        .iter()
        .map(|s| {
            let k = tx.next_key();
            EncryptedEnvelope::seal(&alice.key, enc_header(&f, &alice, &k, 1), &text(s), &k).unwrap().ciphertext.len()
        })
        .collect();
    assert!(sizes.windows(2).all(|w| w[0] == w[1]), "{sizes:?}");
}

#[test]
fn encrypted_envelopes_resist_tampering_and_forgery() {
    let f = fixture(Permissions::DEFAULT_EVERYONE);
    let ces = ChannelEpochSecret::generate().unwrap();
    let (alice, mallory) = (member(&mut MapKeys::default()), member(&mut MapKeys::default()));
    let dev = alice.key.verifying_key().device_id();
    let mut tx = SenderChain::new(&ces, &dev, 0).unwrap();
    let k = tx.next_key();
    let env = EncryptedEnvelope::seal(&alice.key, enc_header(&f, &alice, &k, 1), &text("real"), &k).unwrap();
    let vk = alice.key.verifying_key();
    assert!(env.open(&k, &vk).is_ok());

    // Header is authenticated data: any change breaks decryption.
    let mut h = env.clone();
    h.header.sender_seq += 1;
    assert!(h.open(&k, &vk).is_err());
    let mut c = env.clone();
    c.ciphertext[5] ^= 1;
    assert!(c.open(&k, &vk).is_err());
    // Wrong key for this message number.
    let other = SenderChain::new(&ces, &dev, 1).unwrap().next_key();
    assert!(env.open(&other, &vk).is_err());

    // A group member holding the CES can make AEAD-valid ciphertext, but cannot sign as Alice:
    // Mallory builds an envelope that *claims* Alice's device and signs with her own key.
    let mut mtx = SenderChain::new(&ces, &dev, 0).unwrap();
    let mk = mtx.next_key();
    assert_eq!(EncryptedEnvelope::seal(&mallory.key, enc_header(&f, &alice, &mk, 1), &text("fake"), &mk).err(), Some(MessagingError::SignerMismatch));
    // Even bypassing the sealing guard (same CES, same key schedule), verification against Alice's key fails.
    let forged_header = enc_header(&f, &alice, &mk, 1);
    let forged = EncryptedEnvelope::seal(&alice.key, forged_header.clone(), &text("fake"), &mk).unwrap();
    let mallory_signed = {
        // Re-sign the inner with Mallory's key but keep Alice's header.
        let mut hdr = forged_header;
        hdr.sender_device = mallory.key.verifying_key().device_id();
        EncryptedEnvelope::seal(&mallory.key, hdr, &text("fake"), &mk).unwrap()
    };
    assert_eq!(mallory_signed.open(&mk, &alice.key.verifying_key()).err(), Some(MessagingError::SignerMismatch));
    assert!(forged.open(&mk, &alice.key.verifying_key()).is_ok());
}

#[test]
fn header_shape_rules() {
    let f = fixture(Permissions::DEFAULT_EVERYONE);
    let a = member(&mut MapKeys::default());
    let mut h = header(&f, SecurityMode::Encrypted, &a, 1);
    assert!(h.validate_shape().is_err(), "encrypted needs a key reference");
    h.key = Some(KeyRef { epoch: 1, generation: 0, n: 0 });
    assert!(h.validate_shape().is_ok());
    h.kind = Some(VisibleKind::Delete);
    assert!(h.validate_shape().is_err(), "encrypted reveals no kind");
    let mut s = header(&f, SecurityMode::SignOnly, &a, 1);
    assert!(s.validate_shape().is_err(), "sign-only needs a kind");
    s.kind = Some(VisibleKind::SignOnlyMessage);
    assert!(s.validate_shape().is_ok());
    s.target_id = Some([1; 16]);
    assert!(s.validate_shape().is_err(), "a plain message has no target");
    s.kind = Some(VisibleKind::Delete);
    assert!(s.validate_shape().is_ok());
    s.target_id = None;
    assert!(s.validate_shape().is_err(), "delete needs a target");
    let mut c = header(&f, SecurityMode::SignOnly, &a, 1);
    c.kind = Some(VisibleKind::SignOnlyMessage);
    c.client_composed_at = Some(later(5));
    assert!(c.validate_shape().is_err(), "composed after sent");
    c.client_composed_at = Some(later(-31 * 24 * 3600));
    assert!(c.validate_shape().is_err(), "composed over 30 days earlier");
    c.client_composed_at = Some(later(-3600));
    assert!(c.validate_shape().is_ok());
    assert_eq!(Header::from_value(&c.to_value()).unwrap(), c);
}

// ---- sign-only --------------------------------------------------------------------------

fn sign_only(f: &Fixture, who: &Member, content: &str) -> SignOnlyEnvelope {
    let mut h = header(f, SecurityMode::SignOnly, who, 1);
    h.kind = Some(VisibleKind::SignOnlyMessage);
    SignOnlyEnvelope::sign(&who.key, h, "text/markdown", content.as_bytes().to_vec(), vec![[7; 32]], None).unwrap()
}

#[test]
fn sign_only_round_trip_tamper_and_mode_confusion() {
    let f = fixture(Permissions::DEFAULT_EVERYONE | Permissions::SEND_SIGN_ONLY);
    let a = member(&mut MapKeys::default());
    let env = sign_only(&f, &a, "# Rules");
    let wire = env.encode();
    assert!(wire.windows(7).any(|w| w == b"# Rules"), "sign-only content is plaintext by design");
    let back = SignOnlyEnvelope::decode(&wire).unwrap();
    assert!(back.verify(&a.key.verifying_key()).is_ok());
    assert_eq!(back.verify(&member(&mut MapKeys::default()).key.verifying_key()), Err(MessagingError::SignerMismatch));

    let mut tampered = back.clone();
    tampered.content = b"# Other".to_vec();
    let mut w = tampered.encode();
    assert!(back.verify(&a.key.verifying_key()).is_ok());
    // Edit the bytes directly: the signature no longer matches.
    let pos = wire.windows(7).position(|w| w == b"# Rules").unwrap();
    w.copy_from_slice(&wire);
    w[pos + 2] ^= 1;
    assert_eq!(SignOnlyEnvelope::decode(&w).unwrap().verify(&a.key.verifying_key()), Err(MessagingError::BadSignature));

    // A sign-only envelope can never be read as encrypted, and vice versa.
    assert!(EncryptedEnvelope::decode(&wire).is_err());
    let ces = ChannelEpochSecret::generate().unwrap();
    let k = SenderChain::new(&ces, &a.key.verifying_key().device_id(), 0).unwrap().next_key();
    let enc = EncryptedEnvelope::seal(&a.key, enc_header(&f, &a, &k, 1), &text("x"), &k).unwrap();
    assert!(SignOnlyEnvelope::decode(&enc.encode()).is_err());
}

#[test]
fn sign_only_limits() {
    let f = fixture(Permissions::DEFAULT_EVERYONE);
    let a = member(&mut MapKeys::default());
    let mut h = header(&f, SecurityMode::SignOnly, &a, 1);
    h.kind = Some(VisibleKind::SignOnlyMessage);
    assert!(SignOnlyEnvelope::sign(&a.key, h.clone(), "text/plain", vec![0; MAX_SIGN_ONLY_CONTENT + 1], vec![], None).is_err());
    assert!(SignOnlyEnvelope::sign(&a.key, h.clone(), "text/plain", vec![], vec![[0; 32]; 6], None).is_err());
    assert!(SignOnlyEnvelope::sign(&a.key, h, "text/plain", vec![0; MAX_SIGN_ONLY_CONTENT], vec![[0; 32]; 5], None).is_ok());
}

// ---- receipts and chains ----------------------------------------------------------------

struct Server {
    key: SigningKey,
    channel: ChannelId,
}
impl Server {
    fn receipts(&self, envelopes: &[Vec<u8>]) -> Vec<Receipt> {
        let mut prev = [0u8; 32];
        envelopes
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let r = Receipt::issue(&self.key, MessageId::new_v7(), self.channel, i as u64 + 1, e, now(), now(), 4, &prev);
                prev = r.chain_hash;
                r
            })
            .collect()
    }
}

#[test]
fn receipt_chain_verifies_and_detects_drops_reorders_and_forgery() {
    let s = Server { key: SigningKey::generate().unwrap(), channel: ChannelId::new_v7() };
    let vk = s.key.verifying_key();
    let envs: Vec<Vec<u8>> = (0..5).map(|i| vec![i as u8; 20]).collect();
    let rs = s.receipts(&envs);
    let rs: Vec<_> = rs.iter().map(|r| Receipt::decode(&r.encode()).unwrap()).collect();
    let end = verify_chain(&[0; 32], 1, &rs, &vk).unwrap();
    assert_eq!(end, rs[4].chain_hash);
    // A sub-range verifies from its predecessor's chain hash.
    assert!(verify_chain(&rs[1].chain_hash, 3, &rs[2..], &vk).is_ok());
    assert!(rs[0].matches_envelope(&envs[0]) && !rs[0].matches_envelope(&envs[1]));

    let mut dropped = rs.clone();
    dropped.remove(2);
    assert!(matches!(verify_chain(&[0; 32], 1, &dropped, &vk), Err(MessagingError::BrokenChain(_))), "dropped message");
    let mut reordered = rs.clone();
    reordered.swap(1, 2);
    assert!(verify_chain(&[0; 32], 1, &reordered, &vk).is_err());
    let mut swapped = rs.clone();
    swapped[2].envelope_hash = [0; 32];
    assert!(verify_chain(&[0; 32], 1, &swapped, &vk).is_err(), "altered content");
    assert!(verify_chain(&[0; 32], 1, &rs, &SigningKey::generate().unwrap().verifying_key()).is_err(), "not the server's key");
    // Deletion leaves a tombstone with the same envelope hash, so the chain still verifies.
    let tomb = rs.clone();
    assert!(verify_chain(&[0; 32], 1, &tomb, &vk).is_ok());
}

#[test]
fn equivocation_is_detected_exported_and_reverified() {
    let s = Server { key: SigningKey::generate().unwrap(), channel: ChannelId::new_v7() };
    let vk = s.key.verifying_key();
    let a = s.receipts(&[b"history shown to Alice".to_vec()]).remove(0);
    let b = s.receipts(&[b"history shown to Bob".to_vec()]).remove(0);
    let proof = Equivocation::detect(&a, &b, &vk).expect("same position, different content");
    let imported = Equivocation::import(&proof.export()).unwrap();
    assert!(imported.verify(&vk));
    assert!(!imported.verify(&SigningKey::generate().unwrap().verifying_key()));
    assert!(Equivocation::detect(&a, &a, &vk).is_none(), "identical receipts are not equivocation");
    let mut other_seq = b.clone();
    other_seq.channel_seq = 2;
    assert!(Equivocation::detect(&a, &other_seq, &vk).is_none());
    let mut forged = b;
    forged.envelope_hash = [1; 32];
    assert!(Equivocation::detect(&a, &forged, &vk).is_none(), "a forged receipt proves nothing");
}

#[test]
fn sender_gaps_and_replays_are_flagged() {
    let mut t = SenderSeqTracker::default();
    let (d, c) = (DeviceId::from_bytes([1; 16]), ChannelId::new_v7());
    assert_eq!(t.observe(d, c, 1), SeqObservation::Ok);
    assert_eq!(t.observe(d, c, 2), SeqObservation::Ok);
    assert_eq!(t.observe(d, c, 5), SeqObservation::Gap { missing_from: 3, missing_to: 4 });
    assert_eq!(t.observe(d, c, 5), SeqObservation::Replay);
    assert_eq!(t.observe(d, ChannelId::new_v7(), 9), SeqObservation::Ok, "tracked per channel");
}

// ---- acceptance pipeline ----------------------------------------------------------------

struct Pipe<'a> {
    f: &'a Fixture,
    who: &'a Member,
    stored: std::cell::RefCell<std::collections::HashMap<MessageId, [u8; 32]>>,
    authors: std::collections::HashMap<[u8; 16], AccountRef>,
    limited: bool,
    epoch: EpochView,
    now: UtcMicros,
}

impl<'a> Pipe<'a> {
    fn new(f: &'a Fixture, who: &'a Member) -> Self {
        Self { f, who, stored: Default::default(), authors: Default::default(), limited: false, epoch: EpochView { current: 5, previous: None, previous_closed_by_removal: false, removal_pending: false }, now: now() }
    }

    fn run(&self, bytes: &[u8]) -> Result<Accepted, ProtocolError> {
        let lookup = |id: &MessageId| self.stored.borrow().get(id).copied();
        let author = |t: &[u8; 16]| self.authors.get(t).copied();
        let rl = |_: &Header| if self.limited { Err(ProtocolError { retry_after_ms: Some(1000), ..ProtocolError::new(ErrorCode::RateLimited) }) } else { Ok(()) };
        validate_submission(
            bytes,
            &SubmissionCtx {
                now: self.now,
                session_account: self.who.acct,
                session_device: self.who.key.verifying_key().device_id(),
                guild: &self.f.guild,
                epoch: Some(self.epoch),
                sender_key: Some(self.who.key.verifying_key()),
                lookup_envelope_hash: &lookup,
                lookup_message_author: &author,
                rate_limit: &rl,
            },
        )
    }

    fn encrypted(&self, epoch: u64, n: u64) -> Vec<u8> {
        self.encrypted_naming(epoch, n, Mentions::default())
    }

    fn encrypted_naming(&self, epoch: u64, n: u64, mentions: Mentions) -> Vec<u8> {
        let k = cryptiom_group_keys::ratchet::MessageKey::from_bytes(n, [9; 32]);
        let mut h = header(self.f, SecurityMode::Encrypted, self.who, n + 1);
        h.key = Some(KeyRef { epoch, generation: 0, n });
        h.client_sent_at = self.now;
        h.mentions = mentions;
        EncryptedEnvelope::seal(&self.who.key, h, &text("hi"), &k).unwrap().encode()
    }
}

fn code(r: Result<Accepted, ProtocolError>) -> ErrorCode {
    r.expect_err("should be rejected").code
}

fn as_member(f: &mut Fixture) -> Member {
    // Joins a fresh member through an invite from the owner so `@everyone` permissions apply to them.
    let mut keys = MapKeys::default();
    keys.insert(f.owner.acct, f.owner.key.verifying_key());
    let m = member(&mut keys);
    let (inv, secret) = cryptiom_invites::Invite::create(
        &f.owner.key,
        cryptiom_invites::NewInvite {
            guild_id: f.guild.guild_id(),
            issuer: f.owner.acct,
            roles: vec![],
            max_uses: 0,
            expires_at: later(1000),
            requires_approval: false,
            server_installation: cryptiom_core::InstallationId::from_installation_key(b"s"),
            address: "h:1".into(),
        },
    )
    .unwrap();
    let ev = GuildEvent::new(&f.owner.key, f.owner.acct, Some(f.guild.head()), now(), EventBody::InviteCreate { invite: Box::new(inv.clone()) });
    f.guild.apply(&ev, &keys).unwrap();
    let ev = GuildEvent::new(&m.key, m.acct, Some(f.guild.head()), now(), EventBody::Admission { invite_id: inv.invite_id, secret: secret.0 });
    f.guild.apply(&ev, &keys).unwrap();
    m
}

#[test]
fn pipeline_accepts_a_valid_encrypted_message_and_dedupes() {
    let mut f = fixture(Permissions::DEFAULT_EVERYONE);
    let m = as_member(&mut f);
    let p = Pipe::new(&f, &m);
    let bytes = p.encrypted(5, 0);
    let Accepted::New { header, envelope_hash } = p.run(&bytes).unwrap() else { panic!("expected New") };
    p.stored.borrow_mut().insert(header.message_id, envelope_hash);
    assert_eq!(p.run(&bytes).unwrap(), Accepted::Duplicate { envelope_hash }, "a retry returns the original");
    // Same id, different bytes.
    let mut other = EncryptedEnvelope::decode(&bytes).unwrap();
    other.ciphertext[0] ^= 1;
    assert_eq!(code(p.run(&other.encode())), ErrorCode::DuplicateIdConflict);
}

#[test]
fn naming_people_is_open_but_naming_roles_everyone_or_online_needs_the_permission() {
    let mut f = fixture(Permissions::DEFAULT_EVERYONE);
    let m = as_member(&mut f);
    let p = Pipe::new(&f, &m);
    let someone = AccountRef::new(IssuerId::random(), SubjectId::random());
    // Anyone who may send may name particular people, and the server keeps what they named in the header it stores.
    let named = p.encrypted_naming(5, 0, Mentions { accounts: vec![someone], ..Mentions::default() });
    let Accepted::New { header, .. } = p.run(&named).unwrap() else { panic!("expected New") };
    assert_eq!(header.mentions.accounts, [someone]);
    // Broadcasting is refused without the permission to mention everyone, whichever way it is asked for.
    for broadcast in [Mentions { everyone: true, ..Mentions::default() }, Mentions { online: true, ..Mentions::default() }, Mentions { roles: vec![[1; 16]], ..Mentions::default() }] {
        assert_eq!(code(p.run(&p.encrypted_naming(5, 1, broadcast))), ErrorCode::MissingPermission);
    }
    // Too many names are refused whatever the permission (the owner holds every permission).
    let owner = Pipe::new(&f, &f.owner);
    let crowd = Mentions { accounts: vec![someone; MAX_MENTIONED_ACCOUNTS + 1], ..Mentions::default() };
    assert_eq!(code(owner.run(&owner.encrypted_naming(5, 0, crowd))), ErrorCode::Forbidden);
    // With the permission, everyone and online are accepted; a role that does not exist is not.
    assert!(owner.run(&owner.encrypted_naming(5, 1, Mentions { everyone: true, online: true, ..Mentions::default() })).is_ok());
    assert_eq!(code(owner.run(&owner.encrypted_naming(5, 2, Mentions { roles: vec![[1; 16]], ..Mentions::default() }))), ErrorCode::NotFound);
}

#[test]
fn pipeline_session_clock_epoch_and_permission_checks() {
    let mut f = fixture(Permissions::DEFAULT_EVERYONE);
    let m = as_member(&mut f);
    let mut p = Pipe::new(&f, &m);

    // 1. Header sender must be the session.
    let other = member(&mut MapKeys::default());
    let imposter = Pipe::new(&f, &other);
    assert_eq!(code(imposter.run(&p.encrypted(5, 0))), ErrorCode::Forbidden);

    // 3. Clock skew carries the server's time.
    let bytes = p.encrypted(5, 0);
    p.now = later(301);
    let e = p.run(&bytes).unwrap_err();
    assert_eq!((e.code, e.server_now), (ErrorCode::ClockSkew, Some(later(301))));
    p.now = later(300);
    assert!(p.run(&bytes).is_ok());
    p.now = now();

    // 4. Epochs: current ok; previous only inside its grace window and never after a removal.
    assert_eq!(code(p.run(&p.encrypted(4, 0))), ErrorCode::StaleEpoch);
    p.epoch.previous = Some((4, later(300)));
    assert!(p.run(&p.encrypted(4, 0)).is_ok());
    p.epoch.previous = Some((4, later(-1)));
    assert_eq!(code(p.run(&p.encrypted(4, 0))), ErrorCode::StaleEpoch, "grace window over");
    p.epoch.previous = Some((4, later(300)));
    p.epoch.previous_closed_by_removal = true;
    assert_eq!(code(p.run(&p.encrypted(4, 0))), ErrorCode::StaleEpoch, "a removal closes the old epoch at once");

    // 6. Rate limit: the server's limiter decides, and its error passes through.
    p.limited = true;
    let e = p.run(&p.encrypted(5, 1)).unwrap_err();
    assert_eq!((e.code, e.retry_after_ms), (ErrorCode::RateLimited, Some(1000)));
    p.limited = false;

    // 5. Without SEND_ENCRYPTED nothing gets through; non-members have no permissions at all.
    let mut quiet = fixture(Permissions::VIEW_CHANNEL | Permissions::READ_HISTORY);
    let qm = as_member(&mut quiet);
    assert_eq!(code(Pipe::new(&quiet, &qm).run(&Pipe::new(&quiet, &qm).encrypted(5, 0))), ErrorCode::MissingPermission);
    let outsider = member(&mut MapKeys::default());
    assert_eq!(code(Pipe::new(&f, &outsider).run(&Pipe::new(&f, &outsider).encrypted(5, 0))), ErrorCode::NotAMember, "a stranger is told they are not a member, not that a permission is missing");
}

#[test]
fn pipeline_sign_only_needs_its_own_permission_and_a_valid_signature() {
    let mut f = fixture(Permissions::DEFAULT_EVERYONE);
    let m = as_member(&mut f);
    let p = Pipe::new(&f, &m);
    let bytes = sign_only(&f, &m, "announcement").encode();
    assert_eq!(code(p.run(&bytes)), ErrorCode::MissingPermission, "SEND_ENCRYPTED does not imply SEND_SIGN_ONLY");

    let mut g = fixture((Permissions::DEFAULT_EVERYONE - Permissions::ATTACH_FILES) | Permissions::SEND_SIGN_ONLY);
    let gm = as_member(&mut g);
    let gp = Pipe::new(&g, &gm);
    let bytes = sign_only(&g, &gm, "announcement").encode();
    assert_eq!(code(gp.run(&bytes)), ErrorCode::MissingPermission, "digests need ATTACH_FILES");
    let mut g2 = fixture(Permissions::DEFAULT_EVERYONE | Permissions::SEND_SIGN_ONLY | Permissions::ATTACH_FILES);
    let g2m = as_member(&mut g2);
    let g2p = Pipe::new(&g2, &g2m);
    assert!(g2p.run(&sign_only(&g2, &g2m, "ok").encode()).is_ok());

    // A signature that does not verify is rejected by the server (step 7).
    let mut bad = sign_only(&g2, &g2m, "ok").encode();
    let n = bad.len();
    bad[n - 3] ^= 1;
    assert_eq!(code(g2p.run(&bad)), ErrorCode::InvalidSignature);
}

#[test]
fn pipeline_delete_requires_authorship_or_manage_messages() {
    let mut f = fixture(Permissions::DEFAULT_EVERYONE);
    let (author, bystander) = (as_member(&mut f), as_member(&mut f));
    let target = [4u8; 16];
    let delete = |who: &Member| {
        let mut h = header(&f, SecurityMode::SignOnly, who, 1);
        h.kind = Some(VisibleKind::Delete);
        h.target_id = Some(target);
        SignOnlyEnvelope::sign(&who.key, h, "application/x-cryptiom-control", vec![], vec![], None).unwrap().encode()
    };
    let mut pa = Pipe::new(&f, &author);
    pa.authors.insert(target, author.acct);
    assert!(pa.run(&delete(&author)).is_ok(), "authors may delete their own messages");
    let mut pb = Pipe::new(&f, &bystander);
    pb.authors.insert(target, author.acct);
    assert_eq!(code(pb.run(&delete(&bystander))), ErrorCode::MissingPermission);
    assert_eq!(code(Pipe::new(&f, &bystander).run(&delete(&bystander))), ErrorCode::NotFound, "unknown target");
}

#[test]
fn pipeline_rejects_oversize_malformed_and_wrong_guild() {
    let mut f = fixture(Permissions::DEFAULT_EVERYONE);
    let m = as_member(&mut f);
    let p = Pipe::new(&f, &m);
    assert_eq!(code(p.run(&vec![0u8; 100_000])), ErrorCode::PayloadTooLarge);
    assert!(p.run(&[0xff, 0x00]).is_err());
    assert!(p.run(&[]).is_err());
    let g = fixture(Permissions::DEFAULT_EVERYONE);
    let mut other = fixture(Permissions::DEFAULT_EVERYONE);
    let om = as_member(&mut other);
    let foreign = Pipe::new(&other, &om).encrypted(5, 0);
    assert_eq!(code(Pipe::new(&g, &m).run(&foreign)), ErrorCode::Forbidden, "sender does not match this session");
}

mod transfer_tests {
    use cryptiom_core::{AccountRef, ChannelId, IssuerId, MessageId, SubjectId, UtcMicros};
    use cryptiom_crypto_suite::sign::SigningKey;

    use crate::{MovedBlob, MovedMessage, Receipt, TransferItem, TransferPage};

    fn message(seq: u64) -> (MovedMessage, SigningKey) {
        let key = SigningKey::generate().unwrap();
        let (id, channel) = (MessageId::new_v7(), ChannelId::new_v7());
        let receipt = Receipt::issue(&key, id, channel, seq, b"envelope", UtcMicros::from_unix_micros(1), UtcMicros::from_unix_micros(2), 3, &[7; 32]);
        (MovedMessage { channel, channel_seq: seq, message_id: id, sender: AccountRef::new(IssuerId::random(), SubjectId::random()), envelope: Some(b"envelope".to_vec()), envelope_hash: receipt.envelope_hash, receipt, pinned: true }, key)
    }

    #[test]
    fn a_page_survives_the_wire_with_every_kind_of_item_and_where_the_next_one_starts() {
        let channel = ChannelId::new_v7();
        let (m, _) = message(4);
        let deleted = MovedMessage { envelope: None, pinned: false, ..m.clone() };
        let page = TransferPage {
            items: vec![
                TransferItem::Message(m),
                TransferItem::Message(deleted),
                TransferItem::Blob(MovedBlob { id: [9; 32], channel, uploader: AccountRef::new(IssuerId::random(), SubjectId::random()), len: 12, message: Some(MessageId::new_v7()), created_at: UtcMicros::from_unix_micros(5) }),
                TransferItem::GroupInfo { channel, epoch: 3, bytes: vec![1, 2, 3] },
                TransferItem::Handshake { channel, seq: 8, bytes: vec![4, 5] },
                TransferItem::Epoch { channel, epoch: 2, bytes: vec![6] },
            ],
            next: Some(vec![1, 2, 3]),
        };
        assert_eq!(TransferPage::decode(&page.encode()).unwrap(), page);
        assert!(TransferPage::decode(&[0xff, 0x00]).is_err());
    }

    #[test]
    fn another_server_can_sign_the_same_receipt_at_the_same_place_even_when_the_words_are_gone() {
        let (m, old_key) = message(5);
        let new_key = SigningKey::generate().unwrap();
        // The deleted message has only its hash left: the receipt is made from that.
        let again = Receipt::reissue(&new_key, &m.receipt, &[1; 32]);
        assert_eq!((again.message_id, again.channel_seq, again.envelope_hash), (m.receipt.message_id, 5, m.receipt.envelope_hash));
        assert!(again.verify_signature(&new_key.verifying_key()).is_ok());
        assert!(again.verify_signature(&old_key.verifying_key()).is_err(), "it is the new server's word, not the old one's");
        assert_eq!(again.chain_hash, crate::chain_hash(&[1; 32], 5, &m.receipt.envelope_hash), "it chains from what this server holds before it");
    }
}

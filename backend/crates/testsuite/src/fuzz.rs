use cryptiom_account_keys::{AccountBinding, AccountKeyLog, DeviceCert, DeviceKind, LogEvent};
use cryptiom_account_vault::VaultEntry;
use cryptiom_core::{AccountRef, ChannelId, GuildId, Head, InstallationId, IssuerId, MessageId, SubjectId, UtcMicros};
use cryptiom_crypto_suite::SuiteId;
use cryptiom_crypto_suite::hpke;
use cryptiom_crypto_suite::sign::SigningKey;
use cryptiom_gateway::frames::Frame;
use cryptiom_group_keys::ces::ChannelEpochSecret;
use cryptiom_group_keys::epoch::{ChannelEpochRecord, Recipients, ShardTarget};
use cryptiom_group_keys::ratchet::MessageKey;
use cryptiom_guild_state::{Channel, ChannelKind, EventBody, GuildEvent, HistoryPolicy, Permissions, Role};
use cryptiom_history::HistoryShare;
use cryptiom_invites::{Invite, NewInvite};
use cryptiom_messaging::{EncryptedEnvelope, Header, Inner, InnerKind, KeyRef, Receipt, SecurityMode, SignOnlyEnvelope, VisibleKind};
use cryptiom_server_trust::{InstallationCert, InstallationKey};
use cryptiom_sessions::{AccessAssertion, AccountStatus, Assurance};
use cryptiom_wire::{CborError, Limits, Value, cbor, error};

/// xorshift64*: deterministic, so a failure reproduces from its seed.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn mutate(rng: &mut Rng, src: &[u8]) -> Vec<u8> {
    let mut b = src.to_vec();
    for _ in 0..1 + rng.below(3) {
        match rng.below(7) {
            0 if !b.is_empty() => {
                let i = rng.below(b.len());
                b[i] ^= 1 << rng.below(8);
            }
            1 if !b.is_empty() => {
                let i = rng.below(b.len());
                b[i] = rng.next() as u8;
            }
            2 => b.truncate(rng.below(b.len() + 1)),
            3 => {
                let i = rng.below(b.len() + 1);
                b.insert(i, rng.next() as u8);
            }
            4 if !b.is_empty() => {
                let i = rng.below(b.len());
                b.remove(i);
            }
            5 if b.len() > 4 => {
                // duplicate a slice somewhere else
                let (s, l) = (rng.below(b.len() - 1), 1 + rng.below(8));
                let chunk: Vec<u8> = b[s..(s + l).min(b.len())].to_vec();
                let at = rng.below(b.len() + 1);
                b.splice(at..at, chunk);
            }
            _ => b.extend((0..1 + rng.below(4)).map(|_| rng.next() as u8)),
        }
    }
    b
}

/// Runs the two properties against one decoder. `roundtrip` returns the re-encoding if decoding succeeded.
fn fuzz(name: &str, valid: &[u8], roundtrip: &dyn Fn(&[u8]) -> Option<Vec<u8>>) {
    assert_eq!(roundtrip(valid).as_deref(), Some(valid), "{name}: the valid sample must round-trip to itself");
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ name.bytes().fold(7u64, |a, c| a.wrapping_mul(31).wrapping_add(c as u64)));
    let mut accepted = 0usize;
    for _ in 0..4000 {
        let m = mutate(&mut rng, valid);
        if let Some(re) = roundtrip(&m) {
            accepted += 1;
            if re != m {
                let first = re.iter().zip(&m).position(|(a, b)| a != b).unwrap_or(re.len().min(m.len()));
                panic!("{name}: accepted a NON-CANONICAL input; first difference at byte {first}\n input   {m:02x?}\n re-enc  {re:02x?}");
            }
        }
    }
    // Pure noise and tiny inputs must be survivable too.
    for _ in 0..1500 {
        let n = rng.below(96);
        let noise: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
        if let Some(re) = roundtrip(&noise) {
            assert_eq!(re, noise, "{name}: noise accepted non-canonically");
        }
    }
    let _ = accepted; // many mutants are legitimately valid (an optional key, a different integer); canonicality is the point
}

/// Unsigned objects (errors, gateway frames) legitimately drop unknown optional keys, so they are only
/// held to "never panics".
fn fuzz_no_panic(name: &str, valid: &[u8], decode: &dyn Fn(&[u8]) -> bool) {
    assert!(decode(valid), "{name}: the valid sample must decode");
    let mut rng = Rng(0xC0FF_EE00_DEAD_BEEF ^ name.len() as u64);
    for _ in 0..5000 {
        let m = mutate(&mut rng, valid);
        let _ = decode(&m);
    }
    for _ in 0..1500 {
        let n = rng.below(96);
        let noise: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
        let _ = decode(&noise);
    }
}

/// RFC 0001 section 5.1: unknown optional keys (1000 and above) must survive decode and re-encode, or a
/// signature made over an object that carries a future field would stop verifying.
fn assert_preserves_unknown_optional_keys(name: &str, valid: &[u8], roundtrip: &dyn Fn(&[u8]) -> Option<Vec<u8>>) {
    let Value::Map(mut entries) = cbor::decode(valid, Limits::new(1 << 20)).unwrap() else { panic!("{name}: not a map") };
    entries.push((Value::Uint(1500), Value::Text("from the future".into())));
    let injected = cbor::encode(&Value::Map(entries)).unwrap();
    assert_eq!(roundtrip(&injected).as_deref(), Some(&injected[..]), "{name}: dropped an unknown optional key on re-encode");
}

fn acct() -> AccountRef {
    AccountRef::new(IssuerId::from_bytes([1; 16]), SubjectId::from_bytes([2; 16]))
}
fn t(n: i64) -> UtcMicros {
    UtcMicros::from_unix_micros(n * 1_000_000)
}

#[test]
fn raw_cbor_decoder() {
    let v = Value::Map(vec![
        (Value::Uint(0), Value::Array(vec![Value::int(-5), Value::Bytes(vec![1, 2, 3]), Value::Text("héllo".into()), Value::Bool(true), Value::Null])),
        (Value::Uint(1), Value::Map(vec![(Value::Text("k".into()), Value::Uint(u64::MAX))])),
        (Value::Uint(1500), Value::Nint(u64::MAX)),
    ]);
    let valid = cbor::encode(&v).unwrap();
    fuzz("cbor", &valid, &|b| cbor::decode(b, Limits::new(1 << 16)).ok().map(|v| cbor::encode(&v).unwrap()));
}

#[test]
fn protocol_error_object() {
    let e = cryptiom_core::ProtocolError { code: cryptiom_core::ErrorCode::RateLimited, message: Some("slow down".into()), retry_after_ms: Some(1500), scope: Some("account".into()), server_now: Some(t(5)) };
    fuzz_no_panic("error", &error::encode_error(&e), &|b| error::decode_error(b).is_ok());
}

#[test]
fn account_key_objects() {
    let ark = SigningKey::generate().unwrap();
    let dev = SigningKey::generate().unwrap();
    let mut log = AccountKeyLog::create(&ark, t(0));
    let cert = log.add_device(&ark, acct(), &dev.verifying_key(), hpke::generate_keypair().1.to_bytes(), DeviceKind::Person, t(0), 86_400_000_000).unwrap();
    fuzz("device-cert", &cert.encode(), &|b| DeviceCert::decode(b).ok().map(|c| c.encode()));
    for ev in log.events() {
        fuzz("log-event", &ev.encode(), &|b| LogEvent::decode(b).ok().map(|e| e.encode()));
    }
    let binding = AccountBinding::issue(&SigningKey::generate().unwrap(), acct(), [3; 32]);
    fuzz("account-binding", &binding.encode(), &|b| AccountBinding::decode(b).ok().map(|x| x.encode()));
}

#[test]
fn installation_certificate() {
    let (a, b) = (InstallationKey::generate().unwrap(), InstallationKey::generate().unwrap());
    let cert = a.certify_successor(&b.public(), t(1));
    fuzz("installation-cert", &cert.encode(), &|x| InstallationCert::decode(x).ok().map(|c| c.encode()));
}

#[test]
fn guild_events_of_every_shape() {
    let (k, a) = (SigningKey::generate().unwrap(), acct());
    let ch = Channel { id: ChannelId::from_bytes([4; 16]), meta: vec![1, 2], kind: ChannelKind::Voice, overwrites: vec![], history: HistoryPolicy::Bounded { days: 9 }, slow_mode_secs: 5, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None, expire_secs: 0 };
    let (inv, _) = Invite::create(&k, NewInvite { guild_id: GuildId::from_bytes([5; 16]), issuer: a, roles: vec![[6; 16]], max_uses: 2, expires_at: t(99), requires_approval: true, server_installation: InstallationId::from_bytes([7; 16]), address: "h:1".into() }).unwrap();
    fuzz("invite", &inv.encode(), &|b| Invite::decode(b).ok().map(|i| i.encode()));
    let bodies = vec![
        EventBody::GuildCreate { guild_id: GuildId::from_bytes([5; 16]), meta: vec![9], min_suite: SuiteId::V1, everyone_permissions: Permissions::DEFAULT_EVERYONE.bits() },
        EventBody::RoleUpsert { role: Role { id: [1; 16], meta: vec![], permissions: Permissions::KICK, position: 3, flags: 0 } },
        EventBody::ChannelUpsert { channel: ch },
        EventBody::InviteCreate { invite: Box::new(inv) },
        EventBody::Admission { invite_id: cryptiom_invites::InviteId([8; 16]), secret: [9; 32] },
        EventBody::JoinRequest { invite_id: cryptiom_invites::InviteId([8; 16]), account_log_head: Head::new(2, [1; 32]), certs: vec![vec![1, 2, 3]], answers: vec!["because".into()], wraps: vec![] },
        EventBody::TimedGrant { target: a, until: t(99), allow: Permissions::empty(), deny: Permissions::SEND_ENCRYPTED, add_roles: vec![[1; 16]], remove_roles: vec![] },
        EventBody::TimedClear { target: a },
        EventBody::ApplicationForm { questions: vec!["why?".into()] },
        EventBody::JoinReject { target: a },
        EventBody::Ban { target: a },
        EventBody::ShardCommit { channel_id: ChannelId::from_bytes([4; 16]), shard_id: 3, shard_epoch: 9, tree_hash: [2; 32], ces_commit: Some([3; 32]), root_key: Some([4; 32]) },
        EventBody::Leave,
    ];
    for (i, body) in bodies.into_iter().enumerate() {
        let ev = GuildEvent::new(&k, a, if i == 0 { None } else { Some(Head::new(i as u64 - 1, [i as u8; 32])) }, t(1), body);
        fuzz(&format!("guild-event-{i}"), &ev.encode(), &|b| GuildEvent::decode(b).ok().map(|e| e.encode()));
    }
}

fn header(mode: SecurityMode) -> Header {
    let mut h = Header::new(mode, GuildId::from_bytes([1; 16]), ChannelId::from_bytes([2; 16]), MessageId::from_bytes([3; 16]), acct(), cryptiom_core::DeviceId::from_bytes([4; 16]), 7, t(10), Head::new(1, [1; 32]), Head::new(2, [2; 32]), Head::new(3, [3; 32]));
    match mode {
        SecurityMode::Encrypted => {
            h.key = Some(KeyRef { epoch: 2, generation: 0, n: 5 });
            h.mentions = cryptiom_messaging::Mentions { accounts: vec![acct()], roles: vec![[9; 16]], everyone: true, online: false };
        }
        SecurityMode::SignOnly => h.kind = Some(VisibleKind::SignOnlyMessage),
    }
    h
}

#[test]
fn messages_and_receipts() {
    let dev = SigningKey::generate().unwrap();
    let mut h = header(SecurityMode::Encrypted);
    h.sender_device = dev.verifying_key().device_id();
    let key = MessageKey::from_bytes(5, [9; 32]);
    let inner = Inner { kind: InnerKind::Message, body: Value::Text("hi".into()), attachments: vec![], reply_to: Some([1; 16]), thread_id: None };
    let env = EncryptedEnvelope::seal(&dev, h, &inner, &key).unwrap();
    fuzz("encrypted-envelope", &env.encode(), &|b| EncryptedEnvelope::decode(b).ok().map(|e| e.encode()));
    let mut sh = header(SecurityMode::SignOnly);
    sh.sender_device = dev.verifying_key().device_id();
    let so = SignOnlyEnvelope::sign(&dev, sh, "text/plain", b"hello".to_vec(), vec![[5; 32]], None).unwrap();
    fuzz("sign-only-envelope", &so.encode(), &|b| SignOnlyEnvelope::decode(b).ok().map(|e| e.encode()));
    let server = SigningKey::generate().unwrap();
    let r = Receipt::issue(&server, MessageId::from_bytes([3; 16]), ChannelId::from_bytes([2; 16]), 4, b"env", t(1), t(2), 9, &[0; 32]);
    fuzz("receipt", &r.encode(), &|b| Receipt::decode(b).ok().map(|x| x.encode()));
    let r2 = Receipt::issue(&server, MessageId::from_bytes([3; 16]), ChannelId::from_bytes([2; 16]), 4, b"other", t(1), t(2), 9, &[0; 32]);
    let proof = cryptiom_messaging::Equivocation::detect(&r, &r2, &server.verifying_key()).unwrap();
    fuzz("equivocation", &proof.export(), &|b| cryptiom_messaging::Equivocation::import(b).ok().map(|p| p.export()));
}

#[test]
fn key_distribution_and_vault() {
    let dist = SigningKey::generate().unwrap();
    let ces = ChannelEpochSecret::from_bytes([7; 32]);
    let rec = ChannelEpochRecord::build(
        &dist,
        acct(),
        &ces,
        ChannelId::from_bytes([2; 16]),
        3,
        t(1),
        vec![
            ShardTarget { shard_id: 0, shard_epoch: 1, tree_hash: [1; 32], recipients: Recipients::Root(hpke::generate_keypair().1) },
            ShardTarget { shard_id: 1, shard_epoch: 1, tree_hash: [2; 32], recipients: Recipients::Resolution(vec![(1, hpke::generate_keypair().1), (5, hpke::generate_keypair().1)]) },
        ],
    )
    .unwrap();
    fuzz("channel-epoch", &rec.encode(), &|b| ChannelEpochRecord::decode(b).ok().map(|r| r.encode()));
    let (_, pk) = hpke::generate_keypair();
    let share = HistoryShare::build(&dist, acct(), ChannelId::from_bytes([2; 16]), HistoryPolicy::Shareable, cryptiom_core::DeviceId::from_bytes([4; 16]), &pk, &[(1, &ces), (2, &ces)], t(1)).unwrap();
    fuzz("history-share", &share.encode(), &|b| HistoryShare::decode(b).ok().map(|s| s.encode()));
    let vault = VaultEntry::seal(&[1; 32], &dist, [2; 16], 3, &Value::Text("x".into())).unwrap();
    fuzz("vault-entry", &vault.encode(), &|b| VaultEntry::decode(b).ok().map(|v| v.encode()));
}

#[test]
fn gateway_frames_and_assertions() {
    let f = Frame { op: cryptiom_gateway::frames::Op::Dispatch, seq: Some(9), data: Some(Value::Map(vec![(Value::Uint(0), Value::Text("message".into()))])) };
    fuzz_no_panic("frame", &f.encode(), &|b| Frame::decode(b).is_ok());
    let realm = SigningKey::generate().unwrap();
    let a = AccessAssertion::issue(&realm, acct(), cryptiom_core::DeviceId::from_bytes([4; 16]), Assurance::A2, AccountStatus::Active, t(100), 60_000_000, [8; 32]).unwrap();
    fuzz("access-assertion", &a.encode(), &|b| AccessAssertion::decode(b).ok().map(|a| a.encode()));
}

/// The decoder limits are enforced identically for hostile shapes: huge counts, deep nesting, giant lengths.
#[test]
fn hostile_shapes_are_rejected_cheaply() {
    let limits = Limits::new(1 << 20);
    for hostile in [
        vec![0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // array of 2^64-1
        vec![0xbb, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // map of 2^63-1
        vec![0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // byte string of 2^64-1
        vec![0x81; 5000],                                          // 5000 nested arrays
    ] {
        let started = std::time::Instant::now();
        assert!(cbor::decode(&hostile, limits).is_err());
        assert!(started.elapsed().as_millis() < 100, "rejection must not allocate or recurse proportionally");
    }
    assert!(matches!(cbor::decode(&[0x1b; 3], limits), Err(CborError::LengthExceedsInput | CborError::Truncated)));
}

#[test]
fn every_signed_object_preserves_unknown_optional_keys() {
    let (k, other) = (SigningKey::generate().unwrap(), SigningKey::generate().unwrap());
    let mut log = AccountKeyLog::create(&k, t(0));
    let cert = log.add_device(&k, acct(), &other.verifying_key(), [0; 32], DeviceKind::Person, t(0), 86_400_000_000).unwrap();
    assert_preserves_unknown_optional_keys("device-cert", &cert.encode(), &|b| DeviceCert::decode(b).ok().map(|c| c.encode()));
    assert_preserves_unknown_optional_keys("log-event", &log.events()[1].encode(), &|b| LogEvent::decode(b).ok().map(|e| e.encode()));
    assert_preserves_unknown_optional_keys("account-binding", &AccountBinding::issue(&k, acct(), [3; 32]).encode(), &|b| AccountBinding::decode(b).ok().map(|x| x.encode()));
    let ik = InstallationKey::generate().unwrap();
    assert_preserves_unknown_optional_keys("installation-cert", &ik.certify_successor(&k.verifying_key(), t(1)).encode(), &|b| InstallationCert::decode(b).ok().map(|c| c.encode()));
    let ev = GuildEvent::new(&k, acct(), None, t(1), EventBody::Leave);
    assert_preserves_unknown_optional_keys("guild-event", &ev.encode(), &|b| GuildEvent::decode(b).ok().map(|e| e.encode()));
    let (inv, _) = Invite::create(&k, NewInvite { guild_id: GuildId::from_bytes([5; 16]), issuer: acct(), roles: vec![], max_uses: 1, expires_at: t(9), requires_approval: false, server_installation: InstallationId::from_bytes([7; 16]), address: "h:1".into() }).unwrap();
    assert_preserves_unknown_optional_keys("invite", &inv.encode(), &|b| Invite::decode(b).ok().map(|i| i.encode()));
    let r = Receipt::issue(&k, MessageId::from_bytes([3; 16]), ChannelId::from_bytes([2; 16]), 4, b"env", t(1), t(2), 9, &[0; 32]);
    assert_preserves_unknown_optional_keys("receipt", &r.encode(), &|b| Receipt::decode(b).ok().map(|x| x.encode()));
    let ces = ChannelEpochSecret::from_bytes([7; 32]);
    let rec = ChannelEpochRecord::build(&k, acct(), &ces, ChannelId::from_bytes([2; 16]), 3, t(1), vec![ShardTarget { shard_id: 0, shard_epoch: 1, tree_hash: [1; 32], recipients: Recipients::Root(hpke::generate_keypair().1) }]).unwrap();
    assert_preserves_unknown_optional_keys("channel-epoch", &rec.encode(), &|b| ChannelEpochRecord::decode(b).ok().map(|x| x.encode()));
    let share = HistoryShare::build(&k, acct(), ChannelId::from_bytes([2; 16]), HistoryPolicy::Shareable, cryptiom_core::DeviceId::from_bytes([4; 16]), &hpke::generate_keypair().1, &[(1, &ces)], t(1)).unwrap();
    assert_preserves_unknown_optional_keys("history-share", &share.encode(), &|b| HistoryShare::decode(b).ok().map(|x| x.encode()));
    let vault = VaultEntry::seal(&[1; 32], &k, [2; 16], 3, &Value::Uint(1)).unwrap();
    assert_preserves_unknown_optional_keys("vault-entry", &vault.encode(), &|b| VaultEntry::decode(b).ok().map(|x| x.encode()));
    let asr = AccessAssertion::issue(&k, acct(), cryptiom_core::DeviceId::from_bytes([4; 16]), Assurance::A1, AccountStatus::Active, t(100), 60_000_000, [8; 32]).unwrap();
    assert_preserves_unknown_optional_keys("access-assertion", &asr.encode(), &|b| AccessAssertion::decode(b).ok().map(|a| a.encode()));
    let mut sh = header(SecurityMode::SignOnly);
    sh.sender_device = k.verifying_key().device_id();
    let so = SignOnlyEnvelope::sign(&k, sh, "text/plain", b"x".to_vec(), vec![], None).unwrap();
    assert_preserves_unknown_optional_keys("sign-only-envelope", &so.encode(), &|b| SignOnlyEnvelope::decode(b).ok().map(|e| e.encode()));
}


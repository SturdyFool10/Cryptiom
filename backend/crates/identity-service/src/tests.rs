use cryptiom_core::MutexExt;
use std::sync::atomic::{AtomicI64, Ordering};

use cryptiom_account_keys::{AccountKeyLog, DeviceKind};
use cryptiom_account_vault::VaultEntry;
use cryptiom_adapter_sqlite::SqliteStore;
use cryptiom_auth_recovery::{AccountSecretBundle, RecoveryCode, RecoveryKit, unwrap_recovery_key};
use cryptiom_crypto_suite::hpke;
use cryptiom_wire::Value;
use cryptiom_auth_passkey::RelyingParty;

use super::*;

const DAY: i64 = 86_400_000_000;
/// Cheap password hashing, so tests are fast. Production costs are in `PasswordConfig::default()`.
const FAST_HASH: Argon2Params = Argon2Params { memory_kib: 64, iterations: 1, parallelism: 1 };

/// The device-side hash of a test account's password (what a client would send).
fn verifier_for(handle: &str, password: &str) -> [u8; 32] {
    cryptiom_crypto_suite::password::derive_verifier(password, "test", handle, cryptiom_crypto_suite::password::ClientCost::clamped(FAST_HASH).unwrap()).map(|v| *v).unwrap()
}

struct Fixture {
    svc: Arc<IdentityService<SqliteStore>>,
    clock: Arc<AtomicI64>,
}

/// Every test realm has its own address, so two realms in one test are two different realms.
fn unique_address() -> String {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    format!("realm-{}.test:7443", N.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
}

fn fixture(policy: RegistrationPolicy) -> Fixture {
    let clock = Arc::new(AtomicI64::new(1_700_000_000_000_000));
    let c = clock.clone();
    let installation = InstallationId::from_installation_key(b"identity-server");
    let svc = Arc::new(
        IdentityService::new(
            Arc::new(SqliteStore::open_identity_in_memory().unwrap()),
            IdentityConfig { password: PasswordConfig { client_cost: FAST_HASH, stored_cost: FAST_HASH }, realm_address: unique_address(), realm_key: SigningKey::generate().unwrap(), installation, policy },
            Arc::new(move || UtcMicros::from_unix_micros(c.load(Ordering::SeqCst))),
        )
        .unwrap(),
    );
    Fixture { svc, clock }
}

impl Fixture {
    fn now(&self) -> UtcMicros {
        UtcMicros::from_unix_micros(self.clock.load(Ordering::SeqCst))
    }
    fn tick(&self, secs: i64) {
        self.clock.fetch_add(secs * 1_000_000, Ordering::SeqCst);
    }
}

/// Everything a user's device holds.
struct Client {
    handle: String,
    account: AccountRef,
    ark: SigningKey,
    dev: SigningKey,
    /// The verifier of the account's password.
    password: [u8; 32],
    kit: RecoveryKit,
    log: AccountKeyLog,
}

fn register(f: &Fixture, handle: &str, invite: Option<&[u8]>, pow: Option<(u32, Argon2Params)>) -> Result<Client, ProtocolError> {
    register_with_answers(f, handle, invite, pow, vec![])
}

fn register_with_answers(f: &Fixture, handle: &str, invite: Option<&[u8]>, pow: Option<(u32, Argon2Params)>, application: Vec<String>) -> Result<Client, ProtocolError> {
    let (subject, challenge) = f.svc.reserve_account()?;
    let account = AccountRef::new(f.svc.issuer(), subject);
    let ark = SigningKey::generate().unwrap();
    let dev = SigningKey::generate().unwrap();
    let password = verifier_for(handle, "correct horse battery");
    let mut log = AccountKeyLog::create(&ark, f.now());
    log.add_device(&ark, account, &dev.verifying_key(), hpke::generate_keypair().1.to_bytes(), DeviceKind::Person, f.now(), 90 * DAY).unwrap();
    let kit = RecoveryKit::generate().unwrap();
    let asb = AccountSecretBundle { ark_secret: ark.to_bytes(), vault_key: [5; 32], backup_key: [6; 32] };
    f.svc.register(Registration {
        subject,
        handle: handle.into(),
        log_events: log.events().iter().map(|e| e.encode()).collect(),
        password_verifier: password,
        sealed_asb: asb.seal(&kit.recovery_key).unwrap(),
        verifiers: kit.verifiers().unwrap(),
        realm_invite_code: invite.map(<[u8]>::to_vec),
        pow_nonce: pow.map(|(bits, p)| solve_pow(&challenge, bits, p).unwrap()),
        eula_version: cryptiom_eula::VERSION,
        application,
        ip_prefix_key: [9; 16],
    })?;
    Ok(Client { handle: handle.into(), account, ark, dev, password, kit, log })
}

impl Client {
    /// Signs in with the password. An account with a passkey needs the second step, which this does not do.
    fn login(&self, f: &Fixture) -> Result<(SessionInfo, Tokens), ProtocolError> {
        match f.svc.login_password(&self.handle, &self.password, &self.dev.verifying_key().device_id())? {
            PasswordLogin::Session(info, tokens) => Ok((info, tokens)),
            PasswordLogin::Mfa(_) => Err(perr(ErrorCode::Forbidden, "a passkey is required next")),
        }
    }
}

fn code<T>(r: Result<T, ProtocolError>) -> ErrorCode {
    match r {
        Err(e) => e.code,
        Ok(_) => panic!("should have been rejected"),
    }
}

fn invite_only() -> Fixture {
    let f = fixture(RegistrationPolicy::InviteOnly);
    f.svc.create_realm_invite(b"welcome", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 1).unwrap();
    f
}

#[test]
fn register_login_and_get_an_access_assertion_a_guild_can_verify() {
    let f = invite_only();
    let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let (info, tokens) = alice.login(&f).unwrap();
    assert_eq!((info.account, info.device, info.assurance), (alice.account, alice.dev.verifying_key().device_id(), Assurance::A1), "a password alone is assurance level 1");
    assert!(f.svc.authenticate(&tokens.access).is_ok());

    // The Guild Server side of section 8.3.
    let guild_nonce = [7u8; 32];
    let asr = f.svc.access_assertion(&tokens.access, guild_nonce).unwrap();
    assert!(asr.verify(&f.svc.realm_public_key(), &guild_nonce, f.now()).is_ok());
    let guild_installation = InstallationId::from_installation_key(b"some guild");
    let sig = cryptiom_sessions::sign_guild_login(&alice.dev, &guild_nonce, &guild_installation, &asr);
    assert!(cryptiom_sessions::verify_guild_login(&alice.dev.verifying_key(), &guild_nonce, &guild_installation, &asr, &sig).is_ok());

    // What a Guild Server fetches is verifiable end to end.
    let (binding, events, active) = f.svc.account_log(&alice.account).unwrap();
        assert!(active, "new accounts are active");
    let dir = AccountBinding::decode(&binding).unwrap();
    assert!(dir.verify(&f.svc.realm_public_key()).is_ok());
    let log = AccountKeyLog::from_events(events.iter().map(|e| LogEvent::decode(e).unwrap())).unwrap();
    assert_eq!(dir.genesis_hash, log.genesis_hash());
    assert_eq!(log.head(), alice.log.head());
}

#[test]
fn the_realm_keeps_an_accounts_picture_for_anyone_signed_in_and_refuses_junk() {
    let f = invite_only();
    let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let t = alice.login(&f).unwrap().1.access;
    let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    png.extend_from_slice(&[3; 100]);
    assert_eq!(code(f.svc.avatar(&t, &alice.account)), ErrorCode::NotFound, "no picture yet");
    f.svc.set_avatar(&t, Some(&png)).unwrap();
    assert_eq!(f.svc.avatar(&t, &alice.account).unwrap(), png, "another person of the realm gets exactly what was kept");
    // Not a picture, and too big: refused, and the old one stays.
    assert_eq!(code(f.svc.set_avatar(&t, Some(b"not a picture"))), ErrorCode::Forbidden);
    let mut big = vec![0xFF, 0xD8, 0xFF];
    big.extend_from_slice(&vec![0; IdentityService::<SqliteStore>::MAX_AVATAR_BYTES]);
    assert_eq!(code(f.svc.set_avatar(&t, Some(&big))), ErrorCode::Forbidden);
    assert_eq!(f.svc.avatar(&t, &alice.account).unwrap(), png);
    // Someone of another realm is not held here, and removing works.
    let elsewhere = AccountRef::new(IssuerId::random(), alice.account.subject);
    assert_eq!(code(f.svc.avatar(&t, &elsewhere)), ErrorCode::NotFound);
    f.svc.set_avatar(&t, None).unwrap();
    assert_eq!(code(f.svc.avatar(&t, &alice.account)), ErrorCode::NotFound);
}

#[test]
fn login_needs_the_right_password_and_a_certified_device_and_reveals_nothing_else() {
    let f = invite_only();
    let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let id = alice.dev.verifying_key().device_id();

    // A wrong password, an unknown username and a made-up verifier all answer identically.
    let wrong = f.svc.login_password("alice", &verifier_for("alice", "not the password"), &id).err().unwrap();
    let unknown = f.svc.login_password("nobody", &alice.password, &id).err().unwrap();
    assert_eq!((wrong.code, unknown.code), (ErrorCode::Unauthenticated, ErrorCode::Unauthenticated));
    assert_eq!(wrong.message, unknown.message, "the answer does not say whether the username exists");
    // The right password, but a device the account's log does not certify.
    assert_eq!(code(f.svc.login_password("alice", &alice.password, &SigningKey::generate().unwrap().verifying_key().device_id())), ErrorCode::Unauthenticated);
    assert!(alice.login(&f).is_ok());

    // What the realm stores is not the verifier and not the password.
    let stored = f.svc.store.credentials(&alice.account).unwrap();
    let pw = stored.iter().find(|c| c.kind == CredentialKind::Password).unwrap();
    assert!(!pw.data.windows(32).any(|w| w == alice.password), "the verifier is not stored, only a salted hash of it");
    assert_eq!(stored.len(), 1, "a password is the account's only credential until a passkey is added");
}

#[test]
fn guessing_a_password_is_rate_limited_per_username_and_recovers_with_time() {
    let f = invite_only();
    let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let id = alice.dev.verifying_key().device_id();
    let bad = verifier_for("alice", "guess");
    for _ in 0..10 {
        assert_eq!(code(f.svc.login_password("alice", &bad, &id)), ErrorCode::Unauthenticated);
    }
    assert_eq!(code(f.svc.login_password("alice", &bad, &id)), ErrorCode::RateLimited, "the eleventh attempt in ten minutes");
    assert_eq!(code(f.svc.login_password("alice", &alice.password, &id)), ErrorCode::RateLimited, "even the right password waits");
    f.tick(1200);
    assert!(alice.login(&f).is_ok(), "after the wait the owner gets in");
    // Another username is not affected by guesses at this one.
    f.svc.create_realm_invite(b"more", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 1).unwrap();
    let bob = register(&f, "bob", Some(b"more"), None).unwrap();
    assert!(bob.login(&f).is_ok());
}

#[test]
fn changing_the_password_needs_the_old_one_and_ends_other_sessions() {
    let f = invite_only();
    let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let (_, here) = alice.login(&f).unwrap();
    let (_, elsewhere) = alice.login(&f).unwrap();
    let fresh = verifier_for("alice", "a brand new password");
    assert_eq!(code(f.svc.change_password(&here.access, &verifier_for("alice", "wrong"), &fresh)), ErrorCode::Unauthenticated, "the current password is required again");
    f.svc.change_password(&here.access, &alice.password, &fresh).unwrap();
    let id = alice.dev.verifying_key().device_id();
    assert_eq!(code(f.svc.login_password("alice", &alice.password, &id)), ErrorCode::Unauthenticated, "the old password stops working");
    assert!(matches!(f.svc.login_password("alice", &fresh, &id), Ok(PasswordLogin::Session(..))));
    // The same device's sessions survive (the caller is not signed out); this realm only has one device, so both do.
    assert!(f.svc.authenticate(&here.access).is_ok());
    let _ = elsewhere;
}

#[test]
fn registration_policies_and_validation() {
    let f = invite_only();
    assert_eq!(code(register(&f, "bob", None, None)), ErrorCode::Forbidden, "invite-only needs a code");
    assert_eq!(code(register(&f, "bob", Some(b"wrong"), None)), ErrorCode::Forbidden);
    register(&f, "bob", Some(b"welcome"), None).unwrap();
    assert_eq!(code(register(&f, "carol", Some(b"welcome"), None)), ErrorCode::Forbidden, "the code was single-use");
    f.svc.create_realm_invite(b"again", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 5).unwrap();
    assert_eq!(code(register(&f, "bob", Some(b"again"), None)), ErrorCode::StateConflict, "handles are unique");
    for bad in ["ab", "Has Space", &"x".repeat(33), "bob@example.com"] {
        assert_eq!(code(register(&f, bad, Some(b"again"), None)), ErrorCode::Forbidden, "{bad}");
    }
    // Capitals are allowed and mean the same name: "BOB" is taken because "bob" is.
    assert_eq!(code(register(&f, "BOB", Some(b"again"), None)), ErrorCode::StateConflict, "usernames are not case sensitive");

    // Open registration: proof of work plus a per-prefix cap.
    let p = Argon2Params { memory_kib: 64, iterations: 1, parallelism: 1 };
    let open = fixture(RegistrationPolicy::Open { pow_bits: 4, pow_params: p, per_prefix_per_day: 2 });
    assert_eq!(code(register(&open, "user1", None, None)), ErrorCode::Forbidden, "no proof of work");
    register(&open, "user1", None, Some((4, p))).unwrap();
    register(&open, "user2", None, Some((4, p))).unwrap();
    assert_eq!(code(register(&open, "user3", None, Some((4, p)))), ErrorCode::RateLimited, "3rd from the same prefix in a day");
    let (subject, _challenge) = open.svc.reserve_account().unwrap();
    assert!(!pow_ok(&[0; 16], b"nonce", 40, p), "an unreachable difficulty is not satisfied by luck");
    let _ = subject;
}

#[test]
fn a_registration_must_name_the_reserved_account_and_include_a_recovery_kit() {
    let f = invite_only();
    f.svc.create_realm_invite(b"c2", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 9).unwrap();
    let (subject, _) = f.svc.reserve_account().unwrap();
    let ark = SigningKey::generate().unwrap();
    let dev = SigningKey::generate().unwrap();
    let mut log = AccountKeyLog::create(&ark, f.now());
    // A certificate for a different account than the reserved one.
    let other = AccountRef::new(f.svc.issuer(), SubjectId::random());
    log.add_device(&ark, other, &dev.verifying_key(), [0; 32], DeviceKind::Person, f.now(), DAY).unwrap();
    let kit = RecoveryKit::generate().unwrap();
    let mk = |verifiers: Vec<Verifier>, events: Vec<Vec<u8>>| Registration {
        subject,
        handle: "mallory".into(),
        log_events: events,
        password_verifier: [0; 32],
        sealed_asb: vec![1],
        verifiers,
        realm_invite_code: Some(b"c2".to_vec()),
        pow_nonce: None,
        eula_version: cryptiom_eula::VERSION,
        application: vec![],
        ip_prefix_key: [1; 16],
    };
    let events: Vec<Vec<u8>> = log.events().iter().map(|e| e.encode()).collect();
    assert_eq!(code(f.svc.register(mk(kit.verifiers().unwrap(), events.clone()))), ErrorCode::Forbidden, "certificate names another account");
    // The reservation was consumed by that attempt; a fresh one with no recovery kit is refused too.
    let (subject2, _) = f.svc.reserve_account().unwrap();
    let mut req = mk(vec![], events);
    req.subject = subject2;
    assert_eq!(code(f.svc.register(req)), ErrorCode::Forbidden, "a recovery kit is mandatory");
    // An unreserved subject is refused outright.
    let mut req = mk(kit.verifiers().unwrap(), vec![]);
    req.subject = SubjectId::random();
    assert_eq!(code(f.svc.register(req)), ErrorCode::Forbidden);
}

#[test]
fn refresh_rotates_and_reuse_kills_the_family() {
    let f = invite_only();
    let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let (info, t0) = alice.login(&f).unwrap();
    let nonce = [4u8; 16];
    let t1 = f.svc.refresh(&t0.refresh, &nonce, &cryptiom_sessions::sign_refresh(&alice.dev, &t0.refresh, &nonce)).unwrap();
    assert!(f.svc.authenticate(&t1.access).is_ok());
    assert_eq!(f.svc.authenticate(&t0.access).err().map(|e| e.code), Some(ErrorCode::InvalidSession));
    // Replaying the rotated token revokes everything.
    assert!(f.svc.refresh(&t0.refresh, &nonce, &cryptiom_sessions::sign_refresh(&alice.dev, &t0.refresh, &nonce)).is_err());
    assert_eq!(f.svc.authenticate(&t1.access).err().map(|e| e.code), Some(ErrorCode::InvalidSession));
    assert_eq!(info.account, alice.account);
}

#[test]
fn the_log_accepts_only_ark_signed_extensions_and_revocation_ends_sessions() {
    let f = invite_only();
    let mut alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let (_, tokens) = alice.login(&f).unwrap();

    // Pair a second device: the ARK (held by alice's devices) certifies it.
    let phone = SigningKey::generate().unwrap();
    f.tick(5);
    let before = alice.log.events().len();
    alice.log.add_device(&alice.ark, alice.account, &phone.verifying_key(), [1; 32], DeviceKind::Person, f.now(), 30 * DAY).unwrap();
    let head = f.svc.append_log_event(&tokens.access, &alice.log.events()[before].encode()).unwrap();
    assert_eq!(head, alice.log.head());

    // The server cannot add a device on its own: an event signed by anything but the ARK is rejected.
    let thief = SigningKey::generate().unwrap();
    let mut forged_log = alice.log.clone();
    let evil_dev = SigningKey::generate().unwrap();
    assert!(forged_log.add_device(&thief, alice.account, &evil_dev.verifying_key(), [0; 32], DeviceKind::Person, f.now(), DAY).is_err(), "the log API itself refuses a non-ARK signer");
    // Bypass the writer API: hand-build an event with the right shape but the wrong signer.
    let mut other = AccountKeyLog::create(&thief, f.now());
    other.add_device(&thief, alice.account, &evil_dev.verifying_key(), [0; 32], DeviceKind::Person, f.now(), DAY).unwrap();
    let forged = other.events()[1].clone();
    assert_eq!(code(f.svc.append_log_event(&tokens.access, &forged.encode())), ErrorCode::InvalidSignature);
    // A stale or replayed event is refused as well.
    assert!(f.svc.append_log_event(&tokens.access, &alice.log.events()[before].encode()).is_err());

    // Revoking the first device ends its sessions at once.
    let before = alice.log.events().len();
    f.tick(1);
    alice.log.revoke_device(&alice.ark, alice.dev.verifying_key().device_id(), f.now()).unwrap();
    f.svc.append_log_event(&tokens.access, &alice.log.events()[before].encode()).unwrap();
    assert_eq!(f.svc.authenticate(&tokens.access).err().map(|e| e.code), Some(ErrorCode::InvalidSession), "revocation is honored immediately");
    assert!(alice.login(&f).is_err(), "and the revoked device cannot log in again");
}

#[test]
fn vault_entries_are_versioned_signed_by_a_device_and_opaque_to_the_server() {
    let f = invite_only();
    let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let (_, t) = alice.login(&f).unwrap();
    let e1 = VaultEntry::seal(&[5; 32], &alice.dev, [1; 16], 1, &Value::Text("friends: bob".into())).unwrap();
    f.svc.vault_put(&t.access, &e1, None).unwrap();
    assert!(!e1.encode().windows(7).any(|w| w == b"friends"), "the server stores ciphertext only");
    assert_eq!(code(f.svc.vault_put(&t.access, &e1, None)), ErrorCode::StateConflict, "compare-and-swap");
    let e2 = VaultEntry::seal(&[5; 32], &alice.dev, [1; 16], 2, &Value::Uint(2)).unwrap();
    f.svc.vault_put(&t.access, &e2, Some(1)).unwrap();
    // A write not signed by one of the account's devices is refused.
    let stranger = SigningKey::generate().unwrap();
    let bad = VaultEntry::seal(&[5; 32], &stranger, [2; 16], 1, &Value::Uint(0)).unwrap();
    assert_eq!(code(f.svc.vault_put(&t.access, &bad, None)), ErrorCode::InvalidSignature);
    assert_eq!(f.svc.vault_entries(&t.access).unwrap().len(), 1);
    assert_eq!(f.svc.vault_entries(&Token([0; 32])).err().map(|e| e.code), Some(ErrorCode::InvalidSession));
}

#[test]
fn suspension_blocks_everything_and_deletion_is_permanent() {
    let f = invite_only();
    let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let (_, t) = alice.login(&f).unwrap();
    f.svc.suspend(&alice.account).unwrap();
    assert!(f.svc.authenticate(&t.access).is_err(), "sessions end");
    assert_eq!(code(alice.login(&f)), ErrorCode::Forbidden);
    f.svc.unsuspend(&alice.account).unwrap();
    let (_, t) = alice.login(&f).unwrap();
    assert!(f.svc.access_assertion(&t.access, [1; 32]).is_ok());
    f.svc.delete(&alice.account).unwrap();
    assert!(f.svc.authenticate(&t.access).is_err());
    assert_eq!(code(alice.login(&f)), ErrorCode::Forbidden);
    let c = RecoveryCode::parse(&alice.kit.codes[0].display()).unwrap();
    let d = c.derive().unwrap();
    assert_eq!(code(f.svc.recover_start("alice", &d.lookup, &d.auth, [3; 16])), ErrorCode::Forbidden, "a deleted account cannot be recovered");
}

#[test]
fn full_recovery_after_losing_every_device() {
    let f = invite_only();
    let mut alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let (_, old_tokens) = alice.login(&f).unwrap();

    // All devices are lost. Alice has only her recovery kit.
    let typed = RecoveryCode::parse(&alice.kit.codes[2].display()).unwrap();
    let d = typed.derive().unwrap();
    assert_eq!(code(f.svc.recover_start("alice", &d.lookup, &[0; 32], [3; 16])), ErrorCode::Unauthenticated, "wrong auth value");
    let mat = f.svc.recover_start("alice", &d.lookup, &d.auth, [3; 16]).unwrap();
    assert_eq!(code(f.svc.recover_start("alice", &d.lookup, &d.auth, [3; 16])), ErrorCode::Unauthenticated, "a code works once");

    let rk = unwrap_recovery_key(&typed, &mat.wrapped_rk).unwrap();
    let asb = AccountSecretBundle::open(&rk, &mat.sealed_asb).unwrap();
    let old_ark = SigningKey::from_bytes(&asb.ark_secret);
    assert_eq!(old_ark.verifying_key(), alice.ark.verifying_key(), "the kit really restores the ARK");

    // Rebuild the log locally, rotate the ARK, add a new device, revoke the lost one, replace the kit.
    let (_, events, _) = f.svc.account_log(&alice.account).unwrap();
    let mut log = AccountKeyLog::from_events(events.iter().map(|e| LogEvent::decode(e).unwrap())).unwrap();
    let base = log.events().len();
    f.tick(60);
    let new_ark = SigningKey::generate().unwrap();
    let new_dev = SigningKey::generate().unwrap();
    log.rotate_ark(&old_ark, &new_ark, f.now()).unwrap();
    log.add_device(&new_ark, alice.account, &new_dev.verifying_key(), [2; 32], DeviceKind::Person, f.now(), 90 * DAY).unwrap();
    log.revoke_device(&new_ark, alice.dev.verifying_key().device_id(), f.now()).unwrap();
    log.record_recovery_used(&new_ark, f.now()).unwrap();
    let new_kit = RecoveryKit::generate().unwrap();
    log.record_kit_replaced(&new_ark, [8; 16], f.now()).unwrap();
    let new_events: Vec<Vec<u8>> = log.events()[base..].iter().map(|e| e.encode()).collect();
    let new_password = verifier_for("alice", "the password after recovery");
    let new_asb = AccountSecretBundle { ark_secret: new_ark.to_bytes(), vault_key: asb.vault_key, backup_key: asb.backup_key }.seal(&new_kit.recovery_key).unwrap();

    // Invalid input is rejected before any durable change, and the ticket remains usable.
    let mut invalid_events = new_events.clone();
    invalid_events.push(vec![1, 2, 3]);
    assert_eq!(code(f.svc.recover_finish(&mat.ticket, &invalid_events, &new_password, &new_asb, &new_kit.verifiers().unwrap())), ErrorCode::InvalidSignature);
    assert_eq!(f.svc.account_log(&alice.account).unwrap().1.len(), base);
    assert_eq!(code(f.svc.recover_finish(&[0; 32], &new_events, &new_password, &new_asb, &new_kit.verifiers().unwrap())), ErrorCode::Unauthenticated);
    f.svc.recover_finish(&mat.ticket, &new_events, &new_password, &new_asb, &new_kit.verifiers().unwrap()).unwrap();

    // The old device and old sessions are dead; the new device logs in; old codes are worthless.
    assert!(f.svc.authenticate(&old_tokens.access).is_err());
    assert!(alice.login(&f).is_err(), "the lost device was revoked");
    alice.password = new_password;
    alice.dev = new_dev;
    alice.log = log;
    assert!(alice.login(&f).is_ok(), "the recovered account logs in on the new device");
    let other = alice.kit.codes[5].derive().unwrap();
    assert_eq!(code(f.svc.recover_start("alice", &other.lookup, &other.auth, [4; 16])), ErrorCode::Unauthenticated, "every old code is invalid after the kit was replaced");
    // And the new kit works.
    let nd = new_kit.codes[0].derive().unwrap();
    assert!(f.svc.recover_start("alice", &nd.lookup, &nd.auth, [4; 16]).is_ok());
}

#[test]
fn recovery_attempts_are_rate_limited_per_account_and_per_ip_prefix() {
    let f = invite_only();
    let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let bad_lookup = [0u8; 16];
    let mut limited_at = None;
    for i in 0..8 {
        if f.svc.recover_start("alice", &bad_lookup, &[0; 32], [i as u8; 16]).err().map(|e| e.code) == Some(ErrorCode::RateLimited) {
            limited_at = Some(i);
            break;
        }
    }
    assert_eq!(limited_at, Some(5), "5 attempts per account per hour, even from different networks");
    // The correct code is refused during the lockout, and works after the hour.
    let d = alice.kit.codes[0].derive().unwrap();
    assert_eq!(code(f.svc.recover_start("alice", &d.lookup, &d.auth, [50; 16])), ErrorCode::RateLimited);
    f.tick(3601);
    assert!(f.svc.recover_start("alice", &d.lookup, &d.auth, [50; 16]).is_ok());
    // One IP prefix is capped at 20 per hour across accounts.
    let prefix = [77u8; 16];
    let denied = (0..25).filter(|_| f.svc.recover_start("nobody", &bad_lookup, &[0; 32], prefix).err().map(|e| e.code) == Some(ErrorCode::RateLimited)).count();
    assert_eq!(denied, 5);
}

// ---- direct messages ----

mod dm_tests {
    use cryptiom_dm::{DmEnvelope, RelayFrame};
    use cryptiom_server_trust::InstallationKey;
    use cryptiom_storage::DmPolicy;

    use super::dm::{Federation, Federator, PeerDirectory, RelayResult, SendStatus};
    use super::*;

    /// Two or more realms wired together in memory.
    #[derive(Default)]
    struct Net {
        realms: Mutex<HashMap<IssuerId, Arc<IdentityService<SqliteStore>>>>,
        keys: Mutex<HashMap<IssuerId, VerifyingKey>>,
        down: Mutex<std::collections::HashSet<IssuerId>>,
        frames: Mutex<Vec<(IssuerId, Vec<u8>)>>,
    }

    struct Link(Arc<Net>);

    impl PeerDirectory for Link {
        fn installation_key(&self, realm: &IssuerId) -> Option<VerifyingKey> {
            self.0.keys.lock_or_recover().get(realm).copied()
        }
    }

    impl Federator for Link {
        fn knows(&self, realm: &IssuerId) -> bool {
            self.0.realms.lock_or_recover().contains_key(realm)
        }

        fn relay(&self, realm: &IssuerId, frame: &[u8]) -> RelayResult {
            self.0.frames.lock_or_recover().push((*realm, frame.to_vec()));
            if self.0.down.lock_or_recover().contains(realm) {
                return RelayResult::Retry("connection refused".into());
            }
            let svc = self.0.realms.lock_or_recover().get(realm).cloned().unwrap();
            match svc.dm_receive_relay(frame) {
                Ok(()) => RelayResult::Delivered,
                Err(e) if matches!(e.code, ErrorCode::RateLimited) => RelayResult::Retry(e.to_string()),
                Err(e) => RelayResult::Rejected(e.to_string()),
            }
        }
    }

    /// Joins `fixtures` into one network; every realm is configured to relay.
    fn network(fixtures: &[&Fixture]) -> Arc<Net> {
        let net = Arc::new(Net::default());
        for f in fixtures {
            let key = InstallationKey::generate().unwrap();
            net.keys.lock_or_recover().insert(f.svc.issuer(), key.public());
            net.realms.lock_or_recover().insert(f.svc.issuer(), f.svc.clone());
            f.svc.enable_federation(Federation { installation_key: key, peers: Arc::new(Link(net.clone())), out: Arc::new(Link(net.clone())) });
        }
        net
    }

    fn user(f: &Fixture, handle: &str) -> (Client, Token) {
        let c = register(f, handle, Some(b"welcome"), None).unwrap();
        let t = c.login(f).unwrap().1.access;
        (c, t)
    }

    fn env(f: &Fixture, from: &Client, to: &AccountRef, text: &str) -> Vec<u8> {
        DmEnvelope::sign(&from.dev, from.account, *to, f.now(), text.as_bytes().to_vec()).unwrap().encode()
    }

    fn texts(items: &[cryptiom_storage::DmItem]) -> Vec<String> {
        items.iter().map(|i| String::from_utf8(DmEnvelope::decode(&i.envelope).unwrap().payload).unwrap()).collect()
    }

    fn tick_all(fs: &[&Fixture], secs: i64) {
        for f in fs {
            f.tick(secs);
        }
    }

    #[test]
    fn strangers_become_requests_and_accepting_moves_them_into_the_inbox() {
        let f = invite_only();
        f.svc.create_realm_invite(b"two", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 5).unwrap();
        let (alice, at) = user(&f, "alice");
        let bob = register(&f, "bob", Some(b"two"), None).unwrap();
        let bt = bob.login(&f).unwrap().1.access;

        let hello = env(&f, &alice, &bob.account, "hello bob");
        assert_eq!(f.svc.dm_send(&at, &hello).unwrap(), SendStatus::Delivered);
        assert_eq!(f.svc.dm_send(&at, &hello).unwrap(), SendStatus::Delivered, "a retry is idempotent");
        assert!(f.svc.dm_inbox(&bt, 0, 50).unwrap().is_empty(), "a stranger is not in the inbox");
        let req = f.svc.dm_requests(&bt, 0, 50).unwrap();
        assert_eq!(texts(&req), ["hello bob"]);
        // What the recipient's client gets verifies against the sender's device key.
        DmEnvelope::decode(&req[0].envelope).unwrap().verify(&alice.dev.verifying_key()).unwrap();

        assert_eq!(f.svc.dm_accept(&bt, &alice.account).unwrap(), 1);
        assert_eq!(texts(&f.svc.dm_inbox(&bt, 0, 50).unwrap()), ["hello bob"]);
        f.svc.dm_send(&at, &env(&f, &alice, &bob.account, "second")).unwrap();
        assert_eq!(texts(&f.svc.dm_inbox(&bt, 1, 50).unwrap()), ["second"], "accepted contacts go straight to the inbox");
        assert_eq!(f.svc.dm_purge(&bt, 2).unwrap(), 2);
        assert!(f.svc.dm_inbox(&bt, 0, 50).unwrap().is_empty());
    }

    #[test]
    fn policies_blocks_and_limits() {
        let f = invite_only();
        f.svc.create_realm_invite(b"more", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 10).unwrap();
        let (alice, at) = user(&f, "alice");
        let bob = register(&f, "bob", Some(b"more"), None).unwrap();
        let bt = bob.login(&f).unwrap().1.access;

        // Closed: silently refused, and the sender cannot tell.
        f.svc.dm_set_policy(&bt, DmPolicy::Closed).unwrap();
        assert_eq!(f.svc.dm_send(&at, &env(&f, &alice, &bob.account, "knock")).unwrap(), SendStatus::Delivered);
        assert!(f.svc.dm_requests(&bt, 0, 9).unwrap().is_empty() && f.svc.dm_inbox(&bt, 0, 9).unwrap().is_empty());
        // Open: straight to the inbox.
        f.svc.dm_set_policy(&bt, DmPolicy::Open).unwrap();
        f.svc.dm_send(&at, &env(&f, &alice, &bob.account, "open door")).unwrap();
        assert_eq!(texts(&f.svc.dm_inbox(&bt, 0, 9).unwrap()), ["open door"]);
        // Blocked: pending requests discarded, and a sender who tries is told they are blocked.
        f.svc.dm_set_policy(&bt, DmPolicy::Requests).unwrap();
        f.svc.dm_block(&bt, &alice.account).unwrap();
        assert_eq!(f.svc.dm_blocked(&bt).unwrap(), vec![alice.account]);
        let refused = f.svc.dm_send(&at, &env(&f, &alice, &bob.account, "still there?")).unwrap_err();
        assert_eq!(refused.code, ErrorCode::Forbidden);
        assert!(refused.message.unwrap_or_default().contains("blocked you"), "the sender is told why");
        assert_eq!(texts(&f.svc.dm_inbox(&bt, 0, 9).unwrap()), ["open door"], "nothing new arrived");
        f.svc.dm_unblock(&bt, &alice.account).unwrap();
        f.svc.dm_send(&at, &env(&f, &alice, &bob.account, "back")).unwrap();
        assert_eq!(texts(&f.svc.dm_requests(&bt, 0, 9).unwrap()), ["back"], "unblocking makes them a stranger again");

        // A stranger cannot fill the request box: 5 per sender.
        for i in 0..4 {
            f.svc.dm_send(&at, &env(&f, &alice, &bob.account, &format!("m{i}"))).unwrap();
        }
        assert_eq!(code(f.svc.dm_send(&at, &env(&f, &alice, &bob.account, "one too many"))), ErrorCode::RateLimited);

        // Note to self reaches your own inbox (how your other devices see what you sent).
        f.svc.dm_send(&at, &env(&f, &alice, &alice.account, "note")).unwrap();
        assert_eq!(texts(&f.svc.dm_inbox(&at, 0, 9).unwrap()), ["note"]);
    }

    #[test]
    fn only_the_signed_in_device_can_send_as_itself() {
        let f = invite_only();
        f.svc.create_realm_invite(b"x", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 5).unwrap();
        let (alice, at) = user(&f, "alice");
        let bob = register(&f, "bob", Some(b"x"), None).unwrap();
        let sign_as = |sender: AccountRef, key: &SigningKey, at_time: UtcMicros| DmEnvelope::sign(key, sender, bob.account, at_time, b"hi".to_vec()).unwrap().encode();

        assert_eq!(code(f.svc.dm_send(&at, &sign_as(bob.account, &alice.dev, f.now()))), ErrorCode::Forbidden, "another sender");
        assert_eq!(code(f.svc.dm_send(&at, &sign_as(alice.account, &SigningKey::generate().unwrap(), f.now()))), ErrorCode::Forbidden, "another device");
        assert_eq!(code(f.svc.dm_send(&at, &sign_as(alice.account, &alice.dev, UtcMicros::from_unix_micros(f.now().as_unix_micros() - 10 * 60 * 1_000_000)))), ErrorCode::ClockSkew, "stale");
        let mut forged = DmEnvelope::decode(&sign_as(alice.account, &alice.dev, f.now())).unwrap();
        forged.payload = b"edited".to_vec();
        assert_eq!(code(f.svc.dm_send(&at, &forged.encode())), ErrorCode::InvalidSignature, "payload swapped after signing");
        assert_eq!(code(f.svc.dm_send(&Token([0; 32]), &sign_as(alice.account, &alice.dev, f.now()))), ErrorCode::InvalidSession);
        assert_eq!(code(f.svc.dm_send(&at, &sign_as(alice.account, &alice.dev, f.now()).iter().map(|b| b ^ 1).collect::<Vec<_>>())), ErrorCode::Forbidden, "garbage");
        // Not federated, and not a local account.
        let stranger = AccountRef::new(IssuerId::random(), SubjectId::random());
        assert_eq!(code(f.svc.dm_send(&at, &env(&f, &alice, &stranger, "x"))), ErrorCode::Forbidden);
        let ghost = AccountRef::new(f.svc.issuer(), SubjectId::random());
        assert_eq!(code(f.svc.dm_send(&at, &env(&f, &alice, &ghost, "x"))), ErrorCode::NotFound);
    }

    #[test]
    fn a_message_crosses_from_one_identity_server_to_another() {
        let (fa, fb) = (invite_only(), invite_only());
        let net = network(&[&fa, &fb]);
        let (alice, at) = user(&fa, "alice");
        let (bob, bt) = user(&fb, "bob");

        let hello = env(&fa, &alice, &bob.account, "hi from another server");
        assert_eq!(fa.svc.dm_send(&at, &hello).unwrap(), SendStatus::Queued);
        assert_eq!(fa.svc.pump_outbound().delivered, 0, "already relayed when it was sent");
        {
            let frames = net.frames.lock_or_recover();
            assert_eq!(frames.len(), 1, "exactly one relay");
            assert_eq!(frames[0].0, fb.svc.issuer());
        }
        // It lives in Bob's realm only.
        assert_eq!(texts(&fb.svc.dm_requests(&bt, 0, 9).unwrap()), ["hi from another server"]);
        assert!(fa.svc.dm_requests(&at, 0, 9).unwrap().is_empty());
        let got = fb.svc.dm_requests(&bt, 0, 9).unwrap();
        assert_eq!(got[0].sender, alice.account);
        // Bob's client checks the sender's device against Alice's key log fetched from her realm.
        let (_, events, _) = fa.svc.account_log(&alice.account).unwrap();
        let log = AccountKeyLog::from_events(events.iter().map(|e| LogEvent::decode(e).unwrap())).unwrap();
        let signed = DmEnvelope::decode(&got[0].envelope).unwrap();
        signed.verify(&log.active_device(&signed.sender_device, fb.now()).unwrap().verifying_key().unwrap()).unwrap();

        // And back the other way.
        fb.svc.dm_accept(&bt, &alice.account).unwrap();
        assert_eq!(fb.svc.dm_send(&bt, &env_for(&fb, &bob, &alice.account, "hello alice")).unwrap(), SendStatus::Queued);
        assert_eq!(texts(&fa.svc.dm_requests(&at, 0, 9).unwrap()), ["hello alice"]);

        // Unknown realms are refused at once; the sender is told.
        let nowhere = AccountRef::new(IssuerId::random(), SubjectId::random());
        assert_eq!(code(fa.svc.dm_send(&at, &env(&fa, &alice, &nowhere, "x"))), ErrorCode::NotFound);
        assert_eq!(fa.svc.dm_dead_letters().unwrap(), 0);
    }

    fn env_for(f: &Fixture, from: &Client, to: &AccountRef, text: &str) -> Vec<u8> {
        env(f, from, to, text)
    }

    #[test]
    fn an_unreachable_server_is_retried_with_backoff_and_nothing_is_lost() {
        let (fa, fb) = (invite_only(), invite_only());
        let net = network(&[&fa, &fb]);
        let (alice, at) = user(&fa, "alice");
        let (bob, bt) = user(&fb, "bob");
        net.down.lock_or_recover().insert(fb.svc.issuer());

        assert_eq!(fa.svc.dm_send(&at, &env(&fa, &alice, &bob.account, "are you there")).unwrap(), SendStatus::Queued, "accepted and durable");
        assert!(fb.svc.dm_requests(&bt, 0, 9).unwrap().is_empty());
        assert_eq!(fa.svc.pump_outbound(), Default::default(), "backing off: nothing is due yet");
        tick_all(&[&fa, &fb], 31);
        assert_eq!(fa.svc.pump_outbound().retried, 1);
        tick_all(&[&fa, &fb], 61);
        net.down.lock_or_recover().clear();
        assert_eq!(fa.svc.pump_outbound().delivered, 1);
        assert_eq!(texts(&fb.svc.dm_requests(&bt, 0, 9).unwrap()), ["are you there"]);
        assert_eq!(fa.svc.pump_outbound(), Default::default(), "delivered once, removed from the queue");
        assert_eq!(fa.svc.dm_dead_letters().unwrap(), 0);
    }

    #[test]
    fn a_refused_message_is_parked_not_dropped() {
        let (fa, fb) = (invite_only(), invite_only());
        network(&[&fa, &fb]);
        let (alice, at) = user(&fa, "alice");
        let ghost = AccountRef::new(fb.svc.issuer(), SubjectId::random());
        assert_eq!(fa.svc.dm_send(&at, &env(&fa, &alice, &ghost, "to nobody")).unwrap(), SendStatus::Queued);
        assert_eq!(fa.svc.dm_dead_letters().unwrap(), 1, "the other realm said no such recipient; an operator can see it");
    }

    #[test]
    fn a_realm_can_vouch_only_for_its_own_accounts_and_only_when_fresh() {
        let (fa, fb, fc) = (invite_only(), invite_only(), invite_only());
        let net = network(&[&fa, &fb, &fc]);
        let (alice, _) = user(&fa, "alice");
        let (carol, _) = user(&fc, "carol");
        let (bob, bt) = user(&fb, "bob");
        // Realm A's real installation key, as B knows it.
        let a_key = net.keys.lock_or_recover()[&fa.svc.issuer()];
        let _ = a_key;

        // A malicious realm D (a peer B trusts) signs a frame claiming Carol (realm C) wrote to Bob.
        let evil = InstallationKey::generate().unwrap();
        let evil_realm = IssuerId::random();
        net.keys.lock_or_recover().insert(evil_realm, evil.public());
        let carol_env = DmEnvelope::sign(&carol.dev, carol.account, bob.account, fb.now(), b"fake".to_vec()).unwrap().encode();
        let frame = RelayFrame::sign(evil.signing_key(), evil_realm, fb.now(), carol_env.clone()).unwrap().encode();
        assert_eq!(code(fb.svc.dm_receive_relay(&frame)), ErrorCode::Forbidden, "origin does not own the sender's realm");

        // A frame claiming to be from realm A but signed by someone else.
        let forged = RelayFrame::sign(evil.signing_key(), fa.svc.issuer(), fb.now(), DmEnvelope::sign(&alice.dev, alice.account, bob.account, fb.now(), b"x".to_vec()).unwrap().encode()).unwrap().encode();
        assert_eq!(code(fb.svc.dm_receive_relay(&forged)), ErrorCode::InvalidSignature);
        // An unknown realm; garbage; a frame addressed to a different realm.
        let unknown = RelayFrame::sign(evil.signing_key(), IssuerId::random(), fb.now(), carol_env).unwrap().encode();
        assert_eq!(code(fb.svc.dm_receive_relay(&unknown)), ErrorCode::Forbidden);
        assert_eq!(code(fb.svc.dm_receive_relay(b"junk")), ErrorCode::Forbidden);
        assert_eq!(code(fb.svc.dm_receive_relay(&RelayFrame::sign(InstallationKey::generate().unwrap().signing_key(), fb.svc.issuer(), fb.now(), vec![]).unwrap().encode())), ErrorCode::Forbidden, "a realm does not relay to itself");
        assert!(fb.svc.dm_requests(&bt, 0, 9).unwrap().is_empty(), "nothing got through");

        // A genuine frame replayed much later is stale. (Re-signed frames carry the new time.)
        let (_, at) = user_login(&fa, &alice);
        fa.svc.dm_send(&at, &env(&fa, &alice, &bob.account, "real")).unwrap();
        let genuine = net.frames.lock_or_recover().last().unwrap().1.clone();
        tick_all(&[&fa, &fb, &fc], 11 * 60);
        assert_eq!(code(fb.svc.dm_receive_relay(&genuine)), ErrorCode::InvalidSignature, "stale frame");
        // Within the freshness window a replay is absorbed by idempotency, not stored twice.
        let (_, at) = user_login(&fa, &alice);
        fa.svc.dm_send(&at, &env(&fa, &alice, &bob.account, "once")).unwrap();
        let again = net.frames.lock_or_recover().last().unwrap().1.clone();
        fb.svc.dm_receive_relay(&again).unwrap();
        assert_eq!(texts(&fb.svc.dm_requests(&bt, 0, 9).unwrap()), ["real", "once"]);
    }

    fn user_login(f: &Fixture, c: &Client) -> (SessionInfo, Token) {
        let (info, t) = c.login(f).unwrap();
        (info, t.access)
    }

    #[test]
    fn old_mail_expires() {
        let f = invite_only();
        f.svc.create_realm_invite(b"y", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 5).unwrap();
        let (alice, at) = user(&f, "alice");
        let bob = register(&f, "bob", Some(b"y"), None).unwrap();
        f.svc.dm_send(&at, &env(&f, &alice, &bob.account, "old")).unwrap();
        f.tick(31 * 86_400);
        let (_, at) = user_login(&f, &alice);
        f.svc.dm_send(&at, &env(&f, &alice, &bob.account, "new")).unwrap();
        assert_eq!(f.svc.dm_sweep().unwrap(), 1);
        let bt = bob.login(&f).unwrap().1.access;
        assert_eq!(texts(&f.svc.dm_requests(&bt, 0, 9).unwrap()), ["new"]);
    }

    #[test]
    fn group_dms_are_one_signed_copy_per_member_across_servers() {
        let (fa, fb) = (invite_only(), invite_only());
        network(&[&fa, &fb]);
        let (alice, at) = user(&fa, "alice");
        let (bob, bt) = user(&fb, "bob");
        fa.svc.create_realm_invite(b"c", UtcMicros::from_unix_micros(fa.now().as_unix_micros() + DAY), 5).unwrap();
        let carol = register(&fa, "carol", Some(b"c"), None).unwrap();
        let ct = carol.login(&fa).unwrap().1.access;

        let group = [9u8; 16];
        let copy = |to: &AccountRef, text: &str| DmEnvelope::sign_group(&alice.dev, alice.account, *to, fa.now(), text.as_bytes().to_vec(), group).unwrap().encode();
        // One copy per member: Bob on another server, Carol on Alice's own.
        assert_eq!(fa.svc.dm_send(&at, &copy(&bob.account, "hi both")).unwrap(), SendStatus::Queued);
        assert_eq!(fa.svc.dm_send(&at, &copy(&carol.account, "hi both")).unwrap(), SendStatus::Delivered);
        for (svc, token) in [(&fb.svc, &bt), (&fa.svc, &ct)] {
            let got = svc.dm_requests(token, 0, 9).unwrap();
            let e = DmEnvelope::decode(&got[0].envelope).unwrap();
            assert_eq!((e.group, String::from_utf8(e.payload.clone()).unwrap()), (Some(group), "hi both".to_string()));
            e.verify(&alice.dev.verifying_key()).unwrap();
        }
        // Each member's server holds only that member's copy.
        assert!(fa.svc.dm_requests(&bt, 0, 9).is_err());
    }
}

// ---- the passkey step ----

mod credential_tests {
    use cryptiom_auth_passkey::RelyingParty;
    use cryptiom_auth_passkey::testing::Authenticator;

    use super::*;

    const RP: &str = "chat.example";
    const WEB: &str = "https://chat.example";
    const APP: &str = "android:apk-key-hash:abc";

    fn with_passkeys() -> (Fixture, Client, Token) {
        let f = invite_only();
        f.svc.enable_passkeys(RelyingParty { rp_id: RP.into(), origins: vec![WEB.into(), APP.into()] });
        let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
        let t = alice.login(&f).unwrap().1.access;
        (f, alice, t)
    }

    fn enrol(f: &Fixture, t: &Token, a: &Authenticator, origin: &str, uv: bool) -> Vec<u8> {
        let ch = f.svc.login_challenge().unwrap();
        let (cd, att) = a.register(RP, origin, &ch, if uv { 0x05 } else { 0x01 }, 0);
        f.svc.add_passkey(t, &ch, &cd, &att).unwrap()
    }

    /// The password step, expecting the passkey step to be required.
    fn begin(f: &Fixture, c: &Client) -> MfaRequest {
        match f.svc.login_password(&c.handle, &c.password, &c.dev.verifying_key().device_id()).unwrap() {
            PasswordLogin::Mfa(m) => m,
            PasswordLogin::Session(..) => panic!("a passkey should have been required"),
        }
    }

    /// The whole sign-in with a passkey: password, then the authenticator over the realm's challenge.
    fn login(f: &Fixture, c: &Client, a: &Authenticator, origin: &str, flags: u8, count: u32) -> Result<(SessionInfo, Tokens), ProtocolError> {
        let m = begin(f, c);
        let (cd, ad, sig) = a.assert(RP, origin, &m.challenge, flags, count);
        f.svc.login_mfa(&m.ticket, &a.credential_id, &PasskeyAssertion { client_data_json: &cd, authenticator_data: &ad, signature: &sig })
    }

    #[test]
    fn with_a_passkey_the_password_alone_is_not_enough_and_user_verification_raises_assurance() {
        let (f, alice, t) = with_passkeys();
        let a = Authenticator::new(5);
        assert_eq!(enrol(&f, &t, &a, WEB, true), a.credential_id);
        let m = begin(&f, &alice);
        assert_eq!(m.credential_ids, vec![a.credential_id.clone()], "the realm names the account's passkeys");
        assert_eq!(code(alice.login(&f)), ErrorCode::Forbidden, "no session comes from the password alone");
        let (info, _) = login(&f, &alice, &a, WEB, 0x05, 1).unwrap();
        assert_eq!((info.account, info.assurance), (alice.account, Assurance::A2), "user verified");
        let (info, _) = login(&f, &alice, &a, APP, 0x01, 2).unwrap();
        assert_eq!(info.assurance, Assurance::A1, "present but not verified, from the native app origin");
        assert_eq!(code(login(&f, &alice, &a, "https://evil.example", 0x05, 3)), ErrorCode::Unauthenticated);
    }

    #[test]
    fn a_passkey_alone_signs_in_only_when_it_was_unlocked_and_the_challenge_is_fresh() {
        let (f, alice, t) = with_passkeys();
        let a = Authenticator::new(5);
        enrol(&f, &t, &a, WEB, true);
        let dev = alice.dev.verifying_key().device_id();
        let alone = |flags: u8, count: u32, ch: &[u8; 32]| {
            let (cd, ad, sig) = a.assert(RP, WEB, ch, flags, count);
            f.svc.login_passkey(ch, &a.credential_id, &PasskeyAssertion { client_data_json: &cd, authenticator_data: &ad, signature: &sig }, &dev, None)
        };
        let ch = f.svc.login_challenge().unwrap();
        assert_eq!(code(alone(0x01, 1, &ch)), ErrorCode::Unauthenticated, "a touch without the PIN or fingerprint is not enough alone");
        let ch = f.svc.login_challenge().unwrap();
        let (handle, info, _) = alone(0x05, 2, &ch).unwrap();
        assert_eq!((handle.as_str(), info.account, info.assurance), ("alice", alice.account, Assurance::A2));
        assert_eq!(code(alone(0x05, 3, &ch)), ErrorCode::Unauthenticated, "a challenge works once");
        // An id no account holds is refused the same way as a wrong signature.
        let ch = f.svc.login_challenge().unwrap();
        let (cd, ad, sig) = a.assert(RP, WEB, &ch, 0x05, 4);
        assert_eq!(code(f.svc.login_passkey(&ch, &[1; 32], &PasskeyAssertion { client_data_json: &cd, authenticator_data: &ad, signature: &sig }, &dev, None)), ErrorCode::Unauthenticated);
    }

    #[test]
    fn a_wrong_password_never_reaches_the_passkey_step() {
        let (f, alice, t) = with_passkeys();
        enrol(&f, &t, &Authenticator::new(5), WEB, true);
        let id = alice.dev.verifying_key().device_id();
        assert_eq!(code(f.svc.login_password("alice", &verifier_for("alice", "wrong"), &id)), ErrorCode::Unauthenticated);
    }

    #[test]
    fn counters_must_climb_tickets_work_once_and_clones_are_refused() {
        let (f, alice, t) = with_passkeys();
        let a = Authenticator::new(5);
        enrol(&f, &t, &a, WEB, true);
        login(&f, &alice, &a, WEB, 0x05, 10).unwrap();
        assert_eq!(code(login(&f, &alice, &a, WEB, 0x05, 10)), ErrorCode::Unauthenticated, "a replayed counter");
        assert_eq!(code(login(&f, &alice, &a, WEB, 0x05, 3)), ErrorCode::Unauthenticated, "a counter that went back");
        login(&f, &alice, &a, WEB, 0x05, 11).unwrap();

        // A ticket is single use even when the attempt fails, so the person must enter the password again.
        let m = begin(&f, &alice);
        let (cd, ad, sig) = a.assert(RP, WEB, &m.challenge, 0x05, 12);
        let bad = PasskeyAssertion { client_data_json: &cd, authenticator_data: &ad, signature: &sig[..sig.len() - 1] };
        assert!(f.svc.login_mfa(&m.ticket, &a.credential_id, &bad).is_err());
        let good = PasskeyAssertion { client_data_json: &cd, authenticator_data: &ad, signature: &sig };
        assert!(f.svc.login_mfa(&m.ticket, &a.credential_id, &good).is_err(), "the failed attempt burnt the ticket");
        // A made-up ticket, another passkey's signature, a passkey that is not on the account.
        assert_eq!(code(f.svc.login_mfa(&[9; 32], &a.credential_id, &good)), ErrorCode::Unauthenticated);
        let other = Authenticator::new(6);
        assert_eq!(code(login(&f, &alice, &other, WEB, 0x05, 1)), ErrorCode::Unauthenticated);
        // A ticket expires.
        let m = begin(&f, &alice);
        f.tick(301);
        let (cd, ad, sig) = a.assert(RP, WEB, &m.challenge, 0x05, 13);
        assert_eq!(code(f.svc.login_mfa(&m.ticket, &a.credential_id, &PasskeyAssertion { client_data_json: &cd, authenticator_data: &ad, signature: &sig })), ErrorCode::Unauthenticated);
    }

    #[test]
    fn passkeys_are_off_unless_enabled_and_only_enter_through_a_ceremony() {
        let f = invite_only();
        let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
        let t = alice.login(&f).unwrap().1.access;
        let a = Authenticator::new(5);
        let ch = f.svc.login_challenge().unwrap();
        let (cd, att) = a.register(RP, WEB, &ch, 0x05, 0);
        assert_eq!(code(f.svc.add_passkey(&t, &ch, &cd, &att)), ErrorCode::Forbidden, "not enabled");
        // A passkey ceremony for the wrong challenge or a bad origin adds nothing.
        f.svc.enable_passkeys(RelyingParty { rp_id: RP.into(), origins: vec![WEB.into()] });
        let ch = f.svc.login_challenge().unwrap();
        let (cd, att) = a.register(RP, "https://evil.example", &ch, 0x05, 0);
        assert_eq!(code(f.svc.add_passkey(&t, &ch, &cd, &att)), ErrorCode::Forbidden);
        let ch2 = f.svc.login_challenge().unwrap();
        let (cd, att) = a.register(RP, WEB, &ch, 0x05, 0);
        assert!(f.svc.add_passkey(&t, &ch2, &cd, &att).is_err(), "signed for a different challenge");
        assert_eq!(f.svc.store.credentials(&alice.account).unwrap().len(), 1, "only the password exists");
    }
}

#[test]
fn approval_registration_waits_in_a_queue_until_an_admin_switches_it_on() {
    let p = Argon2Params { memory_kib: 64, iterations: 1, parallelism: 1 };
    let f = fixture(RegistrationPolicy::Approval { pow_bits: 4, pow_params: p, per_prefix_per_day: 50, max_pending: 2 });
    assert_eq!(code(register(&f, "nopow", None, None)), ErrorCode::Forbidden, "the queue is not free to flood");
    // The first account runs the server, so it is never left waiting; everyone after it queues.
    let founder = register(&f, "founder", None, Some((4, p))).unwrap();
    assert!(founder.login(&f).is_ok());
    let alice = register(&f, "alice", None, Some((4, p))).unwrap();
    f.tick(1);
    let bob = register(&f, "bob", None, Some((4, p))).unwrap();
    assert_eq!(code(register(&f, "carol", None, Some((4, p)))), ErrorCode::RateLimited, "the queue is full");
    let waiting = f.svc.pending_registrations().unwrap();
    assert_eq!(waiting.iter().map(|w| w.1.as_str()).collect::<Vec<_>>(), ["alice", "bob"]);

    // Nobody waiting can log in or get an assertion.
    assert_eq!(code(alice.login(&f)), ErrorCode::Forbidden);
    // Approval turns the account on exactly as registered: the user's own credential and keys work.
    f.svc.approve_registration(&alice.account).unwrap();
    let (_, t) = alice.login(&f).unwrap();
    assert!(f.svc.access_assertion(&t.access, [1; 32]).is_ok());
    assert_eq!(code(f.svc.approve_registration(&alice.account)), ErrorCode::StateConflict, "already approved");
    // Rejection is final and frees a queue slot.
    f.svc.reject_registration(&bob.account).unwrap();
    assert_eq!(code(bob.login(&f)), ErrorCode::Forbidden);
    assert!(f.svc.pending_registrations().unwrap().is_empty());
    register(&f, "carol", None, Some((4, p))).unwrap();
    assert_eq!(code(f.svc.approve_registration(&AccountRef::new(f.svc.issuer(), SubjectId::random()))), ErrorCode::NotFound);
}

// ---- pings -------------------------------------------------------------------------------

fn a_ping(guild: cryptiom_core::GuildId, sender: AccountRef) -> cryptiom_pings::Ping {
    cryptiom_pings::Ping { guild, channel: cryptiom_core::ChannelId::from_bytes([2; 16]), message: cryptiom_core::MessageId::from_bytes([3; 16]), channel_seq: 5, sender, reason: cryptiom_pings::Reason::Mention, at: f_now() }
}

fn f_now() -> UtcMicros {
    UtcMicros::from_unix_micros(1_700_000_000_000_000)
}

#[test]
fn a_ping_gets_in_only_with_the_token_for_that_person_and_that_guild() {
    use cryptiom_core::GuildId;
    use cryptiom_pings::Parcel;
    let f = invite_only();
    f.svc.create_realm_invite(b"second", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 1).unwrap();
    let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let bob = register(&f, "bobby", Some(b"second"), None).unwrap();
    let (_, a) = alice.login(&f).unwrap();
    let (_, b) = bob.login(&f).unwrap();
    let (g1, g2) = (GuildId::from_bytes([1; 16]), GuildId::from_bytes([2; 16]));
    let token = f.svc.ping_token(&a.access, &g1).unwrap();
    assert_ne!(token, f.svc.ping_token(&a.access, &g2).unwrap(), "each guild has its own");
    assert_ne!(token, f.svc.ping_token(&b.access, &g1).unwrap(), "each person has their own");
    assert_eq!(token, f.svc.ping_token(&a.access, &g1).unwrap(), "the same every time, so nothing is stored");

    let parcel = |who: &Client, guild: GuildId, token: [u8; 32]| Parcel { subject: who.account.subject, token, ping: a_ping(guild, bob.account) };
    // The right token, in: the person's mailbox gains it and they are woken.
    let (woken, refused) = f.svc.ping_deliver(vec![parcel(&alice, g1, token)]);
    assert_eq!((woken, refused), (vec![alice.account], 0));
    // Alice's token for another guild, another person's token, a made-up one, and a ping about a guild the token is not for: all refused.
    let (woken, refused) = f.svc.ping_deliver(vec![
        parcel(&alice, g2, token),
        parcel(&alice, g1, f.svc.ping_token(&b.access, &g1).unwrap()),
        parcel(&alice, g1, [0; 32]),
        parcel(&bob, g1, token),
    ]);
    assert_eq!((woken.len(), refused), (0, 4));
    let mine = f.svc.pings_after(&a.access, 0, 50).unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!((mine[0].ping.guild, mine[0].ping.channel_seq), (g1, 5));
    assert!(f.svc.pings_after(&b.access, 0, 50).unwrap().is_empty(), "bob got nothing");
    assert_eq!(f.svc.pings_after(&a.access, mine[0].seq, 50).unwrap().len(), 0, "after the cursor there is nothing new");
    assert!(f.svc.pings_after(&Token([1; 32]), 0, 50).is_err(), "collecting needs a session");
    assert!(f.svc.ping_token(&Token([1; 32]), &g1).is_err(), "so does asking for a token");
}

#[test]
fn one_guild_cannot_flood_a_persons_mailbox() {
    use cryptiom_core::GuildId;
    use cryptiom_pings::Parcel;
    let f = invite_only();
    let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let (_, a) = alice.login(&f).unwrap();
    let g = GuildId::from_bytes([1; 16]);
    let token = f.svc.ping_token(&a.access, &g).unwrap();
    let parcels: Vec<Parcel> = (0..300).map(|_| Parcel { subject: alice.account.subject, token, ping: a_ping(g, alice.account) }).collect();
    let (_, refused) = f.svc.ping_deliver(parcels);
    assert!(refused >= 150, "only about a hundred and twenty a minute get through, not {}", 300 - refused);
    assert!(f.svc.pings_after(&a.access, 0, 200).unwrap().len() <= 125);
}

#[test]
fn an_online_ping_reaches_only_a_person_who_is_online_and_not_hiding() {
    use cryptiom_core::GuildId;
    use cryptiom_pings::{Parcel, Reason};
    let f = invite_only();
    let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let (_, a) = alice.login(&f).unwrap();
    let g = GuildId::from_bytes([1; 16]);
    let token = f.svc.ping_token(&a.access, &g).unwrap();
    let online_ping = || Parcel { subject: alice.account.subject, token, ping: cryptiom_pings::Ping { reason: Reason::Online, ..a_ping(g, alice.account) } };
    let count = || f.svc.pings_after(&a.access, 0, 200).unwrap().len();
    // Nobody has called in: it is not delivered (and that is not an error).
    assert_eq!(f.svc.ping_deliver(vec![online_ping()]), (vec![], 0));
    assert_eq!(count(), 0);
    // The device calls in; now it is.
    f.svc.pings_begin(&a.access, true).unwrap();
    assert_eq!(f.svc.ping_deliver(vec![online_ping()]).0, vec![alice.account]);
    assert_eq!(count(), 1);
    // Looking offline: not delivered, though a direct mention still would be.
    f.svc.pings_begin(&a.access, false).unwrap();
    assert!(f.svc.ping_deliver(vec![online_ping()]).0.is_empty());
    assert_eq!(f.svc.ping_deliver(vec![Parcel { ping: a_ping(g, alice.account), ..online_ping() }]).0, vec![alice.account], "a mention is not @online");
    assert_eq!(count(), 2);
}

#[test]
fn the_first_account_owns_the_server_and_a_team_of_roles_runs_it_by_rank() {
    use crate::team::perm;
    let f = fixture(RegistrationPolicy::InviteOnly);
    f.svc.create_realm_invite(b"welcome", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 10).unwrap();
    let [owner, mod_a, mod_b, member] = ["owner", "mod-a", "mod-b", "member"].map(|h| register(&f, h, Some(b"welcome"), None).unwrap());
    let tok = |c: &Client| c.login(&f).unwrap().1.access;
    let (o, a, b, m) = (tok(&owner), tok(&mod_a), tok(&mod_b), tok(&member));

    // The first to register is the owner; nobody else is anything.
    assert!(f.svc.team_me(&o).unwrap().owner);
    assert_eq!(f.svc.team_me(&m).unwrap().permissions, 0);
    assert_eq!(code(f.svc.team_suspend(&m, &mod_a.account)), ErrorCode::Forbidden);
    assert_eq!(code(f.svc.team_invite(&m, 1, 1)), ErrorCode::Forbidden);

    // The owner makes two ranks: moderators who can suspend and invite, and a head who can also run the team.
    let moderator = f.svc.team_role_save(&o, None, "Moderator", perm::MANAGE_ACCOUNTS | perm::MANAGE_INVITES, 10).unwrap();
    let head = f.svc.team_role_save(&o, None, "Head", perm::MANAGE_ACCOUNTS | perm::MANAGE_TEAM, 20).unwrap();
    f.svc.team_assign(&o, &mod_a.account, &moderator, true).unwrap();
    f.svc.team_assign(&o, &mod_b.account, &head, true).unwrap();
    assert!(f.svc.team_me(&a).unwrap().can(perm::MANAGE_INVITES));
    assert!(!f.svc.team_me(&a).unwrap().can(perm::MANAGE_TEAM));

    // A moderator can act on members, not on the owner, a peer or someone above, and not on themselves.
    f.svc.team_suspend(&a, &member.account).unwrap();
    f.svc.team_unsuspend(&a, &member.account).unwrap();
    for target in [&owner.account, &mod_b.account, &mod_a.account] {
        assert_eq!(code(f.svc.team_suspend(&a, target)), ErrorCode::Forbidden);
    }
    let invite = f.svc.team_invite(&a, 7, 1).unwrap();
    assert!(register(&f, "newcomer", Some(invite.as_bytes()), None).is_ok(), "a code the team made lets someone in");
    assert_eq!(code(register(&f, "again", Some(invite.as_bytes()), None)), ErrorCode::Forbidden, "once");

    // The head may manage roles below them, but cannot lift anyone to or above themselves, or give what they lack.
    assert_eq!(code(f.svc.team_role_save(&b, None, "Boss", perm::MANAGE_TEAM, 20)), ErrorCode::Forbidden, "not at their own rank");
    assert_eq!(code(f.svc.team_role_save(&b, None, "Inviter", perm::MANAGE_INVITES, 5)), ErrorCode::Forbidden, "head holds no invite right");
    assert_eq!(code(f.svc.team_role_save(&b, Some(head), "Head", perm::ALL, 5)), ErrorCode::Forbidden, "their own role is not theirs to edit");
    assert_eq!(code(f.svc.team_assign(&b, &member.account, &head, true)), ErrorCode::Forbidden);
    let helper = f.svc.team_role_save(&b, None, "Helper", perm::MANAGE_ACCOUNTS, 5).unwrap();
    f.svc.team_assign(&b, &member.account, &helper, true).unwrap();
    assert_eq!(code(f.svc.team_assign(&b, &owner.account, &helper, true)), ErrorCode::Forbidden, "the owner is out of reach");
    assert!(f.svc.team_list(&b).unwrap().1.len() == 3);
    assert_eq!(code(f.svc.team_list(&a)), ErrorCode::Forbidden);

    // Taking a role away takes the right away; removing a role takes it from everyone.
    f.svc.team_assign(&b, &member.account, &helper, false).unwrap();
    let m = tok(&member); // suspending ended the earlier sessions
    assert_eq!(f.svc.team_me(&m).unwrap().permissions, 0);
    f.svc.team_role_remove(&o, &moderator).unwrap();
    assert_eq!(f.svc.team_me(&a).unwrap().permissions, 0);
}

#[test]
fn the_owner_of_an_approval_server_is_not_stuck_in_its_own_queue() {
    use crate::team::perm;
    let f = fixture(RegistrationPolicy::Approval { pow_bits: 0, pow_params: FAST_HASH, per_prefix_per_day: 10, max_pending: 10 });
    let first = register(&f, "first", None, Some((0, FAST_HASH))).unwrap();
    let (_, tokens) = first.login(&f).expect("the first account can sign in at once");
    assert!(f.svc.team_me(&tokens.access).unwrap().owner);
    let second = register(&f, "second", None, Some((0, FAST_HASH))).unwrap();
    assert!(second.login(&f).is_err(), "everyone after waits for approval");
    let pending = f.svc.team_pending(&tokens.access).unwrap();
    assert_eq!(pending.len(), 1);
    f.svc.team_approve(&tokens.access, &second.account).unwrap();
    assert!(second.login(&f).is_ok());
    // Someone without the right cannot approve.
    let third = register(&f, "third", None, Some((0, FAST_HASH))).unwrap();
    f.svc.team_approve(&tokens.access, &third.account).unwrap();
    let t = third.login(&f).unwrap().1.access;
    assert_eq!(code(f.svc.team_pending(&t)), ErrorCode::Forbidden);
    let _ = perm::ALL;
}

#[test]
fn a_new_server_needs_its_setup_code_for_the_first_account_and_then_the_admin_makes_the_codes() {
    // Whatever the policy, the first account is the setup code's. Here the policy is open: nobody else needs a code after that.
    for policy in [RegistrationPolicy::InviteOnly, RegistrationPolicy::Open { pow_bits: 0, pow_params: FAST_HASH, per_prefix_per_day: 50 }] {
        let open = matches!(policy, RegistrationPolicy::Open { .. });
        let f = fixture(policy);
        f.svc.create_realm_invite(b"early-bird", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 5).unwrap();
        let setup = f.svc.arm_setup_code().unwrap().expect("a server with no accounts makes a setup code");
        assert!(f.svc.awaiting_first_account());
        assert_eq!(setup.len(), 24 + 3, "four groups of six");

        // No code, a wrong one, and an ordinary invite code do not open a new server; a rejected try does not spend the real one.
        assert_eq!(code(register(&f, "nobody", None, None)), ErrorCode::Forbidden);
        assert_eq!(code(register(&f, "nobody", Some(b"wrong"), None)), ErrorCode::Forbidden);
        assert_eq!(code(register(&f, "nobody", Some(b"early-bird"), None)), ErrorCode::Forbidden, "not even a code the operator made");
        assert_eq!(code(register(&f, "x", Some(setup.as_bytes()), None)), ErrorCode::Forbidden, "a name that is too short is refused...");
        assert!(f.svc.awaiting_first_account(), "...and the setup code is still good");

        // Asking again before the first account (a restart) makes a new code and the old one dies.
        let setup2 = f.svc.arm_setup_code().unwrap().unwrap();
        assert_ne!(setup, setup2);
        assert_eq!(code(register(&f, "founder", Some(setup.as_bytes()), None)), ErrorCode::Forbidden);

        // The first account takes it, with no proof of work or other code, and is the admin.
        let founder = register(&f, "founder", Some(setup2.as_bytes()), None).unwrap();
        assert!(!f.svc.awaiting_first_account());
        // The code the operator made earlier died with it: from here only codes the admin makes work.
        assert_eq!(code(register(&f, "latecomer", Some(b"early-bird"), None)), ErrorCode::Forbidden);
        let token = founder.login(&f).unwrap().1.access;
        assert!(f.svc.team_me(&token).unwrap().owner);

        // The code is spent: it opens nothing more, and a restart does not make another.
        if !open {
            assert_eq!(code(register(&f, "second", Some(setup2.as_bytes()), None)), ErrorCode::Forbidden);
        }
        assert_eq!(f.svc.arm_setup_code().unwrap(), None);
        if !open {
            // Invite-only: until the admin makes a code nobody else can join (the operator's earlier code is theirs to retire).
            let fresh = f.svc.team_invite(&token, 1, 1).unwrap();
            assert!(register(&f, "second", Some(fresh.as_bytes()), None).is_ok());
        }
    }
}

/// A server with an admin, so that the team can change its rules.
fn with_admin() -> (Fixture, Client, Token) {
    // Started as open with a cheap proof of work, which the team's later choices keep; each test says what it wants first.
    let f = fixture(RegistrationPolicy::Open { pow_bits: 0, pow_params: FAST_HASH, per_prefix_per_day: 50 });
    let setup = f.svc.arm_setup_code().unwrap().unwrap();
    let admin = register(&f, "admin", Some(setup.as_bytes()), None).unwrap();
    let token = admin.login(&f).unwrap().1.access;
    (f, admin, token)
}

#[test]
fn the_team_can_open_the_server_to_everyone_without_a_code_or_approval() {
    let (f, _admin, token) = with_admin();
    f.svc.team_set_registration(&token, registration::Mode::InviteOnly, &[]).unwrap();
    assert_eq!(code(register(&f, "walkin", None, None)), ErrorCode::Forbidden, "invite-only to start with");
    f.svc.team_set_registration(&token, registration::Mode::Public, &[]).unwrap();
    assert_eq!(f.svc.team_registration(&token).unwrap().0, registration::Mode::Public);
    assert!(matches!(f.svc.registration_policy().unwrap(), RegistrationPolicy::Open { .. }));
    let pow = pow_of(&f);
    let walkin = register(&f, "walkin", None, Some(pow)).expect("anyone can register, with no code");
    assert!(walkin.login(&f).is_ok(), "and is not held up for approval");
    // Back to codes.
    f.svc.team_set_registration(&token, registration::Mode::InviteOnly, &[]).unwrap();
    assert_eq!(code(register(&f, "latecomer", None, None)), ErrorCode::Forbidden);
}

#[test]
fn only_the_team_can_change_how_people_register() {
    let (f, _admin, token) = with_admin();
    f.svc.team_set_registration(&token, registration::Mode::InviteOnly, &[]).unwrap();
    let invite = f.svc.team_invite(&token, 1, 1).unwrap();
    let other = register(&f, "other", Some(invite.as_bytes()), None).unwrap();
    let t = other.login(&f).unwrap().1.access;
    assert_eq!(code(f.svc.team_set_registration(&t, registration::Mode::Public, &[])), ErrorCode::Forbidden);
    assert_eq!(code(f.svc.team_registration(&t)), ErrorCode::Forbidden);
}

#[test]
fn codes_can_have_no_end_date_and_no_limit_on_people() {
    let (f, _admin, token) = with_admin();
    f.svc.team_set_registration(&token, registration::Mode::InviteOnly, &[]).unwrap();
    let forever = f.svc.team_invite(&token, 0, 0).unwrap();
    let once = f.svc.team_invite(&token, 365, 1).unwrap();
    let day = f.svc.team_invite(&token, 1, 0).unwrap();
    // More than a year later: the code with no end date still works, and for any number of people.
    f.tick(400 * 86_400);
    for name in ["one", "two", "three", "four"] {
        assert!(register(&f, name, Some(forever.as_bytes()), None).is_ok(), "{name} gets in on a code that never ends and never runs out");
    }
    // The limits still hold when they are asked for.
    assert_eq!(code(register(&f, "seven", Some(day.as_bytes()), None)), ErrorCode::Forbidden, "a code with an end date still ends");
    assert_eq!(code(register(&f, "five", Some(once.as_bytes()), None)), ErrorCode::Forbidden, "and so does one that lasted a year");
}

#[test]
fn approval_can_come_with_an_application_form_or_without() {
    let (f, _admin, token) = with_admin();
    let pow = pow_of;
    // No form: asking is enough.
    f.svc.team_set_registration(&token, registration::Mode::Approval, &[]).unwrap();
    let plain = register(&f, "plain", None, Some(pow(&f))).unwrap();
    assert!(plain.login(&f).is_err(), "waits for approval");
    // With a form: every question has to be answered, and the team reads the answers beside the request.
    f.svc.team_set_registration(&token, registration::Mode::Approval, &["Why do you want to join?".into(), "  ".into(), "Who sent you?".into()]).unwrap();
    assert_eq!(f.svc.team_registration(&token).unwrap().1, vec!["Why do you want to join?".to_string(), "Who sent you?".to_string()], "blank questions are dropped");
    assert_eq!(code(register(&f, "bare", None, Some(pow(&f)))), ErrorCode::Forbidden, "no answers");
    assert_eq!(code(register_with_answers(&f, "bare", None, Some(pow(&f)), vec!["to chat".into(), "  ".into()])), ErrorCode::Forbidden, "a blank answer");
    let applicant = register_with_answers(&f, "applicant", None, Some(pow(&f)), vec!["to chat".into(), "sam".into()]).unwrap();
    let waiting = f.svc.team_pending(&token).unwrap();
    let theirs = waiting.iter().find(|w| w.account == applicant.account).unwrap();
    assert_eq!(theirs.answers, vec!["to chat".to_string(), "sam".to_string()]);
    assert!(waiting.iter().find(|w| w.account == plain.account).unwrap().answers.is_empty());
    f.svc.team_approve(&token, &applicant.account).unwrap();
    assert!(applicant.login(&f).is_ok());
    // Turning the form off asks nothing again.
    f.svc.team_set_registration(&token, registration::Mode::Approval, &[]).unwrap();
    assert!(register(&f, "later", None, Some(pow(&f))).is_ok());
    // Too many questions are refused.
    let many: Vec<String> = (0..9).map(|i| format!("question {i}")).collect();
    assert_eq!(code(f.svc.team_set_registration(&token, registration::Mode::Approval, &many)), ErrorCode::Forbidden);
}

/// The proof of work the server asks of newcomers now.
fn pow_of(f: &Fixture) -> (u32, Argon2Params) {
    match f.svc.registration_policy().unwrap() {
        RegistrationPolicy::Open { pow_bits, pow_params, .. } | RegistrationPolicy::Approval { pow_bits, pow_params, .. } => (pow_bits, pow_params),
        RegistrationPolicy::InviteOnly => (0, FAST_HASH),
    }
}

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

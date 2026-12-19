//! Account keys: the log, the vault, recovery and suspension.

use super::*;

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
    // The first account is the server's owner, who is not deleted: someone else is.
    let _owner = register(&f, "owner", Some(b"welcome"), None).unwrap();
    f.svc.create_realm_invite(b"second", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 5).unwrap();
    let alice = register(&f, "alice", Some(b"second"), None).unwrap();
    let (_, t) = alice.login(&f).unwrap();
    f.svc.suspend(&alice.account).unwrap();
    assert!(f.svc.authenticate(&t.access).is_err(), "sessions end");
    assert_eq!(code(alice.login(&f)), ErrorCode::Forbidden);
    f.svc.unsuspend(&alice.account).unwrap();
    let (_, t) = alice.login(&f).unwrap();
    assert!(f.svc.access_assertion(&t.access, [1; 32]).is_ok());
    f.svc.delete(&alice.account).unwrap();
    assert!(f.svc.authenticate(&t.access).is_err());
    // Its name is free once it is deleted, so signing in as it is signing in as nobody: the same answer as for a name that was never taken.
    assert_eq!(code(alice.login(&f)), ErrorCode::Unauthenticated);
    let c = RecoveryCode::parse(&alice.kit.codes[0].display()).unwrap();
    let d = c.derive().unwrap();
    assert_eq!(code(f.svc.recover_start("alice", &d.lookup, &d.auth, [3; 16])), ErrorCode::Unauthenticated, "a deleted account cannot be recovered (and its name is no one's)");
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

#[test]
fn a_computer_that_was_off_for_months_can_still_sign_in_to_renew_but_not_after_years_or_once_revoked() {
    let f = invite_only();
    let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    // A certificate lasts 90 days; the computer was off for 200 days. With the password it still gets in (and renews its certificate), where it used to be locked out for good.
    f.tick(200 * 86_400);
    let (_, t) = alice.login(&f).unwrap();
    assert!(f.svc.authenticate(&t.access).is_ok());
    // Years later it is too late: this computer is added again like a new one.
    f.tick(3 * 365 * 86_400);
    assert_eq!(code(alice.login(&f)), ErrorCode::Unauthenticated);
}

#[test]
fn a_revoked_computer_with_an_old_certificate_never_gets_in_by_the_grace() {
    let f = invite_only();
    let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let (_, t) = alice.login(&f).unwrap();
    let mut log = alice.log.clone();
    log.revoke_device(&alice.ark, alice.dev.verifying_key().device_id(), f.now()).unwrap();
    f.svc.append_log_event(&t.access, &log.events().last().unwrap().encode()).unwrap();
    f.tick(200 * 86_400);
    assert_eq!(code(alice.login(&f)), ErrorCode::Unauthenticated);
}

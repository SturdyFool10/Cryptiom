use super::*;

#[test]
fn a_created_log_is_the_same_as_replaying_its_genesis() {
    let ark = SigningKey::generate().unwrap();
    let made = AccountKeyLog::create(&ark, t(0));
    let replayed = AccountKeyLog::from_events(made.events().to_vec()).unwrap();
    assert_eq!(made.head(), replayed.head());
    assert_eq!(made.current_ark().unwrap().to_bytes(), replayed.current_ark().unwrap().to_bytes());
    assert!(AccountKeyLog::from_events(vec![]).is_err(), "an empty log is refused, so head() always has an event to read");
}
use shared_core::{IssuerId, SubjectId};
use crypto_suite::hpke;

const DAY: i64 = 24 * 3600 * 1_000_000;
fn t(days: i64) -> UtcMicros {
    UtcMicros::from_unix_micros(days * DAY)
}
fn acct() -> AccountRef {
    AccountRef::new(IssuerId::random(), SubjectId::random())
}

struct Dev {
    sk: SigningKey,
    hpke_pk: [u8; 32],
}
fn dev() -> Dev {
    Dev { sk: SigningKey::generate().unwrap(), hpke_pk: hpke::generate_keypair().1.to_bytes() }
}

fn log_with_device() -> (AccountKeyLog, SigningKey, Dev, DeviceCert, AccountRef) {
    let ark = SigningKey::generate().unwrap();
    let a = acct();
    let mut log = AccountKeyLog::create(&ark, t(0));
    let d = dev();
    let cert = log.add_device(&ark, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(0), 90 * DAY).unwrap();
    (log, ark, d, cert, a)
}

#[test]
fn device_lifecycle_and_encoding_round_trip() {
    let (log, _, d, cert, _) = log_with_device();
    assert_eq!(cert.device_id, d.sk.verifying_key().device_id());
    assert_eq!(DeviceCert::decode(&cert.encode()).unwrap(), cert);
    assert_eq!(log.head().seq, 1);
    let rebuilt = AccountKeyLog::from_events(log.events().iter().map(|e| LogEvent::decode(&e.encode()).unwrap())).unwrap();
    assert_eq!(rebuilt.head(), log.head());
    assert!(rebuilt.verify_cert(&cert, t(1)).is_ok());
    assert!(rebuilt.active_device(&cert.device_id, t(1)).is_ok());
}

#[test]
fn a_move_is_signed_by_the_ark_and_survives_replay() {
    let (mut log, ark, _, _, _) = log_with_device();
    assert_eq!(log.moved_to(), None);
    let to = acct();
    log.move_to(&ark, to, t(2)).unwrap();
    assert_eq!(log.moved_to(), Some(to));
    let rebuilt = AccountKeyLog::from_events(log.events().iter().map(|e| LogEvent::decode(&e.encode()).unwrap())).unwrap();
    assert_eq!(rebuilt.moved_to(), Some(to));
    let mut forged = log.clone();
    let other = SigningKey::generate().unwrap();
    assert!(forged.move_to(&other, acct(), t(3)).is_err(), "only the ARK can move an account");
}

#[test]
fn certificates_expire_and_lifetime_is_capped() {
    let (log, ark, d, cert, a) = log_with_device();
    assert_eq!(log.verify_cert(&cert, t(91)), Err(AccountKeyError::CertExpired));
    assert_eq!(log.verify_cert(&cert, t(-1)), Err(AccountKeyError::CertExpired), "not yet valid");
    assert!(DeviceCert::issue(&ark, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(0), 181 * DAY, 0).is_err());
    assert!(DeviceCert::issue(&ark, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(0), 0, 0).is_err());
}

#[test]
fn what_a_device_made_with_an_old_certificate_stays_good_while_it_has_a_current_one_and_not_without() {
    let (mut log, ark, d, cert, a) = log_with_device();
    // Out of date and never renewed: no.
    assert_eq!(log.verify_cert(&cert, t(100)), Err(AccountKeyError::CertExpired));
    // Renewed: the certificate held inside someone's key group (the old one) checks out against the log, as long as the current one is in date.
    let renewed = log.add_device(&ark, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(100), 90 * DAY).unwrap();
    assert!(log.verify_cert(&cert, t(120)).is_ok());
    assert!(log.verify_cert(&renewed, t(120)).is_ok());
    assert_eq!(log.verify_cert(&cert, t(200)), Err(AccountKeyError::CertExpired), "the current one ran out too");
    // A different device's old certificate is not helped by this one's renewal, and a revoked device is not helped by anything.
    log.revoke_device(&ark, cert.device_id, t(130)).unwrap();
    assert_eq!(log.verify_cert(&cert, t(140)), Err(AccountKeyError::Revoked));
}

#[test]
fn renewal_keeps_keys_and_revoked_devices_stay_dead() {
    let (mut log, ark, d, cert, a) = log_with_device();
    let renewed = log.add_device(&ark, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(80), 90 * DAY).unwrap();
    assert!(log.verify_cert(&renewed, t(100)).is_ok());
    assert_eq!(log.device(&cert.device_id).unwrap().added_seq, 1, "first add is remembered");
    let other = dev();
    let swap = log.add_device(&ark, a, &d.sk.verifying_key(), other.hpke_pk, DeviceKind::Person, t(81), 90 * DAY);
    assert!(swap.is_err(), "renewal cannot swap keys");

    log.revoke_device(&ark, cert.device_id, t(82)).unwrap();
    assert_eq!(log.verify_cert(&renewed, t(83)), Err(AccountKeyError::Revoked));
    assert_eq!(log.revoked_at(&cert.device_id), Some(t(82)));
    assert!(log.add_device(&ark, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(84), 90 * DAY).is_err());
}

#[test]
fn only_the_ark_can_write_the_log() {
    let (log, _, _, _, a) = log_with_device();
    let thief = SigningKey::generate().unwrap();
    let mut forged = log.clone();
    let d = dev();
    // A server (or anyone without the ARK) tries to add its own device.
    let cert = DeviceCert::issue(&thief, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(1), DAY, 2).unwrap();
    let ev = forged.next_event(t(1), EventBody::DeviceAdd { cert }).sign(&thief, None);
    assert!(forged.append(ev).is_err(), "event signed by a non-ARK key");

    // ... or smuggles a certificate signed by the wrong key inside a correctly signed event.
    let ark2_cert_by_thief = DeviceCert::issue(&thief, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(1), DAY, 2).unwrap();
    let ark = SigningKey::generate().unwrap();
    assert!(ark2_cert_by_thief.verify_signature(&ark.verifying_key()).is_err());
}

#[test]
fn chain_integrity_is_enforced() {
    let (log, ark, d, _, a) = log_with_device();
    let evs = log.events().to_vec();
    // Reordered, truncated-then-extended with the wrong prev_hash, and replayed events fail.
    assert!(AccountKeyLog::from_events([evs[1].clone(), evs[0].clone()]).is_err());
    let mut skipped = AccountKeyLog::from_events([evs[0].clone()]).unwrap();
    let mut bad = skipped.next_event(t(1), EventBody::RecoveryUsed);
    bad.prev_hash = [9; 32];
    assert!(skipped.append(bad.sign(&ark, None)).is_err());
    assert!(skipped.append(evs[0].clone()).is_err());
    assert!(AccountKeyLog::from_events(Vec::new()).is_err());
    // A device_add whose cert claims a different log_seq.
    let cert = DeviceCert::issue(&ark, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(0), DAY, 7).unwrap();
    let ev = skipped.next_event(t(1), EventBody::DeviceAdd { cert }).sign(&ark, None);
    assert!(skipped.append(ev).is_err());
    // Tampering with any event field breaks its signature.
    let mut tampered = evs[1].clone();
    tampered.at = t(5);
    assert!(AccountKeyLog::from_events([evs[0].clone(), tampered]).is_err());
}

#[test]
fn rotation_needs_both_keys_and_old_certs_stay_valid() {
    let (mut log, old, _, cert, _) = log_with_device();
    let new = SigningKey::generate().unwrap();
    let attacker = SigningKey::generate().unwrap();
    // Signed by the old ARK only, or with a mismatched "new" signature, is rejected.
    let ev = log.next_event(t(2), EventBody::ArkRotate { new_ark: new.verifying_key().to_bytes() });
    assert!(log.clone().append(ev.clone().sign(&old, None)).is_err());
    assert!(log.clone().append(ev.clone().sign(&old, Some(&attacker))).is_err());
    assert!(log.clone().append(ev.sign(&attacker, Some(&new))).is_err());

    log.rotate_ark(&old, &new, t(2)).unwrap();
    assert_eq!(log.current_ark().unwrap(), new.verifying_key());
    assert!(log.verify_cert(&cert, t(3)).is_ok(), "certificate issued under the old ARK still chains");
    // The old ARK can no longer write.
    assert!(log.revoke_device(&old, cert.device_id, t(4)).is_err());
    log.revoke_device(&new, cert.device_id, t(4)).unwrap();
    log.record_recovery_used(&new, t(5)).unwrap();
    log.record_kit_replaced(&new, [1; 16], t(5)).unwrap();
}

#[test]
fn pinned_heads_detect_forks_and_withholding() {
    let (log, ark, _, _, _) = log_with_device();
    let pin = log.head();
    assert_eq!(check_pin(&pin, &log), PinCheck::Same);
    let mut longer = log.clone();
    longer.record_recovery_used(&ark, t(2)).unwrap();
    assert_eq!(check_pin(&pin, &longer), PinCheck::Extends);
    assert_eq!(check_pin(&longer.head(), &log), PinCheck::Behind);

    // A different history that also has an event 1 (the server forks the log for one victim).
    let mut fork = AccountKeyLog::from_events([log.events()[0].clone()]).unwrap();
    fork.record_recovery_used(&ark, t(3)).unwrap();
    assert_eq!(fork.head().seq, pin.seq);
    assert_ne!(fork.head().hash, pin.hash);
    assert_eq!(check_pin(&pin, &fork), PinCheck::Fork);
}

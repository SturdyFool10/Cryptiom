use super::*;

fn at(s: i64) -> UtcMicros {
    UtcMicros::from_unix_micros(s * 1_000_000)
}
fn acct() -> AccountRef {
    AccountRef::new(IssuerId::random(), SubjectId::random())
}

#[test]
fn issue_authenticate_and_expire() {
    let mut m = SessionManager::default();
    let dev = SigningKey::generate().unwrap();
    let a = acct();
    let (fam, tk) = m.issue(a, dev.verifying_key(), Assurance::A2, at(0)).unwrap();
    let info = m.authenticate(&tk.access, at(899)).unwrap();
    assert_eq!((info.family, info.account, info.assurance, info.device), (fam, a, Assurance::A2, dev.verifying_key().device_id()));
    assert_eq!(m.authenticate(&tk.access, at(900)), Err(SessionError::Expired));
    assert_eq!(m.authenticate(&Token([0; 32]), at(0)), Err(SessionError::Invalid));
    assert_eq!(tk.refresh_expires_at, at(30 * 24 * 3600));
}

#[test]
fn refresh_rotates_both_tokens_and_slides_the_window() {
    let mut m = SessionManager::default();
    let dev = SigningKey::generate().unwrap();
    let (_, t0) = m.issue(acct(), dev.verifying_key(), Assurance::A1, at(0)).unwrap();
    let nonce = [1u8; 16];
    let t1 = m.refresh(&t0.refresh, &nonce, &sign_refresh(&dev, &t0.refresh, &nonce), at(1000)).unwrap();
    assert_ne!(t0.access, t1.access);
    assert_ne!(t0.refresh, t1.refresh);
    assert_eq!(t1.refresh_expires_at, at(1000 + 30 * 24 * 3600), "sliding lifetime");
    assert!(m.authenticate(&t1.access, at(1001)).is_ok());
    assert_eq!(m.authenticate(&t0.access, at(1001)), Err(SessionError::Invalid), "the old access token is gone");
}

#[test]
fn a_stolen_refresh_token_without_the_device_key_is_useless() {
    let mut m = SessionManager::default();
    let dev = SigningKey::generate().unwrap();
    let (_, tk) = m.issue(acct(), dev.verifying_key(), Assurance::A1, at(0)).unwrap();
    let thief = SigningKey::generate().unwrap();
    let nonce = [2u8; 16];
    assert_eq!(m.refresh(&tk.refresh, &nonce, &sign_refresh(&thief, &tk.refresh, &nonce), at(5)).err(), Some(SessionError::BadRefreshSignature));
    // A signature for a different nonce or token does not work either.
    assert!(m.refresh(&tk.refresh, &[3u8; 16], &sign_refresh(&dev, &tk.refresh, &nonce), at(5)).is_err());
    // The legitimate device is unaffected.
    assert!(m.refresh(&tk.refresh, &nonce, &sign_refresh(&dev, &tk.refresh, &nonce), at(5)).is_ok());
}

#[test]
fn reuse_of_a_rotated_refresh_token_revokes_the_family() {
    let mut m = SessionManager::default();
    let dev = SigningKey::generate().unwrap();
    let a = acct();
    let (fam, t0) = m.issue(a, dev.verifying_key(), Assurance::A1, at(0)).unwrap();
    let n = [1u8; 16];
    let t1 = m.refresh(&t0.refresh, &n, &sign_refresh(&dev, &t0.refresh, &n), at(10)).unwrap();
    // An attacker (or a confused client) presents the already-rotated token.
    let err = m.refresh(&t0.refresh, &n, &sign_refresh(&dev, &t0.refresh, &n), at(20)).unwrap_err();
    assert_eq!(err, SessionError::ReuseDetected { family: fam, account: a });
    assert_eq!(m.authenticate(&t1.access, at(21)), Err(SessionError::Invalid), "the whole family is dead");
    assert!(m.refresh(&t1.refresh, &n, &sign_refresh(&dev, &t1.refresh, &n), at(22)).is_err());
}

#[test]
fn expiry_and_bulk_revocation() {
    let mut m = SessionManager::default();
    let dev = SigningKey::generate().unwrap();
    let a = acct();
    let (_, t0) = m.issue(a, dev.verifying_key(), Assurance::A1, at(0)).unwrap();
    let n = [1u8; 16];
    assert_eq!(m.refresh(&t0.refresh, &n, &sign_refresh(&dev, &t0.refresh, &n), at(31 * 24 * 3600)).err(), Some(SessionError::Expired));
    let dev2 = SigningKey::generate().unwrap();
    let (_, t2) = m.issue(a, dev2.verifying_key(), Assurance::A1, at(0)).unwrap();
    let (_, t3) = m.issue(a, SigningKey::generate().unwrap().verifying_key(), Assurance::A1, at(0)).unwrap();
    assert_eq!(m.revoke_device(&dev2.verifying_key().device_id()), 1);
    assert!(m.authenticate(&t2.access, at(1)).is_err());
    assert!(m.authenticate(&t3.access, at(1)).is_ok());
    assert_eq!(m.revoke_account(&a), 2, "t0's family plus t3's; t2's is already revoked");
    assert_eq!(m.authenticate(&t3.access, at(1)), Err(SessionError::Invalid));
}

#[test]
fn tokens_are_stored_only_as_hashes() {
    let mut m = SessionManager::default();
    let (_, tk) = m.issue(acct(), SigningKey::generate().unwrap().verifying_key(), Assurance::A1, at(0)).unwrap();
    assert!(!m.by_access.contains_key(&tk.access.0) && m.by_access.contains_key(&tk.access.hash()));
    assert!(!m.by_refresh.contains_key(&tk.refresh.0));
}

#[test]
fn access_assertion_is_bound_to_connection_time_and_status() {
    let realm = SigningKey::generate().unwrap();
    let (a, dev, nonce) = (acct(), SigningKey::generate().unwrap(), [8u8; 32]);
    let make = |status, ttl| AccessAssertion::issue(&realm, a, dev.verifying_key().device_id(), Assurance::A2, status, at(100), ttl, nonce);
    let asr = AccessAssertion::decode(&make(AccountStatus::Active, 300 * 1_000_000).unwrap().encode()).unwrap();
    assert!(asr.verify(&realm.verifying_key(), &nonce, at(101)).is_ok());
    assert!(asr.verify(&realm.verifying_key(), &[9u8; 32], at(101)).is_err(), "another connection");
    assert!(asr.verify(&realm.verifying_key(), &nonce, at(400)).is_err(), "expired");
    assert!(asr.verify(&SigningKey::generate().unwrap().verifying_key(), &nonce, at(101)).is_err(), "not this realm");
    assert!(make(AccountStatus::Active, 301 * 1_000_000).is_err(), "lifetime over 5 minutes");
    let suspended = make(AccountStatus::Suspended, 60 * 1_000_000).unwrap();
    assert!(suspended.verify(&realm.verifying_key(), &nonce, at(101)).is_err(), "suspension is honored by Guild Servers");
}

#[test]
fn guild_login_binds_the_server_and_the_assertion() {
    let realm = SigningKey::generate().unwrap();
    let (a, dev, nonce) = (acct(), SigningKey::generate().unwrap(), [8u8; 32]);
    let asr = AccessAssertion::issue(&realm, a, dev.verifying_key().device_id(), Assurance::A1, AccountStatus::Active, at(0), 60 * 1_000_000, nonce).unwrap();
    let server = InstallationId::from_installation_key(b"guild-A");
    let sig = sign_guild_login(&dev, &nonce, &server, &asr);
    assert!(verify_guild_login(&dev.verifying_key(), &nonce, &server, &asr, &sig).is_ok());
    let elsewhere = InstallationId::from_installation_key(b"guild-B");
    assert!(verify_guild_login(&dev.verifying_key(), &nonce, &elsewhere, &asr, &sig).is_err(), "a malicious server cannot replay it to another");
    let other = AccessAssertion::issue(&realm, a, dev.verifying_key().device_id(), Assurance::A1, AccountStatus::Active, at(0), 61 * 1_000_000, nonce).unwrap();
    assert!(verify_guild_login(&dev.verifying_key(), &nonce, &server, &other, &sig).is_err());
    assert!(verify_guild_login(&SigningKey::generate().unwrap().verifying_key(), &nonce, &server, &asr, &sig).is_err());
}

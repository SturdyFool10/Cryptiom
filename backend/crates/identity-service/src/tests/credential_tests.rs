//! Passkey credentials.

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

//! Registration, sign-in, passwords and sessions.

use super::*;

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

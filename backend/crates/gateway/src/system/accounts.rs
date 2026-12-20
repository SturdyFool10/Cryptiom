//! Accounts, sign-in, the realm's rules and its team.

use super::*;

#[tokio::test]
async fn register_login_prove_to_a_guild_and_talk() {
    let sys = start().await;
    let alice = sys.register("alice", b"welcome-code").await.expect("registration");
    let (mut gc, token) = sys.login_everywhere(&alice).await.expect("login everywhere");

    // Create a guild and a channel, then post an announcement. The guild server never talked to alice's
    // identity server by name: it fetched her key log, verified the realm's binding, and checked her device.
    let (gid, ch) = (GuildId::new_v7(), ChannelId::new_v7());
    let create = GuildEvent::new(&alice.dev, alice.account, None, UtcMicros::now(), EventBody::GuildCreate { guild_id: gid, meta: vec![], min_suite: SuiteId::V1, everyone_permissions: Permissions::DEFAULT_EVERYONE.bits() });
    assert_eq!(gc.call("POST", "/v1/guilds", Some(&token), create.encode()).await.status, 201);
    let chan = GuildEvent::new(&alice.dev, alice.account, Some(create.head()), UtcMicros::now(), EventBody::ChannelUpsert { channel: Channel { id: ch, meta: vec![], kind: ChannelKind::Text, overwrites: vec![], history: HistoryPolicy::Shareable, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None, expire_secs: 0 } });
    assert_eq!(gc.call("POST", &format!("/v1/guilds/{}/events", hex(gid.as_bytes())), Some(&token), chan.encode()).await.status, 200);
    let mut h = Header::new(SecurityMode::SignOnly, gid, ch, MessageId::new_v7(), alice.account, alice.dev.verifying_key().device_id(), 1, UtcMicros::now(), chan.head(), alice.log.head(), Head::new(0, [0; 32]));
    h.kind = Some(VisibleKind::SignOnlyMessage);
    let env = SignOnlyEnvelope::sign(&alice.dev, h, "text/plain", b"hello from the full stack".to_vec(), vec![], None).unwrap().encode();
    let r = gc.call("POST", &format!("/v1/guilds/{}/messages", hex(gid.as_bytes())), Some(&token), env.clone()).await;
    assert_eq!(r.status, 201, "{:?}", decode_error(&r.body));
    let receipt = Receipt::decode(&r.body).unwrap();
    assert!(verify_chain(&[0; 32], 1, &[receipt], &sys.guild_pub).is_ok(), "signed by the guild's pinned Installation Key");
}

#[tokio::test]
async fn registration_and_login_enforce_their_rules_over_the_wire() {
    let sys = start().await;
    assert_eq!(sys.register("bob", b"wrong").await.err(), Some((403, ErrorCode::Forbidden)), "invalid invite");
    let _bob = sys.register("bob", b"welcome-code").await.unwrap();
    assert_eq!(sys.register("bob", b"welcome-code").await.err(), Some((409, ErrorCode::StateConflict)), "handle taken");

    // A login with the wrong password is refused, and so is an unknown handle (no account enumeration difference).
    let mut stranger = sys.register("carol", b"welcome-code").await.unwrap();
    stranger.verifier = sys.verifier_for("carol", "a different password");
    assert_eq!(sys.login_everywhere(&stranger).await.err(), Some((401, ErrorCode::Unauthenticated)));
    stranger.handle = "nobody-here".into();
    assert_eq!(sys.login_everywhere(&stranger).await.err(), Some((401, ErrorCode::Unauthenticated)));

    // There is no administrative endpoint and no way to replace or remove a credential for someone else.
    let mut c = sys.identity().await;
    for (m, p) in [("POST", "/v1/admin/suspend"), ("PUT", "/v1/credentials"), ("DELETE", "/v1/credentials"), ("PATCH", "/v1/credentials"), ("POST", "/v1/recover/reset"), ("PUT", "/v1/accounts/x/credential"), ("DELETE", "/v1/accounts/x"), ("POST", "/v1/email/verify")] {
        let r = c.call(m, p, None, vec![]).await;
        assert!(matches!(r.status, 404 | 405), "{m} {p} -> {}", r.status);
    }
}

#[tokio::test]
async fn revoking_a_device_takes_effect_at_the_next_guild_login() {
    let sys = start().await;
    let mut alice = sys.register("alice", b"welcome-code").await.unwrap();
    assert!(sys.login_everywhere(&alice).await.is_ok());

    // Alice's phone is added, then her laptop is revoked, all through the Identity Server's log.
    let mut ic = sys.identity().await;
    let access = sys.password_login(&mut ic, &alice).await;

    let before = alice.log.events().len();
    alice.log.revoke_device(&alice.ark, alice.dev.verifying_key().device_id(), UtcMicros::now()).unwrap();
    let r = ic.call("POST", "/v1/log/events", Some(&access), alice.log.events()[before].encode()).await;
    assert_eq!(r.status, 200, "{:?}", decode_error(&r.body));
    // The revoked device can neither start a new Identity session nor prove itself to a guild.
    assert_eq!(sys.login_everywhere(&alice).await.err().map(|e| e.0), Some(401));
    // Anyone can fetch and verify the account's log and see the revocation.
    let (issuer, subject) = (hex(alice.account.issuer.as_bytes()), hex(alice.account.subject.as_bytes()));
    let r = ic.call("GET", &format!("/v1/accounts/{issuer}/{subject}/log"), None, vec![]).await;
    let v = decode(&r.body);
    let Value::Array(events) = v.get(1).unwrap().clone() else { panic!("events") };
    let log = AccountKeyLog::from_events(events.iter().map(|e| LogEvent::decode(e.as_bytes().unwrap()).unwrap())).unwrap();
    assert!(log.revoked_at(&alice.dev.verifying_key().device_id()).is_some());
}

#[tokio::test]
async fn the_first_account_runs_the_identity_server_and_hands_out_roles_over_the_wire() {
    let sys = start().await;
    let alice = sys.register("alice", b"welcome-code").await.unwrap();
    let bob = sys.register("bob", b"welcome-code").await.unwrap();
    let carol = sys.register("carol", b"welcome-code").await.unwrap();
    let mut ic = sys.identity().await;
    let (a, b) = (sys.password_login(&mut ic, &alice).await, sys.password_login(&mut ic, &bob).await);
    let who = |u: &User| format!("{}/{}", hex(u.account.issuer.as_bytes()), hex(u.account.subject.as_bytes()));
    let body = |o: Obj| cbor::encode(&o.build()).unwrap();

    let me = |r: &crate::tests::Reply| {
        let v = decode(&r.body);
        (matches!(v.get(0), Some(Value::Bool(true))), v.get(1).and_then(Value::as_u64).unwrap_or(0))
    };
    assert_eq!(me(&ic.call("GET", "/v1/team/me", Some(&a), vec![]).await), (true, 31), "the first account is the owner");
    assert_eq!(me(&ic.call("GET", "/v1/team/me", Some(&b), vec![]).await), (false, 0));
    assert_eq!(ic.call("GET", "/v1/team", Some(&b), vec![]).await.status, 403);
    assert_eq!(ic.call("GET", "/v1/team/me", None, vec![]).await.status, 401);

    // A role that may suspend accounts, given to bob.
    let r = ic.call("PUT", "/v1/team/roles", Some(&a), body(Obj::new().put(1, "Moderator").put(2, 1u64 << 1).put(3, 10u64))).await;
    assert_eq!(r.status, 200, "{:?}", decode_error(&r.body));
    let Value::Array(first) = decode(&r.body) else { panic!("array") };
    let role = first[0].as_bytes().unwrap().to_vec();
    let r = ic.call("POST", "/v1/team/assign", Some(&a), body(Obj::new().put(0, bob.account.issuer.as_bytes()).put(1, bob.account.subject.as_bytes()).put(2, role.clone()).put(3, true))).await;
    assert_eq!(r.status, 200, "{:?}", decode_error(&r.body));
    assert_eq!(me(&ic.call("GET", "/v1/team/me", Some(&b), vec![]).await), (false, 2));

    // Bob can suspend carol, but not the owner, and cannot make codes (not his right).
    assert_eq!(ic.call("POST", &format!("/v1/team/accounts/{}/suspend", who(&alice)), Some(&b), vec![]).await.status, 403);
    assert_eq!(ic.call("POST", "/v1/team/invite", Some(&b), body(Obj::new().put(0, 1u64).put(1, 1u64))).await.status, 403);
    assert_eq!(ic.call("POST", &format!("/v1/team/accounts/{}/suspend", who(&carol)), Some(&b), vec![]).await.status, 200);
    assert!(sys.login_everywhere(&carol).await.is_err(), "a suspended account cannot sign in");
    // The owner makes a code and a newcomer uses it.
    let r = ic.call("POST", "/v1/team/invite", Some(&a), body(Obj::new().put(0, 3u64).put(1, 1u64))).await;
    assert_eq!(r.status, 200);
    let Value::Array(first) = decode(&r.body) else { panic!("array") };
    let code = first[0].as_text().unwrap().to_owned();
    assert!(sys.register("dave", code.as_bytes()).await.is_ok());
}

#[tokio::test]
async fn every_server_publishes_the_eula_and_an_account_needs_its_acceptance() {
    let sys = start().await;
    let mut ic = sys.identity().await;
    let r = ic.call("GET", "/v1/eula", None, vec![]).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, cryptiom_eula::TEXT.as_bytes(), "the text every server serves is the one in the client");
    // The guild server serves the same words.
    let (mut gc, _) = sys.guild().await;
    let g = gc.call("GET", "/v1/eula", None, vec![]).await;
    assert_eq!((g.status, g.body), (200, cryptiom_eula::TEXT.as_bytes().to_vec()));

    // A registration that does not name the agreement, or names another version, makes no account.
    let (subject, _) = {
        let r = ic.call("POST", "/v1/register/reserve", None, vec![]).await;
        let v = decode(&r.body);
        (v.get(0).and_then(Value::as_bytes).unwrap().to_vec(), ())
    };
    let ark = SigningKey::generate().unwrap();
    let dev = SigningKey::generate().unwrap();
    let account = AccountRef::new(sys.svc.issuer(), SubjectId::from_bytes(subject.clone().try_into().unwrap()));
    let mut log = AccountKeyLog::create(&ark, UtcMicros::now());
    log.add_device(&ark, account, &dev.verifying_key(), hpke::generate_keypair().1.to_bytes(), DeviceKind::Person, UtcMicros::now(), 30 * DAY).unwrap();
    let kit = RecoveryKit::generate().unwrap();
    let asb = AccountSecretBundle { ark_secret: ark.to_bytes(), vault_key: [5; 32], backup_key: [6; 32] };
    let verifiers: Vec<Value> = kit.verifiers().unwrap().into_iter().map(|v| Obj::new().put(0, v.lookup).put(1, v.auth_hash).put(2, v.wrapped_rk).build()).collect();
    for version in [None, Some(0u64), Some(u64::from(cryptiom_eula::VERSION) + 1)] {
        let mut body = Obj::new()
            .put(0, subject.as_slice())
            .put(1, "unagreed")
            .put(2, Value::Array(log.events().iter().map(|e| Value::Bytes(e.encode())).collect()))
            .put(3, [1u8; 32])
            .put(4, asb.seal(&kit.recovery_key).unwrap())
            .put(5, Value::Array(verifiers.clone()))
            .put(6, b"welcome-code".as_slice());
        if let Some(v) = version {
            body = body.put(8, v);
        }
        let r = ic.call("POST", "/v1/register", None, cbor::encode(&body.build()).unwrap()).await;
        assert_eq!(r.status, 403, "{version:?}: {:?}", decode_error(&r.body));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_person_is_told_they_own_the_server_and_can_run_it_from_the_client() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-team-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut first, _) = Client::create_account(&dir.join("first"), "pw", &link, "founder", "test-password", Some("welcome-code")).unwrap();
        assert!(first.take_owner_welcome(), "the first account is told it owns the server");
        assert!(!first.take_owner_welcome(), "only once");
        let team = first.team().expect("the owner has a team view");
        assert!(team.owner);

        // The owner makes a code; a newcomer registers with it and is told nothing special.
        first.team_make_code(3, 1).unwrap();
        let code = first.team().unwrap().code.clone().unwrap();
        let (mut second, _) = Client::create_account(&dir.join("second"), "pw", &link, "helper", "test-password", Some(&code)).unwrap();
        assert!(!second.take_owner_welcome());
        assert!(second.team().is_none(), "an ordinary account has no team page");

        // The owner makes a role and gives it; the helper can then see and use what it allows.
        first.team_save_role(None, "Greeter", 1 << 2, 5).unwrap();
        let role = first.team().unwrap().roles[0].0.clone();
        first.team_assign("helper", &role, true).unwrap();
        second.refresh_team().unwrap();
        let mine = second.team().unwrap();
        assert!(!mine.owner && mine.rights == 1 << 2);
        second.team_make_code(1, 2).unwrap();
        assert!(second.team().unwrap().code.is_some());
        assert!(second.team_act("founder", "suspend").is_err(), "a greeter cannot suspend, least of all the owner");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn the_vault_and_recovery_work_over_the_wire() {
    let sys = start().await;
    let alice = sys.register("alice", b"welcome-code").await.unwrap();
    let mut ic = sys.identity().await;
    let access = sys.password_login(&mut ic, &alice).await;

    let e1 = VaultEntry::seal(&[5; 32], &alice.dev, [1; 16], 1, &Value::Text("blocked: mallory".into())).unwrap();
    let put = |e: &VaultEntry, expected: Option<u64>| cbor::encode(&Obj::new().put(0, e.encode()).put_opt(1, expected).build()).unwrap();
    assert_eq!(ic.call("PUT", "/v1/vault", Some(&access), put(&e1, None)).await.status, 200);
    assert_eq!(ic.call("PUT", "/v1/vault", Some(&access), put(&e1, None)).await.status, 409, "compare-and-swap");
    let r = ic.call("GET", "/v1/vault", Some(&access), vec![]).await;
    let Value::Array(entries) = decode(&r.body) else { panic!("array") };
    assert_eq!(VaultEntry::decode(entries[0].as_bytes().unwrap()).unwrap().open(&[5; 32]).unwrap(), Value::Text("blocked: mallory".into()));
    assert_eq!(ic.call("GET", "/v1/vault", None, vec![]).await.status, 401);

    // A wrong recovery code is refused; the right one yields the sealed material (no session needed).
    let d = alice.kit.codes[0].derive().unwrap();
    let start_body = |lookup: [u8; 16], auth: &[u8; 32]| cbor::encode(&Obj::new().put(0, "alice").put(1, lookup).put(2, *auth).build()).unwrap();
    assert_eq!(ic.call("POST", "/v1/recover/start", None, start_body(d.lookup, &[0; 32])).await.status, 401);
    let r = ic.call("POST", "/v1/recover/start", None, start_body(d.lookup, &d.auth)).await;
    assert_eq!(r.status, 200);
    assert_eq!(decode(&r.body).get(0).and_then(Value::as_bytes).map(<[u8]>::len), Some(32), "a one-time ticket");
}

#[tokio::test]
async fn an_unknown_realm_cannot_log_in_to_a_guild() {
    let sys = start().await;
    let alice = sys.register("alice", b"welcome-code").await.unwrap();
    // A second, unrelated Identity Server's user (different realm) presents a perfectly valid assertion.
    let other_realm = SigningKey::generate().unwrap();
    let other_issuer = IssuerId::from_bytes([9; 16]);
    let acct = AccountRef::new(other_issuer, SubjectId::random());
    let (ark, dev) = (SigningKey::generate().unwrap(), SigningKey::generate().unwrap());
    let mut log = AccountKeyLog::create(&ark, UtcMicros::now());
    log.add_device(&ark, acct, &dev.verifying_key(), [0; 32], DeviceKind::Person, UtcMicros::now(), DAY).unwrap();
    let (mut gc, nonce) = sys.guild().await;
    let asr = cryptiom_sessions::AccessAssertion::issue(&other_realm, acct, dev.verifying_key().device_id(), cryptiom_sessions::Assurance::A1, cryptiom_sessions::AccountStatus::Active, UtcMicros::now(), 60 * 1_000_000, nonce).unwrap();
    let sig = sign_guild_login(&dev, &nonce, &sys.guild_id, &asr);
    let body = Obj::new().put(0, asr.encode()).put(1, sig.to_bytes()).build();
    let r = gc.call("POST", "/v1/login", None, cbor::encode(&body).unwrap()).await;
    assert_eq!((r.status, err_code(&r)), (403, ErrorCode::Forbidden), "the allowlist admits only the enrolled realm");
    let _ = alice;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standalone_guild_server_learns_account_logs_over_pinned_https() {
    let sys = start_with(Source::Http).await;
    let alice = sys.register("alice", b"welcome-code").await.unwrap();
    let (mut gc, token) = sys.login_everywhere(&alice).await.expect("the guild fetched alice's log from the identity server over HTTPS");
    let r = gc.call("POST", "/v1/guilds", Some(&token), vec![]).await;
    assert_ne!(r.status, 401, "the session is valid; only the (empty) body is rejected");

    // Revoking the device is visible at the next login because the log is re-fetched every time.
    let mut alice = alice;
    let mut ic = sys.identity().await;
    let access = sys.password_login(&mut ic, &alice).await;
    let before = alice.log.events().len();
    alice.log.revoke_device(&alice.ark, alice.dev.verifying_key().device_id(), UtcMicros::now()).unwrap();
    assert_eq!(ic.call("POST", "/v1/log/events", Some(&access), alice.log.events()[before].encode()).await.status, 200);
    assert_eq!(sys.login_everywhere(&alice).await.err().map(|e| e.0), Some(401));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standalone_guild_server_rechecks_remote_suspension_for_existing_sessions() {
    let sys = start_with(Source::Http).await;
    let alice = sys.register("alice", b"welcome-code").await.unwrap();
    let (mut gc, token) = sys.login_everywhere(&alice).await.expect("the guild can authenticate alice");
    sys.svc.suspend(&alice.account).unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(11)).await;
    let r = gc.call("POST", "/v1/guilds", Some(&token), vec![]).await;
    assert_eq!(r.status, 401, "an existing Guild session stops working after the status refresh");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrongly_pinned_identity_peer_yields_no_logs_and_so_no_logins() {
    let sys = start_with(Source::HttpWrongPin).await;
    let alice = sys.register("alice", b"welcome-code").await.unwrap();
    // The identity server's proof does not match the pinned key, so the log fetch is refused: fail closed.
    // Not answered as a refusal of the account (403): the server could not check it with its realm, which is "unavailable" (503).
    assert_eq!(sys.login_everywhere(&alice).await.err().map(|e| e.0), Some(503));
}

#[tokio::test]
async fn policy_documents_are_public_and_say_no_email_and_no_ip_logging_by_default() {
    let sys = start().await;
    for (mut c, who) in [(sys.identity().await, "identity"), (sys.guild().await.0, "guild")] {
        let r = c.call("GET", "/v1/policy", None, vec![]).await;
        assert_eq!(r.status, 200, "{who}");
        let v = decode(&r.body);
        assert_eq!(v.get(2), Some(&Value::Bool(false)), "{who}: IP logging off by default");
        assert_eq!(v.get(7), Some(&Value::Bool(false)), "{who}: no email or SMS, ever");
        let Some(Value::Array(limits)) = v.get(3) else { panic!("limits") };
        assert!(limits.len() >= 4);
        assert_eq!(v.get(4).and_then(Value::as_text), Some("allowlist"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_client_follows_the_realms_registration_rules_by_itself() {
    use cryptiom_client::Client;
    use cryptiom_crypto_suite::passphrase::Argon2Params;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let params = Argon2Params { memory_kib: 64, iterations: 1, parallelism: 1 };
    let enroll = |s: &System| Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();

    // Invite-only: no code, no account; the message says why.
    let closed = start().await;
    let closed_link = enroll(&closed);
    // Open: the client solves the proof of work on its own, with no code.
    let open = start_with_policy(Source::InProcess, RegistrationPolicy::Open { pow_bits: 4, pow_params: params, per_prefix_per_day: 50 }).await;
    let open_link = enroll(&open);
    // Approval: it registers, then waits for an administrator.
    let approval = start_with_policy(Source::InProcess, RegistrationPolicy::Approval { pow_bits: 4, pow_params: params, per_prefix_per_day: 50, max_pending: 5 }).await;
    let approval_link = enroll(&approval);
    let approval_svc = approval.svc.clone();

    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-reg-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let e = Client::create_account(&dir.join("closed"), "pw", &closed_link, "nocode", "test-password", None).err().unwrap();
        assert!(e.user_message().contains("invite code"), "{}", e.user_message());
        assert!(!dir.join("closed").exists(), "nothing is saved for a registration that never started");

        let (open_client, codes) = Client::create_account(&dir.join("open"), "pw", &open_link, "walkin", "test-password", None).unwrap();
        assert_eq!(open_client.handle(), "walkin");
        assert!(!codes.is_empty());

        // Approval: the very first account runs the server, so it is let in at once; everyone after waits.
        Client::create_account(&dir.join("founder"), "pw", &approval_link, "founder", "test-password", None).unwrap();
        // The next one: the first attempt says to wait, and the identity is already saved.
        let e = Client::create_account(&dir.join("wait"), "pw", &approval_link, "patient", "test-password", None).err().unwrap();
        assert!(e.user_message().contains("administrator has to approve"), "{}", e.user_message());
        assert!(dir.join("wait").exists(), "the registration is kept so it is not lost");
        let e = Client::unlock(&dir.join("wait"), "pw", None).err().unwrap();
        assert!(e.user_message().contains("not active yet"), "{}", e.user_message());
        let pending = approval_svc.pending_registrations().unwrap();
        assert_eq!(pending.len(), 1);
        approval_svc.approve_registration(&pending[0].0).unwrap();
        let ok = Client::unlock(&dir.join("wait"), "pw", None).unwrap();
        assert_eq!(ok.handle(), "patient", "after approval the same identity signs in");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

/// The team changes how people join while the server runs, and the client follows what the server now says.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_team_changes_how_people_join_and_the_client_follows() {
    use cryptiom_client::{Client, ClientError};
    let s = start().await;
    let link = cryptiom_pinned_tls::enroll::Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-join-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut owner, _) = Client::create_account(&dir.join("owner"), "pw", &link, "owner", "test-password", Some("welcome-code")).unwrap();
        owner.refresh_team().unwrap();
        assert_eq!(owner.team().unwrap().registration.as_ref().unwrap().0, "invite-only");
        let e = Client::create_account(&dir.join("a"), "pw", &link, "nocode", "test-password", None).err().unwrap();
        assert!(e.user_message().contains("invite code"), "{}", e.user_message());

        // A code with no end date and no limit on people.
        owner.team_make_code(0, 0).unwrap();
        let forever = owner.team().unwrap().code.clone().unwrap();
        for name in ["one", "two", "three"] {
            Client::create_account(&dir.join(name), "pw", &link, name, "test-password", Some(&forever)).unwrap();
        }

        // Public: no code and no approval.
        owner.team_set_registration("public", &[]).unwrap();
        let (walkin, _) = Client::create_account(&dir.join("walkin"), "pw", &link, "walkin", "test-password", None).unwrap();
        assert_eq!(walkin.handle(), "walkin");

        // Approval with an application form: the client is told the questions, then applies with answers the team can read.
        owner.team_set_registration("approval", &["Why do you want to join?".to_owned()]).unwrap();
        let e = Client::create_account(&dir.join("b"), "pw", &link, "applicant", "test-password", None).err().unwrap();
        assert!(matches!(&e, ClientError::ApplicationNeeded(q) if q == &["Why do you want to join?".to_owned()]), "{e:?}");
        assert!(!dir.join("b").exists(), "nothing is saved until the questions are answered");
        let e = Client::create_account_with(&dir.join("b"), "pw", &link, "applicant", "test-password", None, &["to chat".to_owned()]).err().unwrap();
        assert!(e.user_message().contains("administrator has to approve"), "{}", e.user_message());
        owner.refresh_team().unwrap();
        let t = owner.team().unwrap();
        assert_eq!(t.pending.len(), 1);
        assert_eq!(t.pending[0].2, vec!["to chat".to_owned()]);

        // No form: asking is enough.
        owner.team_set_registration("approval", &[]).unwrap();
        let e = Client::create_account(&dir.join("c"), "pw", &link, "plain", "test-password", None).err().unwrap();
        assert!(e.user_message().contains("administrator has to approve"), "{}", e.user_message());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_app_signs_in_with_the_password_it_saved_and_a_changed_password_keeps_working() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let id_link = Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-password-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a");
        let (mut alice, _) = Client::create_account(&path, "device passphrase", &id_link, "alice", "first password", Some("welcome-code")).unwrap();
        assert!(alice.change_password("wrong password", "second password").is_err(), "the current password is checked by the realm");
        assert!(alice.change_password("first password", "short").is_err(), "and the new one must be long enough");
        alice.change_password("first password", "second password").unwrap();
        drop(alice);
        // Starting the app again signs in by itself, with the hash saved in the encrypted profile.
        let mut again = Client::unlock(&path, "device passphrase", None).unwrap();
        again.poll().unwrap();
        assert!(Client::unlock(&path, "the wrong device passphrase", None).is_err());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn usernames_ignore_capital_letters() {
    use cryptiom_client::Client;
    let s = start().await;
    let (id_link, _) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-case-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (alice, _) = Client::create_account(&dir.join("one"), "pw", &id_link, "Sturdyfool10", "a long password", Some("welcome-code")).expect("capitals are accepted");
        assert_eq!(alice.handle(), "sturdyfool10");
        drop(alice);
        for (n, name) in ["sturdyfool10", "STURDYFOOL10", "SturdyFool10"].iter().enumerate() {
            assert!(Client::sign_in_with_password(&dir.join(format!("c{n}")), "np", &id_link, name, "a long password", None).is_ok(), "{name} signs in");
        }
        assert!(Client::create_account(&dir.join("dup"), "pw", &id_link, "STURDYFOOL10", "a long password", Some("welcome-code")).is_err(), "it is the same name, so it is taken");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

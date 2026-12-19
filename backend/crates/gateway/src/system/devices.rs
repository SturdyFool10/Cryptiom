//! More than one computer, passkeys, recovery and moving to another identity server.

use super::*;

#[tokio::test]
async fn a_second_device_is_added_by_pairing_over_the_relay_and_a_wrong_code_burns_the_session() {
    use cryptiom_account_keys::pairing::{PairedChannel, Pairing, PairingCode, Role};
    let sys = start().await;
    let mut alice = sys.register("alice", b"welcome-code").await.unwrap();

    // The existing device logs in to the Identity Server.
    let mut e = sys.identity().await;
    let access = sys.password_login(&mut e, &alice).await;

    // It opens a pairing session and shows the code; the user types it on the new device.
    let r = e.call("POST", "/v1/pair/open", Some(&access), vec![]).await;
    assert_eq!(r.status, 201);
    let id = hex(decode(&r.body).get(0).and_then(Value::as_bytes).unwrap());
    let code = PairingCode::generate().unwrap();
    let slot = |role: &str, kind: &str| format!("/v1/pair/{id}/{role}/{kind}");

    async fn put(c: &mut Conn, path: &str, bytes: Vec<u8>) -> u16 {
        c.call("PUT", path, None, bytes).await.status
    }
    async fn get(c: &mut Conn, path: &str) -> Option<Vec<u8>> {
        let r = c.call("GET", path, None, vec![]).await;
        (r.status == 200).then_some(r.body)
    }

    // The new device is unauthenticated: it only knows the session id and the code.
    let mut d = sys.identity().await;
    let (pe, msg_e) = Pairing::start(Role::Existing, &code);
    let (pn, msg_n) = Pairing::start(Role::New, &PairingCode::parse(&code.display()).unwrap());
    assert_eq!(put(&mut e, &slot("existing", "spake"), msg_e).await, 200);
    assert_eq!(put(&mut d, &slot("new", "spake"), msg_n).await, 200);
    assert_eq!(put(&mut d, &slot("new", "spake"), vec![1]).await, 409, "one attempt per session: the first message cannot be replaced");
    let mut chan_d: PairedChannel = pn.finish(&get(&mut d, &slot("existing", "spake")).await.unwrap()).unwrap();
    assert_eq!(put(&mut d, &slot("new", "confirm"), chan_d.confirmation().to_vec()).await, 200);
    let mut chan_e = pe.finish(&get(&mut e, &slot("new", "spake")).await.unwrap()).unwrap();
    chan_e.verify_peer_confirmation(&get(&mut e, &slot("new", "confirm")).await.unwrap()).expect("the right code confirms");
    assert_eq!(put(&mut e, &slot("existing", "confirm"), chan_e.confirmation().to_vec()).await, 200);
    chan_d.verify_peer_confirmation(&get(&mut d, &slot("existing", "confirm")).await.unwrap()).unwrap();

    // The new device sends its keys, sealed under the pairing key (the relay sees ciphertext only).
    let (phone, phone_login) = (SigningKey::generate().unwrap(), SigningKey::generate().unwrap());
    let hpke_pk = hpke::generate_keypair().1.to_bytes();
    let request = cbor::encode(&Obj::new().put(0, phone.verifying_key().to_bytes()).put(1, hpke_pk).put(2, phone_login.verifying_key().to_bytes()).build()).unwrap();
    let sealed = chan_d.seal(&request).unwrap();
    assert!(!sealed.windows(32).any(|w| w == phone.verifying_key().to_bytes()));
    assert_eq!(put(&mut d, &slot("new", "payload"), sealed).await, 200);

    // The existing device certifies it (only the ARK can), records it in the log, and registers its login key.
    let got = decode(&chan_e.open(&get(&mut e, &slot("new", "payload")).await.unwrap()).unwrap());
    let (pk_sign, pk_hpke, pk_login): ([u8; 32], [u8; 32], [u8; 32]) = (got.get(0).and_then(Value::as_bytes).unwrap().try_into().unwrap(), got.get(1).and_then(Value::as_bytes).unwrap().try_into().unwrap(), got.get(2).and_then(Value::as_bytes).unwrap().try_into().unwrap());
    let before = alice.log.events().len();
    let cert = alice.log.add_device(&alice.ark, alice.account, &cryptiom_crypto_suite::sign::VerifyingKey::from_bytes(&pk_sign).unwrap(), pk_hpke, DeviceKind::Person, UtcMicros::now(), 30 * DAY).unwrap();
    assert_eq!(e.call("POST", "/v1/log/events", Some(&access), alice.log.events()[before].encode()).await.status, 200);
    let _ = pk_login;
    assert_eq!(put(&mut e, &slot("existing", "payload"), chan_e.seal(&cert.encode()).unwrap()).await, 200);

    // The new device receives its certificate and signs in with the account password.
    let cert_back = cryptiom_account_keys::DeviceCert::decode(&chan_d.open(&get(&mut d, &slot("existing", "payload")).await.unwrap()).unwrap()).unwrap();
    assert_eq!(cert_back, cert);
    let phone_user = User { handle: "alice".into(), ark: SigningKey::from_bytes(&alice.ark.to_bytes()), dev: phone, verifier: alice.verifier, account: alice.account, log: alice.log.clone(), kit: RecoveryKit::generate().unwrap() };
    assert!(sys.login_everywhere(&phone_user).await.is_ok(), "the paired device signs in with the same password and can log in to guilds");

    // A wrong code fails closed: confirmations disagree, the session is burned, and nothing more can happen on it.
    let r = e.call("POST", "/v1/pair/open", Some(&access), vec![]).await;
    let id2 = hex(decode(&r.body).get(0).and_then(Value::as_bytes).unwrap());
    let slot2 = |role: &str, kind: &str| format!("/v1/pair/{id2}/{role}/{kind}");
    let real = PairingCode::generate().unwrap();
    let guess = PairingCode::generate().unwrap();
    let (pe, msg_e) = Pairing::start(Role::Existing, &real);
    let (pn, msg_n) = Pairing::start(Role::New, &guess);
    put(&mut e, &slot2("existing", "spake"), msg_e).await;
    put(&mut d, &slot2("new", "spake"), msg_n).await;
    let chan_bad = pn.finish(&get(&mut d, &slot2("existing", "spake")).await.unwrap()).unwrap();
    put(&mut d, &slot2("new", "confirm"), chan_bad.confirmation().to_vec()).await;
    let chan_e = pe.finish(&get(&mut e, &slot2("new", "spake")).await.unwrap()).unwrap();
    assert!(chan_e.verify_peer_confirmation(&get(&mut e, &slot2("new", "confirm")).await.unwrap()).is_err(), "the existing device detects the wrong code");
    assert_eq!(e.call("POST", &format!("/v1/pair/{id2}/burn"), None, vec![]).await.status, 200);
    assert_eq!(put(&mut d, &slot2("new", "payload"), vec![1]).await, 404, "a burned session accepts nothing");
    assert!(get(&mut d, &slot2("existing", "spake")).await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_is_the_second_step_after_the_password_over_the_wire() {
    use cryptiom_auth_passkey::testing::Authenticator;
    let sys = start().await;
    assert_eq!(sys.identity().await.call("GET", "/v1/passkey/rp", None, vec![]).await.status, 404, "off until enabled");
    sys.svc.enable_passkeys(cryptiom_auth_passkey::RelyingParty { rp_id: "chat.example".into(), origins: vec!["https://chat.example".into(), "android:apk-key-hash:abc".into()] });
    let alice = sys.register("alice", b"welcome-code").await.unwrap();
    let (mut ic, access) = sys.identity_login(&alice).await;
    let rp = decode(&ic.call("GET", "/v1/passkey/rp", None, vec![]).await.body);
    assert_eq!(rp.get(0).and_then(Value::as_text), Some("chat.example"));

    let challenge = |body: &[u8]| -> [u8; 32] { decode(body).get(0).and_then(Value::as_bytes).unwrap().try_into().unwrap() };
    // Enrol a passkey with a registration ceremony.
    let auth = Authenticator::new(5);
    let ch = challenge(&ic.call("GET", "/v1/login/challenge", None, vec![]).await.body);
    let (cd, att) = auth.register("chat.example", "https://chat.example", &ch, 0x05, 0);
    let body = cbor::encode(&Obj::new().put(0, ch).put(1, cd).put(2, att).build()).unwrap();
    let r = ic.call("POST", "/v1/credentials/passkey", Some(&access), body).await;
    assert_eq!(r.status, 201, "{:?}", decode_error(&r.body));

    // Now the password alone only gets a ticket and a challenge, never a session.
    let body = cbor::encode(&Obj::new().put(0, "alice").put(1, alice.verifier).put(2, alice.dev.verifying_key().device_id().as_bytes()).build()).unwrap();
    let begin = async |ic: &mut Conn| {
        let r = ic.call("POST", "/v1/login", None, body.clone()).await;
        assert_eq!(r.status, 200, "{:?}", decode_error(&r.body));
        let v = decode(&r.body);
        assert_eq!(v.get(0), None, "no tokens from the password alone");
        assert_eq!(v.get(4), Some(&Value::Bool(true)));
        let ticket: [u8; 32] = v.get(5).and_then(Value::as_bytes).unwrap().try_into().unwrap();
        let ch: [u8; 32] = v.get(6).and_then(Value::as_bytes).unwrap().try_into().unwrap();
        (ticket, ch)
    };
    let finish = |ticket: [u8; 32], ch: [u8; 32], count: u32, origin: &str| {
        let (cd, ad, sig) = auth.assert("chat.example", origin, &ch, 0x05, count);
        cbor::encode(&Obj::new().put(0, ticket).put(1, auth.credential_id.clone()).put(2, cd).put(3, ad).put(4, sig).build()).unwrap()
    };
    let (ticket, ch) = begin(&mut ic).await;
    let r = ic.call("POST", "/v1/login/mfa", None, finish(ticket, ch, 1, "android:apk-key-hash:abc")).await;
    assert_eq!(r.status, 200, "{:?}", decode_error(&r.body));
    assert_eq!(decode(&r.body).get(0).and_then(Value::as_bytes).map(<[u8]>::len), Some(32), "now there are tokens");
    let (ticket, ch) = begin(&mut ic).await;
    assert_eq!(ic.call("POST", "/v1/login/mfa", None, finish(ticket, ch, 1, "https://chat.example")).await.status, 401, "a replayed counter");
    let (ticket, ch) = begin(&mut ic).await;
    assert_eq!(ic.call("POST", "/v1/login/mfa", None, finish(ticket, ch, 5, "https://phish.example")).await.status, 401, "an unlisted origin");
    // A wrong password never reaches the passkey step.
    let wrong = cbor::encode(&Obj::new().put(0, "alice").put(1, sys.verifier_for("alice", "nope")).put(2, alice.dev.verifying_key().device_id().as_bytes()).build()).unwrap();
    assert_eq!(ic.call("POST", "/v1/login", None, wrong).await.status, 401);

    // Changing the password: the old one is refused, the new one works.
    let new = sys.verifier_for("alice", "a better password");
    let change = |cur: [u8; 32]| cbor::encode(&Obj::new().put(0, cur).put(1, new).build()).unwrap();
    assert_eq!(ic.call("POST", "/v1/password", Some(&access), change(sys.verifier_for("alice", "wrong"))).await.status, 401);
    assert_eq!(ic.call("POST", "/v1/password", Some(&access), change(alice.verifier)).await.status, 200);
    let old = cbor::encode(&Obj::new().put(0, "alice").put(1, alice.verifier).put(2, alice.dev.verifying_key().device_id().as_bytes()).build()).unwrap();
    assert_eq!(ic.call("POST", "/v1/login", None, old).await.status, 401, "the old password no longer works");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_account_can_move_to_another_identity_server_and_keep_its_place_and_its_mentions() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let f = start_federated().await;
    f.a.federate(&[&f.b]);
    f.b.federate(&[&f.a]);
    let id_link = |s: &System| Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
    let (link_a, link_b) = (id_link(&f.a), id_link(&f.b));
    let guild_link = Enrollment { address: format!("127.0.0.1:{}", f.guild_addr.port()), installation_key: f.guild_pub.to_bytes(), root_der: f.guild_root.as_ref().to_vec() }.to_link();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-move-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &link_a, "alice", "test-password", Some("welcome-code")).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &link_a, "bob", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Moving House").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        alice.poll().unwrap();
        let before = alice.admin(&gid).unwrap().members.iter().find(|m| m.is_me).unwrap().account.clone();
        alice.set_nickname(&gid, &before, "Ally").unwrap();
        alice.send(&gid, &general, "written before the move").unwrap();

        // Alice's server is going away: she moves to the other one, and keeps everything.
        alice.move_account(&link_b, "test-password", Some("welcome-code")).unwrap();
        alice.poll().unwrap();
        let after = alice.admin(&gid).unwrap().members.iter().find(|m| m.is_me).unwrap().account.clone();
        assert_ne!(before, after, "a different server means a different account number");
        assert_eq!(alice.admin(&gid).unwrap().members.iter().find(|m| m.is_me).unwrap().nickname.as_deref(), Some("Ally"));

        // Bob sees the same person under the new account, and an old mention resolves to it.
        bob.poll().unwrap();
        let seen = bob.admin(&gid).unwrap();
        assert!(seen.members.iter().any(|m| m.account == after && m.nickname.as_deref() == Some("Ally")));
        assert!(!seen.members.iter().any(|m| m.account == before));
        assert!(seen.moved.contains(&(before.clone(), after.clone())));

        // She can still talk, and be heard, in the same channel.
        alice.send(&gid, &general, "written after the move").unwrap();
        bob.poll().unwrap();
        bob.poll().unwrap();
        let texts: Vec<String> = bob.history(&gid, &general).iter().map(|m| m.text.clone()).collect();
        assert!(texts.iter().any(|t| t == "written after the move"), "bob has {texts:?}; notices {:?}", bob.take_notices());

        // A mention written to her old account (an old message, or a client that has not heard) still reaches her.
        bob.send(&gid, &general, &format!("<@{before}> are you settled in?")).unwrap();
        alice.poll().unwrap();
        alice.poll().unwrap();
        let note = alice.history(&gid, &general).iter().find(|m| m.text.contains("settled in")).expect("alice reads it");
        assert!(note.mentions_you, "the mention followed her to the new account");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_app_adds_a_passkey_and_then_needs_it_to_sign_in() {
    use cryptiom_client::Client;
    use cryptiom_client_passkey::{AuthenticatorProvider, prompts};
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    s.svc.enable_passkeys(cryptiom_auth_passkey::RelyingParty { rp_id: "chat.example".into(), origins: vec!["https://chat.example".into()] });
    let id_link = Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-passkey-app-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a");
        let phone = SoftKey(Arc::new(std::sync::Mutex::new(webauthn_authenticator_rs::softpasskey::SoftPasskey::new(false))));
        let provider = |p: &SoftKey| -> Box<dyn cryptiom_client::PasskeyProvider> { Box::new(AuthenticatorProvider::new(p.clone(), prompts().0, false)) };

        let (mut alice, _) = Client::create_account(&path, "device passphrase", &id_link, "alice", "first password", Some("welcome-code")).unwrap();
        assert!(alice.add_passkey().unwrap_err().to_string().contains("no way to make passkeys"), "without a provider nothing can be added");
        alice.set_passkey_provider(provider(&phone));
        alice.add_passkey().expect("the realm accepts the passkey the phone made");
        drop(alice);

        // The password alone no longer signs in; with the passkey it does.
        let without = Client::unlock(&path, "device passphrase", None).err().unwrap();
        assert!(without.to_string().contains("passkey"), "{without}");
        let mut with = Client::unlock(&path, "device passphrase", Some(provider(&phone))).expect("password and passkey together");
        with.poll().unwrap();
        // A different passkey is not the account's.
        let stranger = SoftKey(Arc::new(std::sync::Mutex::new(webauthn_authenticator_rs::softpasskey::SoftPasskey::new(false))));
        assert!(Client::unlock(&path, "device passphrase", Some(provider(&stranger))).is_err());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_pairing_code_shares_nothing_and_both_computers_are_told() {
    use cryptiom_client::Client;
    use std::sync::mpsc::channel;
    let s = start().await;
    let (id_link, _) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-pair-bad-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (code_tx, code_rx) = channel::<String>();
        let (id1, d1) = (id_link.clone(), dir.clone());
        let first = std::thread::spawn(move || {
            let (mut alice, _) = Client::create_account(&d1.join("a1"), "pw", &id1, "alice", "test-password", Some("welcome-code")).unwrap();
            alice.pair_new_device(|text| code_tx.send(text.to_owned()).unwrap(), std::time::Duration::from_secs(30)).err().map(|e| e.to_string())
        });
        let text = code_rx.recv().unwrap();
        let wrong = format!("{}-{}", text.split('-').next().unwrap(), cryptiom_account_keys::pairing::PairingCode::generate().unwrap().display());
        let e = Client::join_account(&dir.join("b"), "pw", &id_link, "alice", "test-password", &wrong, None).err().expect("a wrong code is refused");
        assert!(e.to_string().contains("did not match"), "{e}");
        assert!(first.join().unwrap().expect("the first computer is told too").contains("did not match"));
        assert!(!dir.join("b").exists(), "nothing was saved on the new computer");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_computer_joins_the_account_by_pairing_and_takes_part_in_the_same_channels() {
    use cryptiom_client::Client;
    use std::sync::mpsc::channel;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-pair-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (code_tx, code_rx) = channel::<String>();
        let (invite_tx, invite_rx) = channel::<String>();
        let (go_tx, go_rx) = channel::<()>();
        let (done_tx, done_rx) = channel::<()>();
        let (seen_tx, seen_rx) = channel::<Vec<String>>();
        let (revoke_tx, revoke_rx) = channel::<()>();
        let (revoked_tx, revoked_rx) = channel::<()>();

        // The first computer: makes the account and a community, then adds the second computer when asked.
        let (id1, g1, d1) = (id_link.clone(), guild_link.clone(), dir.clone());
        let first = std::thread::spawn(move || {
            let (mut alice, _) = Client::create_account(&d1.join("a1"), "pw", &id1, "alice", "test-password", Some("welcome-code")).unwrap();
            let gid = alice.create_guild(&g1, "Home").unwrap();
            invite_tx.send(alice.invite(&gid).unwrap()).unwrap();
            go_rx.recv().unwrap();
            alice.pair_new_device(|text| code_tx.send(text.to_owned()).unwrap(), std::time::Duration::from_secs(60)).expect("the first computer adds the second");
            done_rx.recv().unwrap();
            alice.poll().unwrap();
            let general = alice.guilds()[0].channels[0].id;
            seen_tx.send(alice.history(&gid, &general).iter().map(|m| m.text.clone()).collect()).unwrap();
            // Later the first computer revokes the second (it was lost).
            revoke_rx.recv().unwrap();
            let lost = alice.devices().into_iter().find(|d| !d.this_computer && !d.revoked).expect("the second computer is listed");
            assert!(alice.revoke_device(&alice.devices().into_iter().find(|d| d.this_computer).unwrap().id).is_err(), "a computer cannot revoke itself");
            alice.revoke_device(&lost.id).expect("revoked");
            assert_eq!(alice.devices().iter().filter(|d| !d.revoked).count(), 1);
            revoked_tx.send(()).unwrap();
        });

        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite_rx.recv().unwrap()).unwrap();
        go_tx.send(()).unwrap();
        let text = code_rx.recv().unwrap();

        // The second computer: a new profile with its own device keys, signed in with the same password.
        let mut alice2 = Client::join_account(&dir.join("a2"), "another passphrase", &id_link, "alice", "test-password", &text, None).expect("the second computer joins");
        let gid = alice2.guilds()[0].id;
        let general = alice2.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).expect("it joined the community's channel with its own keys");
        assert_eq!(alice2.guilds()[0].name, "Home");

        // It talks in the same channel, and the other member (who never heard of it) reads that.
        alice2.send(&gid, &general, "hello from the second computer").unwrap();
        bob.poll().unwrap();
        assert!(bob.history(&gid, &general).iter().any(|m| m.text == "hello from the second computer" && m.readable), "bob reads the second computer's message");
        // And the new computer reads what bob says back.
        bob.send(&gid, &general, "welcome").unwrap();
        alice2.poll().unwrap();
        assert!(alice2.history(&gid, &general).iter().any(|m| m.text == "welcome"));

        // The new computer survives a restart with its own passphrase, and no other passphrase opens it.
        drop(alice2);
        assert!(Client::unlock(&dir.join("a2"), "pw", None).is_err());
        let mut alice2 = Client::unlock(&dir.join("a2"), "another passphrase", None).expect("a restarted second computer signs in by itself");
        assert_eq!(alice2.guilds().len(), 1);
        alice2.poll().unwrap();

        done_tx.send(()).unwrap();
        let seen = seen_rx.recv().unwrap();
        assert!(seen.contains(&"hello from the second computer".to_owned()), "the first computer sees it too: {seen:?}");

        // The second computer is lost: the first revokes it. It can no longer sign in, send, or read anything new.
        revoke_tx.send(()).unwrap();
        revoked_rx.recv().unwrap();
        first.join().unwrap();
        bob.poll().unwrap();
        bob.send(&gid, &general, "after the revocation").unwrap();
        assert!(alice2.send(&gid, &general, "I am still here").is_err(), "the revoked computer cannot send");
        let _ = alice2.poll();
        assert!(!alice2.history(&gid, &general).iter().any(|m| m.text == "after the revocation"), "and reads nothing sent after it was revoked");

        // Once revoked, it cannot sign in again either.
        drop(alice2);
        assert!(Client::unlock(&dir.join("a2"), "another passphrase", None).is_err(), "a revoked computer cannot sign in");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_comes_back_from_a_recovery_code_when_every_computer_is_gone() {
    use cryptiom_client::Client;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-recover-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, old_codes) = Client::create_account(&dir.join("old"), "pw", &id_link, "alice", "old password", Some("welcome-code")).unwrap();
        assert_eq!(old_codes.len(), 10, "ten codes are shown at registration");
        let gid = alice.create_guild(&guild_link, "Home").unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        // Nothing is online any more: the only computer alice had is gone.
        drop(alice);

        // A wrong code, and a code for the wrong person, do nothing.
        assert!(Client::recover_account(&dir.join("x"), "np", &id_link, "alice", "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-A", "a new password").is_err());
        assert!(!dir.join("x").exists());
        assert!(Client::recover_account(&dir.join("x"), "np", &id_link, "alice", &old_codes[0], "short").is_err(), "the new password must be long enough");

        let (mut alice, new_codes) = Client::recover_account(&dir.join("new"), "new passphrase", &id_link, "alice", &old_codes[0], "a new password").expect("a recovery code gets the account back with no other computer online");
        assert_eq!(new_codes.len(), 10);
        assert!(new_codes.iter().all(|c| !old_codes.contains(c)), "the kit was replaced with new codes");
        let notices = alice.take_notices();
        assert_eq!(alice.guilds().len(), 1, "the community list came back from the account vault ({notices:?})");
        assert_eq!(alice.guilds()[0].name, "Home");
        // Until someone takes the lost computer out of each channel's key group the new one cannot join it: bob, still
        // online, notices at his next poll and does it, and then the next poll here joins.
        bob.refresh_keys();
        bob.poll().unwrap();
        alice.poll().unwrap();
        let general = alice.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap_or_else(|| panic!("it rejoined the channel with its new keys ({notices:?})"));

        // It talks with the people who were already there, who never had to do anything.
        alice.send(&gid, &general, "I am back").unwrap();
        bob.poll().unwrap();
        assert!(bob.history(&gid, &general).iter().any(|m| m.text == "I am back" && m.readable));
        bob.send(&gid, &general, "welcome back").unwrap();
        alice.poll().unwrap();
        assert!(alice.history(&gid, &general).iter().any(|m| m.text == "welcome back"));

        // The old codes are all worthless, the old computer's profile is dead, and the new one restarts fine.
        for code in [&old_codes[0], &old_codes[3]] {
            assert!(Client::recover_account(&dir.join("again"), "np", &id_link, "alice", code, "another password").is_err(), "an old code no longer works");
        }
        assert!(Client::unlock(&dir.join("old"), "pw", None).is_err(), "the lost computer was revoked");
        drop(alice);
        assert!(Client::unlock(&dir.join("new"), "new passphrase", None).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_computer_signs_in_with_only_the_username_and_password() {
    use cryptiom_client::Client;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-pwsignin-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("one"), "pw", &id_link, "alice", "a long password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Home").unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        let general = alice.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap();
        alice.send(&gid, &general, "before").unwrap();
        // Alice's only computer is switched off for good: nothing is online to pair with, and no recovery code is used.
        drop(alice);

        assert!(Client::sign_in_with_password(&dir.join("x"), "np", &id_link, "alice", "the wrong password", None).is_err());
        assert!(!dir.join("x").exists(), "a wrong password leaves nothing behind");
        let mut alice = Client::sign_in_with_password(&dir.join("two"), "other passphrase", &id_link, "alice", "a long password", None).expect("the username and password are enough");
        let notices = alice.take_notices();
        assert_eq!(alice.guilds().len(), 1, "the communities came back ({notices:?})");
        assert_eq!(alice.devices().len(), 2, "this is a second computer of the same account");
        bob.refresh_keys();
        bob.poll().unwrap();
        alice.poll().unwrap();
        let general = alice.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap_or_else(|| panic!("it joined the channel ({notices:?})"));
        alice.send(&gid, &general, "from the new computer").unwrap();
        bob.poll().unwrap();
        assert!(bob.history(&gid, &general).iter().any(|m| m.text == "from the new computer" && m.readable));

        // A changed password carries over: the old one stops working for new computers, the new one works.
        alice.change_password("a long password", "a changed password").unwrap();
        assert!(Client::sign_in_with_password(&dir.join("three"), "np", &id_link, "alice", "a long password", None).is_err());
        let changed = Client::sign_in_with_password(&dir.join("three"), "np", &id_link, "alice", "a changed password", None);
        assert!(changed.is_ok(), "new password sign-in failed: {:?}", changed.err());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_passkey_alone_names_the_account_on_a_new_computer() {
    use cryptiom_client::Client;
    use cryptiom_client_passkey::{AuthenticatorProvider, prompts};
    let s = start().await;
    s.svc.enable_passkeys(cryptiom_auth_passkey::RelyingParty { rp_id: "chat.example".into(), origins: vec!["https://chat.example".into()] });
    let (id_link, _) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-passkey-alone-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // `true` makes the software key claim it checked a PIN, which is what a passkey used alone must have.
        let soft = || SoftKey(Arc::new(std::sync::Mutex::new(webauthn_authenticator_rs::softpasskey::SoftPasskey::new(true))));
        let key = ResidentKey { inner: Some(soft()), ids: Default::default() };
        let provider = |p: &ResidentKey| -> Box<dyn cryptiom_client::PasskeyProvider> { Box::new(AuthenticatorProvider::new(p.clone(), prompts().0, false)) };
        let (mut alice, _) = Client::create_account(&dir.join("one"), "pw", &id_link, "alice", "a long password", Some("welcome-code")).unwrap();
        alice.set_passkey_provider(provider(&key));
        alice.add_passkey().unwrap();
        drop(alice);

        // A passkey the realm does not know signs nobody in.
        let stranger = ResidentKey { inner: Some(soft()), ids: Default::default() };
        stranger.ids.lock().unwrap().push(vec![9; 32]);
        assert!(Client::sign_in_with_passkey(&dir.join("x"), "np", &id_link, "a long password", provider(&stranger)).is_err());
        assert!(!dir.join("x").exists());
        // The passkey names the account, no username given; the wrong password still cannot open the saved keys.
        assert!(Client::sign_in_with_passkey(&dir.join("x"), "np", &id_link, "not the password", provider(&key)).is_err());
        let two = Client::sign_in_with_passkey(&dir.join("two"), "np", &id_link, "a long password", provider(&key)).expect("the passkey picks the account");
        assert_eq!(two.handle(), "alice");
        assert_eq!(two.devices().len(), 2);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

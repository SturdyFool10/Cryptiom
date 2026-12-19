//! Direct messages, safety numbers and blocking.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dm_travels_user_to_their_server_to_the_recipients_server_to_the_recipient() {
    let (a, b) = (start().await, start().await);
    a.federate(&[&b]);
    b.federate(&[&a]);
    let alice = a.register("alice", b"welcome-code").await.unwrap();
    let bob = b.register("bob", b"welcome-code").await.unwrap();
    let ((mut ac, at), (mut bc, bt)) = (a.identity_login(&alice).await, b.identity_login(&bob).await);

    // user -> their server -> the recipient's server
    let r = ac.call("POST", "/v1/dm", Some(&at), dm_envelope(&alice, &bob.account, "hello across servers")).await;
    assert_eq!((r.status, decode(&r.body).get(0).and_then(Value::as_u64)), (200, Some(1)), "queued for the other realm");
    // -> the recipient. A stranger lands in the request box, not the inbox.
    assert_eq!(inbox_texts(&bc.call("GET", "/v1/dm/inbox", Some(&bt), vec![]).await.body), Vec::<String>::new());
    let reqs = bc.call("GET", "/v1/dm/requests", Some(&bt), vec![]).await;
    assert_eq!(inbox_texts(&reqs.body), ["hello across servers"]);
    // The first server keeps nothing once the relay succeeded.
    assert_eq!(inbox_texts(&ac.call("GET", "/v1/dm/requests", Some(&at), vec![]).await.body), Vec::<String>::new());

    // Bob accepts; the next message goes to his inbox, and he can answer.
    assert_eq!(bc.call("POST", "/v1/dm/accept", Some(&bt), account_body(&alice.account)).await.status, 200);
    ac.call("POST", "/v1/dm", Some(&at), dm_envelope(&alice, &bob.account, "second")).await;
    assert_eq!(inbox_texts(&bc.call("GET", "/v1/dm/inbox", Some(&bt), vec![]).await.body), ["hello across servers", "second"]);
    let r = bc.call("POST", "/v1/dm", Some(&bt), dm_envelope(&bob, &alice.account, "hi alice")).await;
    assert_eq!(r.status, 200);
    assert_eq!(inbox_texts(&ac.call("GET", "/v1/dm/requests", Some(&at), vec![]).await.body), ["hi alice"]);

    // Blocking is silent to the sender.
    assert_eq!(ac.call("POST", "/v1/dm/block", Some(&at), account_body(&bob.account)).await.status, 200);
    let r = bc.call("POST", "/v1/dm", Some(&bt), dm_envelope(&bob, &alice.account, "are you there?")).await;
    assert_eq!(r.status, 200);
    assert_eq!(inbox_texts(&ac.call("GET", "/v1/dm/requests", Some(&at), vec![]).await.body), Vec::<String>::new(), "the block also discarded his pending request");

    // The relay endpoint is not an open door: unsigned and unknown-peer frames are refused.
    let r = ac.call("POST", "/v1/federation/dm", None, b"not a frame".to_vec()).await;
    assert_eq!(r.status, 403);
    let stranger = InstallationKey::generate().unwrap();
    let frame = cryptiom_dm::RelayFrame::sign(stranger.signing_key(), a.svc.issuer(), UtcMicros::now(), dm_envelope(&alice, &bob.account, "spoof")).unwrap().encode();
    assert_eq!(bc.call("POST", "/v1/federation/dm", None, frame).await.status, 403, "signed by a key B did not pin for realm A");
    assert_eq!(inbox_texts(&bc.call("GET", "/v1/dm/requests", Some(&bt), vec![]).await.body), Vec::<String>::new());

    // Without a session none of the mailbox endpoints answer.
    assert_eq!(bc.call("GET", "/v1/dm/inbox", None, vec![]).await.status, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dm_to_an_unreachable_server_is_accepted_and_kept_in_the_queue() {
    let (a, b) = (start().await, start().await);
    // A knows B at an address nobody listens on, as if B were down.
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let peer = crate::PinnedPeer { addr: dead, server_name: rustls::pki_types::ServerName::IpAddress(dead.ip().into()), tls: b.identity_cfg.clone(), installation_key: b.identity_pub };
    let fed = Arc::new(crate::HttpFederation::new([(b.svc.issuer(), peer)].into(), tokio::runtime::Handle::current()));
    a.svc.enable_federation(Federation { installation_key: InstallationKey::from_bytes(&a.identity_secret), peers: fed.clone(), out: fed });
    b.federate(&[&a]);
    let alice = a.register("alice", b"welcome-code").await.unwrap();
    let bob = b.register("bob", b"welcome-code").await.unwrap();
    let ((mut ac, at), (mut bc, bt)) = (a.identity_login(&alice).await, b.identity_login(&bob).await);

    let r = ac.call("POST", "/v1/dm", Some(&at), dm_envelope(&alice, &bob.account, "patience")).await;
    assert_eq!(r.status, 200, "accepted even though the other server is unreachable");
    assert_eq!(inbox_texts(&bc.call("GET", "/v1/dm/requests", Some(&bt), vec![]).await.body), Vec::<String>::new());
    assert_eq!(a.svc.dm_dead_letters().unwrap(), 0, "waiting, not lost");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_client_is_woken_the_moment_a_dm_arrives_from_another_server() {
    let (a, b) = (start().await, start().await);
    a.federate(&[&b]);
    b.federate(&[&a]);
    let alice = a.register("alice", b"welcome-code").await.unwrap();
    let bob = b.register("bob", b"welcome-code").await.unwrap();
    let ((mut ac, at), (mut bc, bt)) = (a.identity_login(&alice).await, b.identity_login(&bob).await);

    // Bob's device parks a request for new mail (stranger mail arrives as a request).
    let mut waiting = b.identity().await;
    let bt2 = bt.clone();
    let started = std::time::Instant::now();
    let poll = tokio::spawn(async move { waiting.call("GET", "/v1/dm/requests?wait=20", Some(&bt2), vec![]).await });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    ac.call("POST", "/v1/dm", Some(&at), dm_envelope(&alice, &bob.account, "wake up")).await;
    let r = poll.await.unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(10), "woken by the delivery, not by the timeout");
    assert_eq!(inbox_texts(&r.body), ["wake up"]);

    // Mail already waiting is returned at once, and a quiet wait ends empty at its deadline.
    let t = std::time::Instant::now();
    assert_eq!(inbox_texts(&bc.call("GET", "/v1/dm/requests?wait=20", Some(&bt), vec![]).await.body), ["wake up"]);
    assert!(t.elapsed() < std::time::Duration::from_secs(2));
    let t = std::time::Instant::now();
    assert_eq!(inbox_texts(&bc.call("GET", "/v1/dm/inbox?after=0&wait=1", Some(&bt), vec![]).await.body), Vec::<String>::new());
    assert!(t.elapsed() >= std::time::Duration::from_millis(900));
    assert_eq!(bc.call("GET", "/v1/dm/inbox?wait=1", None, vec![]).await.status, 401, "waiting needs a session too");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_messages_are_encrypted_requested_accepted_and_answered() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let id_link = Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-dm-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();

        assert!(alice.start_dm("nobody-here").is_err(), "unknown usernames are refused");
        let to_bob = alice.start_dm("@bob").unwrap();
        alice.dm_send(&to_bob, "hi bob, it's alice").unwrap();

        // A stranger's first message is a request, not a conversation.
        assert!(bob.poll_dms().unwrap());
        let d = &bob.dms()[0];
        assert_eq!((d.accepted, d.name.as_str(), d.history[0].text.as_str()), (false, "alice", "hi bob, it's alice"));
        let alice_id = d.peer.clone();
        bob.dm_accept(&alice_id).unwrap();
        bob.dm_send(&alice_id, "hi alice!").unwrap();
        alice.dm_send(&to_bob, "second").unwrap();

        // Alice wrote first, so bob's reply is welcome in her inbox; bob now gets her next message normally.
        assert!(alice.poll_dms().unwrap());
        let texts: Vec<&str> = alice.dms()[0].history.iter().map(|m| m.text.as_str()).collect();
        assert_eq!(texts.len(), 3);
        for want in ["hi bob, it's alice", "hi alice!", "second"] {
            assert!(texts.contains(&want), "missing {want}");
        }
        assert!(alice.dms()[0].history.iter().any(|m| m.text == "hi alice!" && m.name == "bob"));
        assert!(alice.dms()[0].accepted);
        bob.poll_dms().unwrap();
        let b = &bob.dms()[0];
        assert!(b.accepted);
        assert_eq!(b.history.iter().filter(|m| m.text == "second").count(), 1, "stored once even though it first came as a request");
        assert!(!bob.poll_dms().unwrap(), "nothing new");

        // Declining removes the conversation.
        let (mut carol, _) = Client::create_account(&dir.join("c"), "pw", &id_link, "carol", "test-password", Some("welcome-code")).unwrap();
        let to_bob_c = carol.start_dm("bob").unwrap();
        carol.dm_send(&to_bob_c, "spam?").unwrap();
        bob.poll_dms().unwrap();
        let carol_id = bob.dms().iter().find(|d| d.name == "carol").unwrap().peer.clone();
        bob.dm_decline(&carol_id).unwrap();
        assert!(bob.dms().iter().all(|d| d.name != "carol"));

        // History survives a restart.
        drop(alice);
        let alice = Client::unlock(&dir.join("a"), "pw", None).unwrap();
        assert!(alice.dms()[0].history.iter().any(|m| m.text == "hi alice!"));
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn two_people_see_the_same_safety_number_and_can_mark_it_verified() {
    use cryptiom_client::{Client, SafetyStatus};
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let id_link = link(s.identity_addr, &s.identity_pub, &s.identity_root);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-safety-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap();
        let ((mut alice, _), (mut bob, _), (carol, _)) = (mk("alice"), mk("bob"), mk("carol"));
        let (a, b, c) = (alice.my_sender_id(), bob.my_sender_id(), carol.my_sender_id());

        let (n1, n2) = (alice.safety_number(&b).unwrap(), bob.safety_number(&a).unwrap());
        assert_eq!(n1.number, n2.number, "both sides read out the same number");
        assert_eq!(n1.number.split(' ').count(), 12);
        assert_eq!(n1.status, SafetyStatus::Unverified);
        assert_ne!(n1.number, alice.safety_number(&c).unwrap().number, "each pair has its own number");
        assert_eq!(alice.verification(&b), None);

        alice.set_verified(&b, true).unwrap();
        assert_eq!(alice.verification(&b), Some(SafetyStatus::Verified));
        assert_eq!(alice.safety_number(&b).unwrap().status, SafetyStatus::Verified);
        assert_eq!(bob.safety_number(&a).unwrap().status, SafetyStatus::Unverified, "verification is each person's own record");
        alice.set_verified(&b, false).unwrap();
        assert_eq!(alice.verification(&b), None);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn blocking_keeps_your_messages_from_them_and_tells_them_when_they_write_to_you() {
    use cryptiom_client::Client;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-block-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Home").unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        let (mut carol, _) = Client::create_account(&dir.join("c"), "pw", &id_link, "carol", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        carol.join(&alice.invite(&gid).unwrap()).unwrap();
        let general = alice.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap();
        for _ in 0..2 {
            for c in [&mut alice, &mut bob, &mut carol] {
                c.poll().unwrap();
            }
        }
        let (alice_id, bob_id) = (alice.my_sender_id(), bob.my_sender_id());

        // Before anything: everyone reads everyone.
        alice.send(&gid, &general, "hello all").unwrap();
        bob.poll().unwrap();
        assert!(bob.history(&gid, &general).iter().any(|m| m.text == "hello all" && m.readable));

        // Alice ignores nobody yet; she blocks bob. Her next message is sealed away from him but not from carol or herself.
        alice.block(&bob_id).unwrap();
        assert!(alice.is_hidden(&bob_id) && alice.blocked() == [bob_id.clone()]);
        alice.send(&gid, &general, "for carol only, not bob").unwrap();
        for c in [&mut bob, &mut carol, &mut alice] {
            c.poll().unwrap();
        }
        let seen_by = |c: &Client| c.history(&gid, &general).iter().find(|m| m.sender == alice_id && !m.id.is_empty() && (m.text == "for carol only, not bob" || m.text.is_empty()) && m.seq > 1).map(|m| (m.readable, m.text.clone()));
        assert_eq!(seen_by(&carol), Some((true, "for carol only, not bob".to_owned())), "carol still reads it");
        assert_eq!(seen_by(&alice), Some((true, "for carol only, not bob".to_owned())), "and so does alice's own other device");
        let (readable, text) = seen_by(&bob).expect("bob receives the message");
        assert!(!readable && text.is_empty(), "but bob cannot open it");

        // Everyone else's messages stay readable to bob, and bob's messages are hidden from alice (still stored, not shown).
        carol.send(&gid, &general, "carol says hi to everyone").unwrap();
        bob.send(&gid, &general, "bob talks").unwrap();
        for c in [&mut bob, &mut alice, &mut carol] {
            c.poll().unwrap();
        }
        assert!(bob.history(&gid, &general).iter().any(|m| m.text == "carol says hi to everyone" && m.readable));
        assert!(alice.history(&gid, &general).iter().any(|m| m.text == "bob talks" && alice.is_hidden(&m.sender)));

        // Alice's reactions, polls and votes are sealed from bob too, and she can still use all three while he is blocked.
        let carols = alice.history(&gid, &general).iter().find(|m| m.text == "carol says hi to everyone").map(|m| m.id.clone()).unwrap();
        alice.react(&gid, &general, &carols, "👍", true).unwrap();
        alice.send_poll(&gid, &general, "Which night?", &["Friday".to_string(), "Saturday".to_string()], false, None, None).unwrap();
        for c in [&mut bob, &mut carol, &mut alice] {
            c.poll().unwrap();
        }
        let poll_of = |c: &Client| c.history(&gid, &general).iter().find(|m| m.poll.is_some() || m.text == "Which night?").map(|m| (m.id.clone(), m.readable));
        let (poll_id, carol_reads) = poll_of(&carol).expect("carol gets the poll");
        assert!(carol_reads, "carol reads the poll");
        assert!(!poll_of(&bob).is_some_and(|(_, readable)| readable), "bob cannot read it");
        assert_eq!(carol.history(&gid, &general).iter().find(|m| m.id == carols).map(|m| m.reactions.len()), Some(1), "carol sees alice's reaction");
        assert_eq!(bob.history(&gid, &general).iter().find(|m| m.id == carols).map(|m| m.reactions.len()), Some(0), "bob does not");
        alice.vote(&gid, &general, &poll_id, &[1]).unwrap();
        carol.poll().unwrap();
        bob.poll().unwrap();
        assert_eq!(carol.history(&gid, &general).iter().find(|m| m.id == poll_id).map(|m| m.votes.len()), Some(1), "carol sees alice's vote");

        // Bob writing to alice directly is refused, and he is told why.
        let e = bob.dm_send(&alice_id, "can we talk?").unwrap_err().to_string();
        assert!(e.contains("blocked"), "{e}");

        // Unblocking restores both. An ignore does the sealing too, with nothing said to the other person.
        alice.unblock(&bob_id).unwrap();
        alice.ignore(&bob_id).unwrap();
        alice.send(&gid, &general, "ignored, so sealed").unwrap();
        bob.poll().unwrap();
        assert!(!bob.history(&gid, &general).iter().any(|m| m.text == "ignored, so sealed"), "bob cannot read it");
        alice.unignore(&bob_id).unwrap();
        alice.send(&gid, &general, "back to normal").unwrap();
        bob.poll().unwrap();
        assert!(bob.history(&gid, &general).iter().any(|m| m.text == "back to normal" && m.readable));
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

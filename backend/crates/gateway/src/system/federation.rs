//! People on more than one realm.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_from_two_realms_share_a_guild_and_verify_each_other() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let f = start_federated().await;
    let id_link = |s: &System| Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
    let (link_a, link_b) = (id_link(&f.a), id_link(&f.b));
    let guild_link = Enrollment { address: format!("127.0.0.1:{}", f.guild_addr.port()), installation_key: f.guild_pub.to_bytes(), root_der: f.guild_root.as_ref().to_vec() }.to_link();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-fed-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Alice's account is on realm A, Bob's on realm B. They never talk to each other's identity server.
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &link_a, "alice", "test-password", Some("welcome-code")).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &link_b, "bob", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Both Realms").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        assert_eq!(bob.guilds().len(), 1, "a member of another realm can join");

        // Messages verify in both directions, which needs each side to have the other's certified device keys.
        bob.send(&gid, &general, "hello from realm B").unwrap();
        alice.poll().unwrap();
        assert!(alice.history(&gid, &general).iter().any(|m| m.text == "hello from realm B"));
        alice.send(&gid, &general, "hello from realm A").unwrap();
        bob.poll().unwrap();
        assert!(bob.history(&gid, &general).iter().any(|m| m.text == "hello from realm A"));
        // The member list shows both, with names from each member's own realm.
        let names: Vec<String> = alice.admin(&gid).unwrap().members.iter().map(|m| m.name.clone()).collect();
        assert!(names.iter().any(|n| n == "alice") && names.len() == 2, "{names:?}");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guild_accepts_any_realm_except_the_ones_it_denies() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    for deny_b in [false, true] {
        let f = start_open_federated(deny_b).await;
        let id_link = |s: &System| Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
        let (link_a, link_b) = (id_link(&f.a), id_link(&f.b));
        let guild_link = Enrollment { address: format!("127.0.0.1:{}", f.guild_addr.port()), installation_key: f.guild_pub.to_bytes(), root_der: f.guild_root.as_ref().to_vec() }.to_link();
        tokio::task::spawn_blocking(move || {
            let dir = std::env::temp_dir().join(format!("cryptiom-open-test-{}-{deny_b}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &link_a, "alice", "test-password", Some("welcome-code")).unwrap();
            let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &link_b, "bob", "test-password", Some("welcome-code")).unwrap();
            // Nobody configured either realm: alice's is learned when she first logs in.
            let gid = alice.create_guild(&guild_link, "Open to all").unwrap();
            let general = alice.guilds()[0].channels[0].id;
            let invite = alice.invite(&gid).unwrap();
            if deny_b {
                let err = bob.join(&invite).unwrap_err().to_string();
                assert!(err.contains("does not accept your account's realm"), "{err}");
                assert!(bob.guilds().is_empty());
            } else {
                bob.join(&invite).unwrap();
                bob.send(&gid, &general, "from a realm nobody listed").unwrap();
                alice.poll().unwrap();
                assert!(alice.history(&gid, &general).iter().any(|m| m.text == "from a realm nobody listed"));
            }
            std::fs::remove_dir_all(&dir).ok();
        })
        .await
        .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_on_different_realms_can_message_each_other_from_a_shared_guild() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let f = start_federated().await;
    // The two Identity Servers are connected to each other (their operators did this).
    f.a.federate(&[&f.b]);
    f.b.federate(&[&f.a]);
    let id_link = |s: &System| Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
    let (link_a, link_b) = (id_link(&f.a), id_link(&f.b));
    let guild_link = Enrollment { address: format!("127.0.0.1:{}", f.guild_addr.port()), installation_key: f.guild_pub.to_bytes(), root_der: f.guild_root.as_ref().to_vec() }.to_link();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-xdm-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &link_a, "alice", "test-password", Some("welcome-code")).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &link_b, "bob", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Both Realms").unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        alice.poll().unwrap();

        // Alice picks bob from the member list (a different realm) and writes to him.
        let bob_id = alice.admin(&gid).unwrap().members.iter().find(|m| !m.is_me).unwrap().account.clone();
        let to_bob = alice.start_dm_with(&bob_id).unwrap();
        alice.dm_send(&to_bob, "hello across realms").unwrap();

        // It arrives at bob's own server as a request, and he can read it (alice's keys come through the guild).
        assert!(bob.poll_dms().unwrap());
        let d = &bob.dms()[0];
        assert_eq!((d.accepted, d.history[0].text.as_str()), (false, "hello across realms"));
        let alice_id = d.peer.clone();
        bob.dm_accept(&alice_id).unwrap();
        bob.dm_send(&alice_id, "hi from realm B").unwrap();
        assert!(alice.poll_dms().unwrap());
        assert!(alice.dms()[0].history.iter().any(|m| m.text == "hi from realm B"));

        // Someone on a realm none of your servers knows cannot be checked, and is refused with a reason.
        let err = alice.dm_send(&"ab".repeat(32), "hi").unwrap_err().to_string();
        assert!(err.contains("other servers"), "{err}");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

//! Moving a guild to another server and following it there, over real TLS, with real clients.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_moves_a_guild_to_another_server_and_everyone_follows_with_history_files_and_keys_intact() {
    use cryptiom_client::Client;
    let s = start().await;
    let other = s.another_guild_server().await;
    let (id_link, old_link) = links(&s);
    let new_link = other.link();
    let new_svc = other.svc.clone();
    let old_svc = s.guild_svc.clone();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-move-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |n: &str| Client::create_account(&dir.join(n), "pw", &id_link, n, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob, mut dave) = (mk("alice"), mk("bobby"), mk("dave"));
        let gid = alice.create_guild(&old_link, "Home").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let side = alice.add_channel(&gid, "side").unwrap();
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        dave.join(&invite).unwrap();

        // Some history: words, a file, a message that is taken back, a second channel.
        alice.send(&gid, &general, "first").unwrap();
        bob.poll().unwrap();
        bob.send(&gid, &general, "second").unwrap();
        let notes = dir.join("notes.txt");
        std::fs::write(&notes, b"the notes everyone needs").unwrap();
        alice.send_files(&gid, &general, &[(notes, false)], "see the notes").unwrap();
        alice.send(&gid, &side, "in the side channel").unwrap();
        alice.poll().unwrap();
        bob.poll().unwrap();
        let doomed = alice.history(&gid, &general).iter().find(|m| m.text == "first").unwrap().id.clone();
        alice.delete(&gid, &general, &doomed).unwrap();
        bob.poll().unwrap();
        let before = bob.history(&gid, &general).iter().map(|m| m.text.clone()).collect::<Vec<_>>();

        // An ordinary member cannot move it. Neither can the guild be moved to the server it is already on.
        dave.poll().unwrap();
        let refused = dave.move_guild(&gid, &new_link).unwrap_err().to_string();
        assert!(refused.contains("Administrator"), "{refused}");
        assert!(alice.move_guild(&gid, &old_link).unwrap_err().to_string().contains("already"));

        // Bob is made an administrator without owning the guild, and he does the move.
        alice.create_role(&gid, "Admins", 0, cryptiom_guild_state::Permissions::ADMINISTRATOR.bits()).unwrap();
        let role = alice.admin(&gid).unwrap().roles.iter().find(|r| r.name == "Admins").unwrap().id.clone();
        let bob_id = alice.admin(&gid).unwrap().members.iter().find(|m| m.name == "bobby").unwrap().account.clone();
        alice.set_role(&gid, &bob_id, &role, true).unwrap();
        bob.poll().unwrap();
        let report = bob.move_guild(&gid, &new_link).unwrap();
        assert!(report.messages >= 4 && report.files >= 1, "{report:?}");
        assert_eq!(bob.guild_server(&gid).unwrap(), new_link, "the administrator who moved it is already there");

        // The others follow by themselves on their next look, with nothing asked of them.
        for c in [&mut alice, &mut dave] {
            assert_ne!(c.guild_server(&gid).unwrap(), new_link);
            c.poll().unwrap();
            assert_eq!(c.guild_server(&gid).unwrap(), new_link, "followed");
            assert!(c.take_notices().iter().any(|n| n.contains("moved to a new server")));
        }
        // What was said is still there, in the same places, and readable.
        assert_eq!(alice.history(&gid, &general).iter().map(|m| m.text.clone()).collect::<Vec<_>>(), before);
        let notes_msg = alice.history(&gid, &general).iter().find(|m| !m.files.is_empty()).cloned().unwrap();
        assert_eq!(alice.fetch_file(&gid, &notes_msg.files[0].id).unwrap(), b"the notes everyone needs");
        // The old server took nothing after the word that the guild moved, whoever tried (everything that follows goes to the new one).
        let old_head = old_svc.guild_head(&gid).unwrap();
        let new_head_at_move = new_svc.guild_head(&gid).unwrap();
        assert_eq!(old_head, new_head_at_move, "both hold the log up to the move and no further");
        // New things work on the new server, for old members and in the keyed channels they already had.
        dave.send(&gid, &side, "hello from the new place").unwrap();
        alice.poll().unwrap();
        assert!(alice.history(&gid, &side).iter().any(|m| m.text == "hello from the new place"));
        bob.send(&gid, &general, "and in general").unwrap();
        dave.poll().unwrap();
        assert!(dave.history(&gid, &general).iter().any(|m| m.text == "and in general"));
        // Dave never saw what the old server held that he could not have: nothing of it is new to him, and nothing is doubled.
        assert_eq!(dave.history(&gid, &general).iter().filter(|m| m.text == "second").count(), 1);

        // The new server holds the guild, and the old one did not move on.
        assert!(new_svc.guild_head(&gid).unwrap().seq >= old_head.seq);
        assert_eq!(old_svc.guild_head(&gid).unwrap(), old_head);
        // A newcomer joins through an invite made on the new server.
        let mut erin = mk("erin");
        erin.join(&alice.invite(&gid).unwrap()).unwrap();
        erin.send(&gid, &general, "hi, I am new").unwrap();
        alice.poll().unwrap();
        assert!(alice.history(&gid, &general).iter().any(|m| m.text == "hi, I am new"));
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_who_moves_to_another_identity_server_keeps_their_conversations_even_if_the_old_server_is_gone() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let f = start_federated().await;
    f.a.federate(&[&f.b]);
    f.b.federate(&[&f.a]);
    let id_link = |s: &System| Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
    let (link_a, link_b) = (id_link(&f.a), id_link(&f.b));
    let guild_link = Enrollment { address: format!("127.0.0.1:{}", f.guild_addr.port()), installation_key: f.guild_pub.to_bytes(), root_der: f.guild_root.as_ref().to_vec() }.to_link();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-dm-move-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |n: &str, link: &str| Client::create_account(&dir.join(n), "pw", link, n, "test-password", Some("welcome-code")).unwrap().0;
        // Alice is on the first server; Bob and Eve are on the second. A guild they are all in lets their computers check each other's keys across servers.
        let (mut alice, mut bob, mut eve) = (mk("alice", &link_a), mk("bob", &link_b), mk("eve", &link_b));
        let gid = alice.create_guild(&guild_link, "Neighbours").unwrap();
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        eve.join(&invite).unwrap();
        let (alice_old, bob_id, eve_id) = (alice.my_sender_id(), bob.my_sender_id(), eve.my_sender_id());

        // A conversation, with words each way.
        alice.start_dm_with(&bob_id).unwrap();
        alice.dm_send(&bob_id, "hello bob").unwrap();
        bob.poll_dms().unwrap();
        bob.dm_accept(&alice_old).unwrap();
        bob.dm_send(&alice_old, "hello alice").unwrap();
        alice.poll_dms().unwrap();
        assert_eq!(alice.dms()[0].history.len(), 2);

        // Something is waiting for alice at her old server when she goes: she reads it first.
        bob.dm_send(&alice_old, "one more before you go").unwrap();
        alice.move_account(&link_b, "test-password", Some("welcome-code")).unwrap();
        assert!(alice.dms()[0].history.iter().any(|m| m.text == "one more before you go"), "read before leaving");

        // The old server is gone. Bob hears from the new account alone, and the conversation goes with her.
        f.a._stop.send(true).ok();
        let alice_new = alice.my_sender_id();
        assert_ne!(alice_new, alice_old);
        bob.poll_dms().unwrap();
        let peers: Vec<String> = bob.dms().iter().map(|d| d.peer.clone()).collect();
        assert_eq!(peers, [alice_new.clone()], "one conversation, and it went with her");
        assert_eq!(bob.dms()[0].history.len(), 3, "everything said before is still there");
        assert!(bob.dms()[0].history.iter().all(|m| !m.text.contains("cryptiom-moved")), "the notice is never shown");
        assert!(bob.take_notices().iter().any(|n| n.contains("moved to another server")));

        // He writes to the number he knew her by; it reaches the new account. And she can answer.
        bob.dm_send(&alice_old, "welcome to the new place").unwrap();
        alice.poll_dms().unwrap();
        assert!(alice.dms().iter().flat_map(|d| &d.history).any(|m| m.text == "welcome to the new place"));
        alice.dm_send(&bob_id, "it is good here").unwrap();
        bob.poll_dms().unwrap();
        assert!(bob.dms()[0].history.iter().any(|m| m.text == "it is good here"));
        // What alice wrote before the move is hers under the new number.
        assert!(alice.dms()[0].history.iter().filter(|m| m.text == "hello bob").all(|m| m.sender == alice_new));

        // Someone who is not alice cannot take her place: a notice from eve is dropped, and bob's conversation is as it was.
        eve.start_dm_with(&bob_id).unwrap();
        let fake = format!("\u{1}cryptiom-moved\u{1}{alice_new}\n{}", "00".repeat(40));
        eve.dm_send(&bob_id, &fake).unwrap();
        bob.poll_dms().unwrap();
        let shown: Vec<String> = bob.dms().iter().flat_map(|d| d.history.iter().map(|m| m.text.clone())).collect();
        assert!(!shown.iter().any(|t| t.contains("cryptiom-moved")), "a forged notice is not shown either");
        assert_eq!(bob.dms().iter().filter(|d| d.peer == alice_new).count(), 1);
        assert!(bob.dms().iter().all(|d| d.peer != eve_id || d.history.is_empty()), "nothing from eve was taken as a message");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

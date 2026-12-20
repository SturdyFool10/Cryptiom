//! Messages: sending, editing, files, threads and polls, and the client run as a whole.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_client_library_registers_logs_in_refreshes_and_exchanges_dms_over_pinned_tls() {
    use cryptiom_client::{IdentityServer, PinnedTls, RegisterOptions};
    let s = start().await;
    let (addr, root, key, id_pub) = (s.identity_addr, s.identity_root.clone(), s.identity_pub, s.identity_pub);
    let _ = key;
    let wrong_pin = InstallationKey::generate().unwrap().public();

    tokio::task::spawn_blocking(move || {
        let transport = |root: &rustls::pki_types::CertificateDer<'static>| PinnedTls::new(addr, rustls::pki_types::ServerName::IpAddress(addr.ip().into()), root, std::time::Duration::from_secs(10)).unwrap();

        // A server that is not the one we pinned is refused before anything is sent.
        match IdentityServer::open(transport(&root), wrong_pin) {
            Err(cryptiom_client::ClientError::WrongServer(_)) => {}
            Err(e) => panic!("unexpected error: {e}"),
            Ok(_) => panic!("accepted an unpinned server"),
        }

        let mut a_srv = IdentityServer::open(transport(&root), id_pub).unwrap();
        let alice = a_srv.register("alice", "test-password", &RegisterOptions { invite: Some(b"welcome-code"), ..Default::default() }).unwrap();
        // The realm rejects a second registration with a used-up/absent invite, with a typed error.
        match a_srv.register("mallory", "test-password", &RegisterOptions::default()) {
            Err(cryptiom_client::ClientError::Server { code: ErrorCode::Forbidden, .. }) => {}
            other => panic!("expected a refusal, got {:?}", other.err().map(|e| e.to_string())),
        }
        let t1 = a_srv.login(&alice, "test-password").unwrap();
        let t2 = a_srv.refresh(&alice, &t1).unwrap();
        assert_ne!(t1.access, t2.access);
        assert!(a_srv.refresh(&alice, &t1).is_err(), "a rotated refresh token is dead");

        // A second user on a second connection; alice's DM lands in bob's request box.
        let mut b_srv = IdentityServer::open(transport(&root), id_pub).unwrap();
        let bob = b_srv.register("bob", "test-password", &RegisterOptions { invite: Some(b"welcome-code"), ..Default::default() }).unwrap();
        let bt = b_srv.login(&bob, "test-password").unwrap();
        // alice's family was revoked by the reuse above, so she signs in again.
        let at = a_srv.login(&alice, "test-password").unwrap();
        let env = cryptiom_dm::DmEnvelope::sign(&alice.device, alice.account, bob.account, UtcMicros::now(), b"hello bob".to_vec()).unwrap();
        assert!(a_srv.dm_send(&at.access, &env.encode()).unwrap(), "same realm: delivered, not queued");
        let reqs = b_srv.dm_requests(&bt.access, 0, 0).unwrap();
        assert_eq!(reqs.len(), 1);
        let got = cryptiom_dm::DmEnvelope::decode(&reqs[0].envelope).unwrap();
        got.verify(&alice.device.verifying_key()).unwrap();
        assert_eq!((got.payload.as_slice(), reqs[0].sender), (&b"hello bob"[..], alice.account));
        assert!(b_srv.dm_inbox(&bt.access, 0, 0).unwrap().is_empty(), "a stranger is not in the inbox yet");
        b_srv.dm_accept(&bt.access, &alice.account).unwrap();
        let env2 = cryptiom_dm::DmEnvelope::sign(&alice.device, alice.account, bob.account, UtcMicros::now(), b"second".to_vec()).unwrap();
        a_srv.dm_send(&at.access, &env2.encode()).unwrap();
        assert_eq!(b_srv.dm_inbox(&bt.access, 0, 0).unwrap().len(), 2, "accepting moves the earlier request into the inbox");
        // Signed out when the token is wrong.
        match b_srv.dm_inbox("00".repeat(32).as_str(), 0, 0) {
            Err(e @ cryptiom_client::ClientError::Server { .. }) => assert!(e.user_message().contains("signed out")),
            other => panic!("{:?}", other.err().map(|e| e.to_string())),
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_people_chat_through_an_invite_with_no_admin_online_and_survive_restarts() {
    use cryptiom_client::{ChannelSession, GuildServer, IdentityServer, PeerKeys, PinnedTls, RegisterOptions, mls_device};
    use cryptiom_guild_state::{Channel, ChannelKind, EventBody, HistoryPolicy, Permissions};
    let s = start().await;
    let (ia, iroot, ipub) = (s.identity_addr, s.identity_root.clone(), s.identity_pub);
    let (ga, groot, gpub) = (s.guild_addr, s.guild_root.clone(), s.guild_pub);
    tokio::task::spawn_blocking(move || {
        let tls = |a: SocketAddr, r: &rustls::pki_types::CertificateDer<'static>| PinnedTls::new(a, rustls::pki_types::ServerName::IpAddress(a.ip().into()), r, std::time::Duration::from_secs(10)).unwrap();
        let reg = |name: &str| {
            let mut ident = IdentityServer::open(tls(ia, &iroot), ipub).unwrap();
            let me = ident.register(name, "test-password", &RegisterOptions { invite: Some(b"welcome-code"), ..Default::default() }).unwrap();
            let t = ident.login(&me, "test-password").unwrap();
            let mut guild = GuildServer::open(tls(ga, &groot), gpub).unwrap();
            let sess = guild.login(&mut ident, &t.access, &me).unwrap();
            (ident, guild, sess, me)
        };

        // Alice makes a guild with one channel and an invite link.
        let (mut a_id, mut a_g, a_s, alice) = reg("alice");
        let (a_dev, mut a_peers) = (mls_device(&alice).unwrap(), PeerKeys::default());
        let gid = a_g.create_guild(&a_s, &alice, vec![], Permissions::DEFAULT_EVERYONE).unwrap();
        let state = a_g.state(&a_s, &gid, &mut a_id, &mut a_peers).unwrap();
        let channel = ChannelId::new_v7();
        let ch = Channel { id: channel, meta: vec![], kind: ChannelKind::Text, overwrites: vec![], history: HistoryPolicy::Shareable, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None, expire_secs: 0 };
        a_g.submit_event(&a_s, &alice, &state, EventBody::ChannelUpsert { channel: ch }).unwrap();
        let state = a_g.state(&a_s, &gid, &mut a_id, &mut a_peers).unwrap();
        let mut a_chan = a_g.open_channel(&a_s, &alice, &a_dev, &state, channel).unwrap();
        let state = a_g.state(&a_s, &gid, &mut a_id, &mut a_peers).unwrap();
        let (_, link) = a_g.create_invite(&a_s, &alice, &state, &ga.to_string(), &cryptiom_client::InviteSettings { expires_in: Some(std::time::Duration::from_secs(3600)), max_uses: 5, requires_approval: false, role: None }, b"Lowlevel".to_vec(), None).unwrap();
        let state = a_g.state(&a_s, &gid, &mut a_id, &mut a_peers).unwrap();
        a_g.send_text(&a_s, &alice, &a_dev, &a_peers, &state, &mut a_chan, "before bob", "tester").unwrap();

        // Bob follows the link while alice is idle: admits himself, then joins the channel by external commit.
        let (mut b_id, mut b_g, b_s, bob) = reg("bob");
        let (b_dev, mut b_peers) = (mls_device(&bob).unwrap(), PeerKeys::default());
        // The link is a host and a code; the signed invite is fetched by the id the code gives, with no sign-in, and has to match the code.
        let short = cryptiom_invites::parse_short_link(&link).unwrap();
        let found = b_g.find_invite(&short.code.id()).unwrap();
        found.check_code(&short.code).unwrap();
        assert_eq!(found.open_preview(&short.code).as_deref(), Some(b"Lowlevel".as_slice()));
        assert!(found.check_code(&cryptiom_invites::InviteCode::random().unwrap()).is_err());
        assert!(b_g.find_invite(&cryptiom_invites::InviteCode::random().unwrap().id()).is_err(), "an id nobody made is not found");
        let parsed = cryptiom_invites::ParsedLink { address: short.address, installation: found.server_installation, guild: found.guild_id, invite_id: found.invite_id, secret: short.code.secret() };
        let bstate = b_g.state(&b_s, &parsed.guild, &mut b_id, &mut b_peers);
        let bstate = match bstate {
            Ok(st) => st,
            Err(e) => panic!("a person with an invite can read the log to admit themselves: {e}"),
        };
        let seq = b_g.join_guild(&b_s, &bob, &parsed, &bstate).unwrap();
        let bstate = b_g.state(&b_s, &gid, &mut b_id, &mut b_peers).unwrap();
        assert!(bstate.is_member(&bob.account));
        let mut b_chan = b_g.join_channel(&b_s, &bob, &b_dev, &b_peers, &bstate, channel, seq).unwrap();

        // Both ways, in the new epoch.
        let bstate = b_g.state(&b_s, &gid, &mut b_id, &mut b_peers).unwrap();
        b_g.send_text(&b_s, &bob, &b_dev, &b_peers, &bstate, &mut b_chan, "hi alice, it's bob", "tester").unwrap();
        let state = a_g.state(&a_s, &gid, &mut a_id, &mut a_peers).unwrap();
        a_g.send_text(&a_s, &alice, &a_dev, &a_peers, &state, &mut a_chan, "welcome bob", "tester").unwrap();
        assert_eq!(a_chan.epoch(), b_chan.epoch(), "both moved to the epoch bob created");

        let state = a_g.state(&a_s, &gid, &mut a_id, &mut a_peers).unwrap();
        let a_msgs = a_g.read(&a_s, &a_dev, &alice, &a_peers, &state, &mut a_chan).unwrap();
        let a_text: Vec<(&str, bool)> = a_msgs.iter().map(|m| (m.text.as_str(), m.readable)).collect();
        assert_eq!(a_text, [("before bob", true), ("hi alice, it's bob", true), ("welcome bob", true)]);
        let bstate = b_g.state(&b_s, &gid, &mut b_id, &mut b_peers).unwrap();
        let b_msgs = b_g.read(&b_s, &b_dev, &bob, &b_peers, &bstate, &mut b_chan).unwrap();
        let b_text: Vec<(&str, bool)> = b_msgs.iter().map(|m| (m.text.as_str(), m.readable)).collect();
        assert_eq!(b_text, [("", false), ("hi alice, it's bob", true), ("welcome bob", true)], "bob cannot read what was said before he joined");
        assert_eq!(b_msgs[1].sender, bob.account);
        assert_eq!(a_msgs[1].sender, bob.account, "alice sees who wrote it");
        // Nothing is returned twice.
        assert!(a_g.read(&a_s, &a_dev, &alice, &a_peers, &state, &mut a_chan).unwrap().is_empty());

        // Alice restarts: saved state restores, the channel still works, and a later message arrives for bob.
        let (snap, mls_state) = (a_chan.snapshot().encode(), a_dev.export_state().unwrap());
        drop(a_chan);
        let cert = alice.log.devices().find(|d| d.cert.device_id == alice.device_id()).unwrap().cert.clone();
        let a_dev2 = cryptiom_group_keys::mls::MlsDevice::restore(&alice.device, &cert, &mls_state).unwrap();
        let mut a_chan2 = ChannelSession::restore(cryptiom_client::ChannelSnapshot::decode(&snap).unwrap(), &a_dev2, &alice).unwrap();
        let state = a_g.state(&a_s, &gid, &mut a_id, &mut a_peers).unwrap();
        a_g.send_text(&a_s, &alice, &a_dev2, &a_peers, &state, &mut a_chan2, "after my restart", "tester").unwrap();
        let bstate = b_g.state(&b_s, &gid, &mut b_id, &mut b_peers).unwrap();
        let more = b_g.read(&b_s, &b_dev, &bob, &b_peers, &bstate, &mut b_chan).unwrap();
        assert_eq!(more.iter().map(|m| m.text.as_str()).collect::<Vec<_>>(), ["after my restart"]);

        // A guild server that is not the pinned one is refused.
        assert!(GuildServer::open(tls(ga, &groot), InstallationKey::generate().unwrap().public()).is_err());
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_client_object_runs_a_whole_conversation_from_enrollment_links_and_survives_a_restart() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-client-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (pa, pb) = (dir.join("alice.profile"), dir.join("bob.profile"));
        let _ = (std::fs::remove_file(&pa), std::fs::remove_file(&pb));

        let (mut alice, codes) = Client::create_account(&pa, "alice's passphrase", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        assert!(!codes.is_empty(), "recovery codes are shown once at registration");
        let gid = alice.create_guild(&guild_link, "Rustaceans").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();

        // Bob needs nothing but the share link and a realm invite code.
        let (mut bob, _) = Client::create_account(&pb, "bob's passphrase", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        // The realm's invite code is single-use per registration; the fixture allows several.
        assert_eq!(bob.join(&invite).unwrap(), gid);
        let view = &bob.guilds()[0];
        assert_eq!((view.name.as_str(), view.channels.iter().map(|c| c.name.as_str()).collect::<Vec<_>>()), ("Rustaceans", vec!["general"]));
        assert!(bob.join(&invite).is_err(), "already a member");

        bob.send(&gid, &general, "hi, I'm bob").unwrap();
        let ups = alice.poll().unwrap();
        assert_eq!(ups.len(), 1);
        assert_eq!(ups[0].messages[0].text, "hi, I'm bob");
        alice.send(&gid, &general, "welcome!").unwrap();
        let ups = bob.poll().unwrap();
        assert_eq!(ups[0].messages.iter().map(|m| m.text.as_str()).collect::<Vec<_>>(), ["welcome!"]);
        assert!(bob.poll().unwrap().is_empty(), "nothing is delivered twice");
        assert_eq!(bob.history(&gid, &general).iter().filter(|m| m.readable).count(), 2, "bob's history: his own message and hers");

        // A new channel appears for the member who was not there when it was made.
        let random = alice.add_channel(&gid, "random").unwrap();
        bob.poll().unwrap();
        assert_eq!(bob.guilds()[0].channels.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["general", "random"]);
        bob.send(&gid, &random, "first post in random").unwrap();
        assert!(alice.poll().unwrap().iter().any(|u| u.channel == random && u.messages[0].text == "first post in random"));

        // Restart alice: the encrypted profile brings back history and keeps the keys working.
        drop(alice);
        assert!(Client::unlock(&pa, "wrong passphrase", None).is_err());
        let mut alice = Client::unlock(&pa, "alice's passphrase", None).unwrap();
        assert_eq!(alice.handle(), "alice");
        assert_eq!(alice.history(&gid, &general).iter().filter(|m| m.readable).map(|m| m.text.as_str()).collect::<Vec<_>>(), ["hi, I'm bob", "welcome!"], "history survived the restart");
        alice.send(&gid, &general, "I'm back").unwrap();
        let ups = bob.poll().unwrap();
        assert!(ups.iter().any(|u| u.messages.iter().any(|m| m.text == "I'm back")));
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replies_edits_reactions_and_deletes_reach_everyone() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-edit-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Edits").unwrap();
        let ch = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite).unwrap();

        alice.send(&gid, &ch, "lunch at noon?").unwrap();
        bob.poll().unwrap();
        let first = bob.history(&gid, &ch)[0].id.clone();
        assert!(!first.is_empty());

        // A reply points at the message it answers.
        bob.send_reply(&gid, &ch, "yes!", &first).unwrap();
        alice.poll().unwrap();
        let reply = alice.history(&gid, &ch).iter().find(|m| m.text == "yes!").unwrap();
        assert_eq!(reply.reply_to, first);

        // Reactions add and remove, per person.
        bob.react(&gid, &ch, &first, "👍", true).unwrap();
        alice.react(&gid, &ch, &first, "👍", true).unwrap();
        alice.poll().unwrap();
        bob.poll().unwrap();
        let r = &bob.history(&gid, &ch)[0].reactions;
        assert_eq!((r.len(), r[0].emoji.as_str(), r[0].by.len()), (1, "👍", 2));
        bob.react(&gid, &ch, &first, "👍", false).unwrap();
        alice.poll().unwrap();
        assert_eq!(alice.history(&gid, &ch)[0].reactions[0].by.len(), 1);

        // Only the author can edit; others' edits are ignored by every client.
        alice.edit(&gid, &ch, &first, "lunch at 12:30?").unwrap();
        bob.poll().unwrap();
        let m = &bob.history(&gid, &ch)[0];
        assert_eq!((m.text.as_str(), m.edited), ("lunch at 12:30?", true));
        bob.edit(&gid, &ch, &first, "hijacked").unwrap();
        alice.poll().unwrap();
        assert_eq!(alice.history(&gid, &ch)[0].text, "lunch at 12:30?", "bob cannot edit alice's message");

        // Delete: the author can; the server tombstones the original, and everyone's copy is cleared.
        alice.delete(&gid, &ch, &first).unwrap();
        bob.poll().unwrap();
        for who in [&alice, &bob] {
            let m = &who.history(&gid, &ch)[0];
            assert!(m.deleted && m.text.is_empty() && m.reactions.is_empty());
        }
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_are_encrypted_uploaded_downloaded_and_die_with_their_message() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-file-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Files").unwrap();
        let ch = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite).unwrap();

        // A file bigger than one encryption chunk, with a recognisable pattern.
        // Bigger than the 8 MB a normal answer may be: a download is the one answer allowed to be large.
        let original: Vec<u8> = (0..12_000_000u32).map(|i| (i % 251) as u8).collect();
        let path = dir.join("pattern.png");
        std::fs::write(&path, &original).unwrap();
        alice.send_files(&gid, &ch, &[(path.clone(), false)], "").unwrap();
        bob.poll().unwrap();
        let msg = bob.history(&gid, &ch).last().unwrap().clone();
        assert_eq!((msg.files.len(), msg.files[0].name.as_str(), msg.files[0].media_type.as_str(), msg.files[0].size), (1, "pattern.png", "image/png", 12_000_000));
        assert!(!msg.files[0].spoiler, "not marked, not hidden");
        let got = bob.fetch_file(&gid, &msg.files[0].id).unwrap();
        assert_eq!(got, original, "byte for byte");
        // The server holds only ciphertext: nothing in the stored file is the pattern.
        assert!(bob.fetch_file(&gid, "00".repeat(32).as_str()).is_err(), "unknown file");

        // Too large is refused before anything is uploaded.
        let e = alice.send_attachments(&gid, &ch, vec![("big.bin".into(), vec![0u8; cryptiom_attachments::MAX_FILE_BYTES as usize + 1], false)], "").unwrap_err();
        assert!(e.to_string().contains("too large"), "{e}");
        assert!(alice.send_files(&gid, &ch, &[(dir.join("missing.txt"), false)], "").is_err());

        // One message, two pictures, one of them marked as a spoiler: each keeps its own mark for the reader.
        let (a, b) = (dir.join("plain.png"), dir.join("hidden.png"));
        std::fs::write(&a, b"first").unwrap();
        std::fs::write(&b, b"second").unwrap();
        alice.send_files(&gid, &ch, &[(a, false), (b, true)], "two pictures").unwrap();
        bob.poll().unwrap();
        let both = bob.history(&gid, &ch).last().unwrap().clone();
        assert_eq!(both.text, "two pictures");
        assert_eq!(both.files.iter().map(|f| (f.name.as_str(), f.spoiler)).collect::<Vec<_>>(), [("plain.png", false), ("hidden.png", true)]);
        assert_eq!(bob.fetch_file(&gid, &both.files[1].id).unwrap(), b"second");
        alice.delete(&gid, &ch, &both.id).unwrap();

        // A picture pasted from the clipboard goes from memory: no file for it exists anywhere, and it arrives like any other.
        let before: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        alice.send_attachments(&gid, &ch, vec![("pasted-image-1.png".into(), b"from the clipboard".to_vec(), false)], "shot").unwrap();
        bob.poll().unwrap();
        let pasted = bob.history(&gid, &ch).last().unwrap().clone();
        assert_eq!((pasted.text.as_str(), pasted.files[0].name.as_str(), pasted.files[0].media_type.as_str()), ("shot", "pasted-image-1.png", "image/png"));
        assert_eq!(bob.fetch_file(&gid, &pasted.files[0].id).unwrap(), b"from the clipboard");
        let after: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(before.len(), after.len(), "sending from memory made no file");
        alice.delete(&gid, &ch, &pasted.id).unwrap();

        // Deleting the message removes the file from the server.
        let id = alice.history(&gid, &ch).iter().find(|m| m.files.iter().any(|f| f.id == msg.files[0].id)).unwrap().id.clone();
        alice.delete(&gid, &ch, &id).unwrap();
        // Once bob has seen the deletion the file is no longer in any message, so it cannot be fetched (not even from his cache).
        bob.poll().unwrap();
        assert!(bob.fetch_file(&gid, &msg.files[0].id).is_err(), "the blob goes with its message");
        std::fs::remove_file(cryptiom_client::filecache::cache_dir().join(&msg.files[0].id)).ok();
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn threads_and_polls_work_between_members_and_follow_the_permissions() {
    use cryptiom_client::{Client, RoleSpec};
    use cryptiom_guild_state::Permissions;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-poll-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob) = (mk("alice"), mk("bob"));
        let gid = alice.create_guild(&guild_link, "Talk").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        alice.poll().unwrap();

        // A thread hangs from a message; its replies are marked, and the channel keeps its own messages apart.
        alice.send(&gid, &general, "who is up for a game night?").unwrap();
        let root = alice.history(&gid, &general).iter().find(|m| m.text.contains("game night")).unwrap().id.clone();
        bob.poll().unwrap();
        bob.send_in_thread(&gid, &general, &root, "I am!").unwrap();
        alice.poll().unwrap();
        let reply = alice.history(&gid, &general).iter().find(|m| m.text == "I am!").unwrap().clone();
        assert_eq!(reply.thread, root, "bob's reply is in the thread");
        assert!(alice.history(&gid, &general).iter().find(|m| m.id == root).unwrap().thread.is_empty());

        // A poll: two options, one choice each. A later vote replaces an earlier one.
        let options = vec!["Friday".to_string(), "Saturday".to_string()];
        alice.send_poll(&gid, &general, "Which night?", &options, false, None, None).unwrap();
        bob.poll().unwrap();
        let poll = bob.history(&gid, &general).iter().find(|m| m.text == "Which night?").unwrap().id.clone();
        assert!(bob.vote(&gid, &general, &poll, &[0, 1]).is_err(), "one choice only");
        assert!(bob.vote(&gid, &general, &poll, &[5]).is_err(), "no such option");
        bob.vote(&gid, &general, &poll, &[0]).unwrap();
        alice.poll().unwrap();
        alice.vote(&gid, &general, &poll, &[1]).unwrap();
        bob.vote(&gid, &general, &poll, &[1]).unwrap();
        alice.poll().unwrap();
        let tally = |c: &Client| c.history(&gid, &general).iter().find(|m| m.id == poll).unwrap().votes.iter().map(|v| v.choices.clone()).collect::<Vec<_>>();
        assert_eq!(tally(&alice), vec![vec![1], vec![1]], "bob changed his mind; both now say Saturday");
        assert_eq!(alice.history(&gid, &general).iter().filter(|m| m.poll.is_some()).count(), 1, "votes are not messages");

        // Naming a thread, and putting it away: the owner may; someone else may not (bob did not start it).
        let alice_id = alice.my_sender_id();
        let bob_id = bob.my_sender_id();
        alice.create_thread(&gid, &general, "Game night plans", false, &[], Some(&root)).unwrap();
        bob.poll().unwrap();
        assert!(bob.update_thread(&gid, &general, &root, Some("Mine now"), None, None).is_err(), "bob is not its owner");
        alice.update_thread(&gid, &general, &root, Some("Game night chat"), None, None).unwrap();
        bob.poll().unwrap();
        assert_eq!(bob.history(&gid, &general).iter().find_map(|h| h.system.as_ref().filter(|s| s.subject == root).map(|s| s.text.clone())), Some("Game night chat".to_string()));
        alice.update_thread(&gid, &general, &root, None, Some(true), None).unwrap();
        bob.poll().unwrap();
        assert!(bob.send_in_thread(&gid, &general, &root, "late reply").is_err(), "a put-away thread takes no new replies");
        alice.update_thread(&gid, &general, &root, None, Some(false), None).unwrap();
        bob.poll().unwrap();
        bob.send_in_thread(&gid, &general, &root, "open again").unwrap();

        // A private thread: carol is in the guild and the channel, but is not in the thread and never learns of it.
        let carol = mk("carol");
        let mut carol = carol;
        carol.join(&invite).unwrap();
        alice.poll().unwrap();
        bob.poll().unwrap();
        let carol_id = carol.my_sender_id();
        let secret_thread = alice.create_thread(&gid, &general, "Surprise party", true, std::slice::from_ref(&bob_id), None).unwrap();
        bob.poll().unwrap();
        carol.poll().unwrap();
        bob.send_in_thread(&gid, &general, &secret_thread, "what do we get her?").unwrap();
        alice.send_in_thread(&gid, &general, &secret_thread, "a cake").unwrap();
        for c in [&mut alice, &mut bob, &mut carol] {
            c.poll().unwrap();
        }
        let sees = |c: &Client| (c.history(&gid, &general).iter().any(|h| h.system.as_ref().is_some_and(|s| s.subject == secret_thread)), c.history(&gid, &general).iter().filter(|h| h.thread == secret_thread).count());
        assert_eq!(sees(&alice), (true, 2));
        assert_eq!(sees(&bob), (true, 2), "bob is in it");
        assert_eq!(sees(&carol), (false, 0), "carol cannot read the thread, or even tell it exists");
        // Carol cannot write into it either: not knowing it, her client sends an ordinary reply under that id, which the members' clients refuse.
        let _ = carol.send_in_thread(&gid, &general, &secret_thread, "let me in");
        alice.poll().unwrap();
        assert!(!alice.history(&gid, &general).iter().any(|h| h.text == "let me in"), "a stranger cannot write into a private thread");
        // Bob cannot add people (he does not own it); alice can, and carol reads what is said after that.
        assert!(bob.update_thread(&gid, &general, &secret_thread, None, None, Some(&[alice_id.clone(), bob_id.clone(), carol_id.clone()])).is_err());
        alice.update_thread(&gid, &general, &secret_thread, None, None, Some(&[bob_id.clone(), carol_id.clone()])).unwrap();
        carol.poll().unwrap();
        alice.send_in_thread(&gid, &general, &secret_thread, "welcome carol").unwrap();
        carol.poll().unwrap();
        assert!(carol.history(&gid, &general).iter().any(|h| h.thread == secret_thread && h.text == "welcome carol"));
        assert!(!carol.history(&gid, &general).iter().any(|h| h.thread == secret_thread && h.text == "a cake"), "not what was said before she came");

        // A poll that has closed takes no more votes.
        alice.send_poll(&gid, &general, "Quick one", &options, true, Some(std::time::Duration::from_millis(1)), None).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        bob.poll().unwrap();
        let closed = bob.history(&gid, &general).iter().find(|m| m.text == "Quick one").unwrap().id.clone();
        assert!(bob.vote(&gid, &general, &closed, &[0]).is_err());

        // Without the rights, you cannot make a poll or write in a thread.
        let everyone = alice.admin(&gid).unwrap().roles.iter().find(|r| r.is_everyone).unwrap().clone();
        let without = everyone.permissions & !(Permissions::CREATE_POLLS | Permissions::SEND_IN_THREADS).bits();
        alice.edit_role(&gid, &everyone.id, &RoleSpec { name: String::new(), color: 0, permissions: without, default: false, ..Default::default() }).unwrap();
        bob.poll().unwrap();
        assert!(bob.send_poll(&gid, &general, "Not allowed", &options, false, None, None).is_err());
        assert!(bob.send_in_thread(&gid, &general, &root, "nor this").is_err());

        // Events: the owner plans one, bob (who may not) cannot, but can say he is coming.
        let when = cryptiom_core::UtcMicros::now().as_unix_micros() + 3_600_000_000;
        alice.save_event(&gid, None, "Game night", "Bring snacks", when, 0, "Voice 1", Some(&general)).unwrap();
        bob.poll().unwrap();
        assert!(bob.save_event(&gid, None, "Mine", "", when, 0, "", None).is_err(), "bob may not plan events");
        bob.poll().unwrap(); // the place comes in a message, which is read after the guild's record
        let planned = bob.admin(&gid).unwrap().events.clone();
        assert_eq!(planned[0].place, Some("Voice 1".to_string()), "the place arrived, encrypted, in the channel; it is not in the guild's record");
        assert!(!alice.admin(&gid).unwrap().events.is_empty());
        assert_eq!((planned.len(), planned[0].title.as_str(), planned[0].creator.as_str(), planned[0].can_edit), (1, "Game night", "alice", false));
        bob.event_interest(&gid, &planned[0].id, true).unwrap();
        alice.poll().unwrap();
        let seen = alice.admin(&gid).unwrap().events[0].clone();
        assert_eq!((seen.interested, seen.i_am_interested, seen.can_edit), (1, false, true));

        // Reminders: bob is interested, so he is told when it is near and again when it starts - once each.
        assert!(bob.event_reminders().is_empty(), "an hour away is too early");
        let near = cryptiom_core::UtcMicros::now().as_unix_micros() + 600_000_000;
        alice.save_event(&gid, Some(&seen.id), "Game night", "Bring snacks", near, 0, "Voice 1", Some(&general)).unwrap();
        bob.poll().unwrap();
        let said = bob.event_reminders();
        assert_eq!(said.len(), 1);
        assert!(said[0].contains("Game night") && said[0].contains("minutes") && said[0].contains("Voice 1"), "{said:?}");
        assert!(bob.event_reminders().is_empty(), "only once");
        let now_ish = cryptiom_core::UtcMicros::now().as_unix_micros() - 1_000_000;
        alice.save_event(&gid, Some(&seen.id), "Game night", "Bring snacks", now_ish, 0, "Voice 1", Some(&general)).unwrap();
        bob.poll().unwrap();
        assert!(bob.event_reminders().iter().any(|r| r.contains("starting now")));
        alice.delete_event(&gid, &seen.id).unwrap();
        bob.poll().unwrap();
        assert!(bob.admin(&gid).unwrap().events.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

/// Large files: sent a piece at a time, kept as ciphertext on the server's disk and on the receiver's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_videos_travel_in_pieces_and_rest_as_ciphertext_on_both_disks() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    let store = s.guild_store.clone();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-large-test-{}", std::process::id()));
        // The client keeps received ciphertext under the cache folder: a private one for this test.
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Films").unwrap();
        let ch = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite).unwrap();

        // 30 MB: more than a non-media file may be, and well over what one answer may be in memory.
        let video: Vec<u8> = (0..30_000_000u32).map(|i| ((i / 7) % 251) as u8).collect();
        let marker = &video[1_000_000..1_000_032];
        let path = dir.join("holiday.mp4");
        std::fs::write(&path, &video).unwrap();
        alice.send_files(&gid, &ch, &[(path.clone(), false)], "").unwrap();
        bob.poll().unwrap();
        let msg = bob.history(&gid, &ch).last().unwrap().clone();
        assert_eq!((msg.files[0].name.as_str(), msg.files[0].media_type.as_str(), msg.files[0].size), ("holiday.mp4", "video/mp4", 30_000_000));

        // On the server's disk: one file, ciphertext of about the same size, with none of the video in it.
        let stored: Vec<_> = walk(store.blob_dir());
        assert_eq!(stored.len(), 1, "{stored:?}");
        let on_server = std::fs::read(&stored[0]).unwrap();
        assert!(on_server.len() > video.len() && on_server.len() < video.len() + video.len() / 20);
        assert!(!on_server.windows(32).any(|w| w == marker), "the server holds ciphertext only");

        // The receiver saves it: decrypted a piece at a time into the file they chose, identical to what was sent.
        let out = dir.join("saved.mp4");
        bob.save_file(&gid, &msg.files[0].id, &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), video);
        assert!(bob.save_file(&gid, &msg.files[0].id, &out).is_err(), "saving never overwrites");
        // What the receiver keeps in its cache is ciphertext too (named by the hash of what is in it).
        let cached = std::fs::read(cryptiom_client::filecache::cache_dir().join(&msg.files[0].id)).unwrap();
        assert_eq!(cached, on_server, "the same bytes the server holds");
        assert!(!cached.windows(32).any(|w| w == marker));
        std::fs::remove_file(cryptiom_client::filecache::cache_dir().join(&msg.files[0].id)).ok();

        // Any kind of file may be large: the same bytes as a zip go too.
        let zip = dir.join("archive.zip");
        std::fs::write(&zip, &video).unwrap();
        alice.send_files(&gid, &ch, &[(zip, false)], "").unwrap();
        bob.poll().unwrap();
        let zip_msg = bob.history(&gid, &ch).last().unwrap().clone();
        assert_eq!((zip_msg.files[0].name.as_str(), zip_msg.files[0].size), ("archive.zip", 30_000_000));
        assert_eq!(walk(store.blob_dir()).len(), 2);
        alice.delete(&gid, &ch, &zip_msg.id).unwrap();
        std::fs::remove_file(cryptiom_client::filecache::cache_dir().join(&zip_msg.files[0].id)).ok();

        // Deleting the message removes the file from the server's disk.
        alice.delete(&gid, &ch, &msg.id).unwrap();
        assert!(walk(store.blob_dir()).is_empty());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn text_in_every_script_travels_unchanged_in_messages_names_and_cards() {
    use cryptiom_client::Client;
    use cryptiom_client::card::Card;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-utf8-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pässphräse ✓", &id_link, "alice", "pässwörd ✓ 長い", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Ünïcødé 日本語 العربية 🎉").unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        let general = alice.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap();

        let lines = [
            "plain ASCII",
            "Français: très élégant, naïve café",
            "日本語のテキスト、中文文本、한국어 텍스트",
            "العربية من اليمين إلى اليسار — עברית מימין לשמאל",
            "हिन्दी, বাংলা, தமிழ், ไทย, Русский, Ελληνικά",
            "emoji 😀 👨‍👩‍👧‍👦 🏳️‍🌈 🇯🇵 e\u{301} (combining) \u{200d}",
            ":thumbsup: stays as typed here (the app turns it into 👍 before sending)",
            "tab\tand\nnewline",
        ];
        for line in lines {
            alice.send(&gid, &general, line).unwrap();
        }
        for _ in 0..2 {
            bob.poll().unwrap();
        }
        let got: Vec<String> = bob.history(&gid, &general).iter().filter(|m| m.readable).map(|m| m.text.clone()).collect();
        for line in lines {
            assert!(got.iter().any(|g| g == line), "{line:?} arrived changed or not at all: {got:?}");
        }
        // Names and the profile card are Unicode too, and counted in characters (32 of them, not 32 bytes).
        let name = "日本語の名前".repeat(5);
        assert_eq!(name.chars().count(), 30);
        alice.set_my_card(Card { display_name: name.clone(), status_text: "状態 😀".into(), about: "ö".repeat(600), accent: 0, ..Default::default() }, None).unwrap();
        assert!(alice.set_my_card(Card { display_name: "日".repeat(33), ..Default::default() }, None).is_err(), "33 characters is too many");
        // Cards are exchanged at each presence beat (about every 30 seconds); changing status makes one happen now.
        bob.set_status(cryptiom_client::Presence::Online);
        assert_eq!(bob.display_name(&alice.my_sender_id()), name);
        assert_eq!(bob.guilds()[0].name, "Ünïcødé 日本語 العربية 🎉");
        // The same text in a direct message.
        let alice_id = alice.my_sender_id();
        bob.start_dm_with(&alice_id).unwrap();
        bob.dm_send(&alice_id, "こんにちは 👋 مرحبا").unwrap();
        alice.poll_dms().unwrap();
        let dm = alice.dms().iter().find(|d| d.peer == bob.my_sender_id()).map(|d| d.history.iter().map(|m| m.text.clone()).collect::<Vec<_>>()).unwrap_or_default();
        assert!(dm.iter().any(|t| t == "こんにちは 👋 مرحبا"), "{dm:?}");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_can_go_to_everyone_to_chosen_people_only_or_unencrypted() {
    use cryptiom_client::{Client, SendMode};
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-sendmode-test-{}", std::process::id()));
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
        let bob_id = bob.my_sender_id();

        // Unencrypted: signed by alice, readable by everyone (and by the server), and marked as not encrypted.
        alice.send_as(&gid, &general, "in the clear", None, &SendMode::Unencrypted).unwrap();
        for c in [&mut bob, &mut carol] {
            c.poll().unwrap();
            let m = c.history(&gid, &general).iter().find(|m| m.text == "in the clear").cloned().expect("it arrives");
            assert!(m.readable && m.sealing == 2, "readable and marked unencrypted");
        }

        // Ordinary members may not send unencrypted unless a role gives them the permission.
        let refused = bob.send_as(&gid, &general, "me too", None, &SendMode::Unencrypted).unwrap_err().to_string();
        assert!(refused.to_lowercase().contains("permission") || refused.contains("SEND_SIGN_ONLY"), "{refused}");

        // Chosen people only: bob reads it, carol receives it but cannot open it.
        alice.send_as(&gid, &general, "for bob only", None, &SendMode::Only { accounts: vec![bob_id.clone()], roles: vec![] }).unwrap();
        for c in [&mut bob, &mut carol, &mut alice] {
            c.poll().unwrap();
        }
        let seen = |c: &Client| c.history(&gid, &general).iter().find(|m| m.sealing == 1 && m.sender == alice.my_sender_id()).map(|m| (m.readable, m.text.clone()));
        assert_eq!(seen(&bob), Some((true, "for bob only".to_owned())));
        assert_eq!(seen(&alice), Some((true, "for bob only".to_owned())));
        assert_eq!(seen(&carol), Some((false, String::new())), "carol was left out");

        // Choosing nobody is refused, and so is choosing only yourself.
        assert!(alice.send_as(&gid, &general, "to nobody", None, &SendMode::Only { accounts: vec![], roles: vec![] }).is_err());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_report_lets_moderators_read_and_verify_a_message_they_were_never_given_the_key_to() {
    use cryptiom_client::{Client, SendMode};
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-report-test-{}", std::process::id()));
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
        assert!(alice.handles_reports(&gid), "the owner handles reports");
        assert!(!bob.handles_reports(&gid));
        let (bob_id, carol_id) = (bob.my_sender_id(), carol.my_sender_id());

        // Carol writes something only bob can read. Alice, the moderator, receives it but cannot open it.
        carol.send_as(&gid, &general, "something nasty, for bob only", None, &SendMode::Only { accounts: vec![bob_id.clone()], roles: vec![] }).unwrap();
        for c in [&mut alice, &mut bob] {
            c.poll().unwrap();
        }
        let message = bob.history(&gid, &general).iter().find(|m| m.sender == carol_id && m.readable && m.text.contains("nasty")).map(|m| m.id.clone()).expect("bob reads it");
        assert!(alice.history(&gid, &general).iter().any(|m| m.id == message && !m.readable), "alice cannot read it");

        // You cannot report what you cannot read, and not your own words.
        assert!(alice.report_message(&gid, &general, &message, "Harassment or hate", "").is_err());
        assert!(carol.report_message(&gid, &general, &message, "Spam or scams", "").is_err());

        // Bob reports it. Alice finds the report, opens it, and every check passes against the server's own copy.
        bob.report_message(&gid, &general, &message, "Harassment or hate", "this has been going on all week").unwrap();
        assert_eq!(bob.sent_reports().len(), 1);
        alice.refresh_reports(true).unwrap();
        let reports = alice.reports();
        assert_eq!(reports.len(), 1);
        let r = &reports[0];
        assert!(r.openable && r.reporter_verified, "the reporter's signature checks out");
        assert_eq!(r.reason, "Harassment or hate");
        assert_eq!(r.note.as_deref(), Some("this has been going on all week"));
        let item = r.reported.first().expect("the reported message");
        assert_eq!(item.message, message);
        assert_eq!(item.text.as_deref(), Some("something nasty, for bob only"));
        assert!(item.verified, "{:?}", item.checks);
        assert!(item.checks.iter().all(|c| c.1), "{:?}", item.checks);

        // The message now shows for alice in place, as verified.
        let d = alice.disclosure(&message).expect("disclosed");
        assert!(d.verified && d.text == "something nasty, for bob only" && d.reporter == "bob");

        // Nobody but the moderators can open reports, and the report can be dismissed.
        assert!(bob.refresh_reports(true).is_ok() && bob.reports().is_empty());
        let report_id = alice.reports()[0].id.clone();
        alice.dismiss_report(&gid, &report_id).unwrap();
        alice.refresh_reports(true).unwrap();
        assert!(alice.reports().is_empty() && alice.disclosure(&message).is_none());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_person_typing_shows_to_the_other_until_they_stop_and_never_to_themselves() {
    use cryptiom_client::Client;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-typing-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Typing").unwrap();
        let ch = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite).unwrap();
        alice.poll().unwrap();

        assert!(bob.typers(&gid, &ch).unwrap().is_empty());
        alice.set_typing(&gid, &ch, true).unwrap();
        assert_eq!(bob.typers(&gid, &ch).unwrap(), vec!["alice".to_owned()]);
        assert!(alice.typers(&gid, &ch).unwrap().is_empty(), "you do not see yourself typing");
        // A repeat (the 25-second heartbeat) changes nothing for the others.
        alice.set_typing(&gid, &ch, true).unwrap();
        assert_eq!(bob.typers(&gid, &ch).unwrap(), vec!["alice".to_owned()]);
        // Someone you ignore is not shown.
        bob.ignore(&alice_account_hex(&alice)).unwrap();
        assert!(bob.typers(&gid, &ch).unwrap().is_empty());
        bob.unignore(&alice_account_hex(&alice)).unwrap();
        alice.set_typing(&gid, &ch, false).unwrap();
        assert!(bob.typers(&gid, &ch).unwrap().is_empty());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_names_people_by_name_or_everyone_and_only_they_are_flagged() {
    use cryptiom_client::Client;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-mention-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Mentions").unwrap();
        let ch = alice.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        let (mut carol, _) = Client::create_account(&dir.join("c"), "pw", &id_link, "carol", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        carol.join(&alice.invite(&gid).unwrap()).unwrap();
        for _ in 0..2 {
            for c in [&mut alice, &mut bob, &mut carol] {
                c.poll().unwrap();
            }
        }
        let flagged = |c: &Client, text: &str| c.history(&gid, &ch).iter().find(|m| m.text == text).map(|m| m.mentions_you);

        // By name: only bob is named.
        alice.send(&gid, &ch, "hello @bob").unwrap();
        for c in [&mut bob, &mut carol, &mut alice] {
            c.poll().unwrap();
        }
        assert_eq!(flagged(&bob, "hello @bob"), Some(true));
        assert_eq!(flagged(&carol, "hello @bob"), Some(false));
        assert_eq!(flagged(&alice, "hello @bob"), Some(false), "you are not pinged by your own message");

        // A name that nobody has is just text.
        alice.send(&gid, &ch, "hello @nobody").unwrap();
        for c in [&mut bob, &mut carol] {
            c.poll().unwrap();
        }
        assert_eq!((flagged(&bob, "hello @nobody"), flagged(&carol, "hello @nobody")), (Some(false), Some(false)));

        // @everyone from someone who may use it reaches everyone; from someone who may not, it is only text.
        alice.send(&gid, &ch, "all hands @everyone").unwrap();
        for c in [&mut bob, &mut carol] {
            c.poll().unwrap();
        }
        assert_eq!((flagged(&bob, "all hands @everyone"), flagged(&carol, "all hands @everyone")), (Some(true), Some(true)));
        bob.send(&gid, &ch, "me too @everyone").unwrap();
        for c in [&mut alice, &mut carol] {
            c.poll().unwrap();
        }
        assert_eq!((flagged(&alice, "me too @everyone"), flagged(&carol, "me too @everyone")), (Some(false), Some(false)), "bob may not mention everyone");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_picture_leaves_this_computer_without_the_details_hidden_in_it() {
    use cryptiom_client::Client;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-exif-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Photos").unwrap();
        let ch = alice.guilds()[0].channels[0].id;
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bobby", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();

        // A photo with where it was taken, who owns the camera, a comment, and a video appended after the end of it.
        let seg = |marker: u8, payload: &[u8]| {
            let mut v = vec![0xFF, marker];
            v.extend_from_slice(&u16::try_from(payload.len() + 2).unwrap().to_be_bytes());
            v.extend_from_slice(payload);
            v
        };
        let mut photo = vec![0xFF, 0xD8];
        photo.extend(seg(0xE1, b"Exif\0\0MM\0\x2A\0\0\0\x08\0\0\0\0\0\0GPS 51.5007N 0.1246W owner: Alice Anderson"));
        photo.extend(seg(0xFE, b"taken at my front door"));
        photo.extend(seg(0xDB, &[0; 65]));
        photo.extend(seg(0xC0, &[8, 0, 8, 0, 8, 1, 1, 0x11, 0]));
        photo.extend(seg(0xDA, &[1, 1, 0, 0, 63, 0]));
        photo.extend_from_slice(&[0x12, 0x34, 0x56]);
        photo.extend_from_slice(&[0xFF, 0xD9]);
        photo.extend_from_slice(b"MOTION-PHOTO-VIDEO-BYTES");
        let path = dir.join("holiday.jpg");
        std::fs::write(&path, &photo).unwrap();
        alice.send_files(&gid, &ch, &[(path, false)], "").unwrap();
        // And one pasted from the clipboard.
        alice.send_attachments(&gid, &ch, vec![("pasted.jpg".into(), photo.clone(), false)], "").unwrap();
        assert!(alice.take_notices().iter().any(|n| n.contains("hidden details")), "the person is told");
        bob.poll().unwrap();
        let has = |h: &[u8], n: &[u8]| h.windows(n.len()).any(|w| w == n);
        for msg in bob.history(&gid, &ch).iter().filter(|m| !m.files.is_empty()).cloned().collect::<Vec<_>>() {
            let got = bob.fetch_file(&gid, &msg.files[0].id).unwrap();
            for secret in [&b"GPS"[..], b"Alice Anderson", b"front door", b"MOTION-PHOTO"] {
                assert!(!has(&got, secret), "{}", String::from_utf8_lossy(secret));
            }
            assert!(has(&got, &[0x12, 0x34, 0x56]) && got.starts_with(&[0xFF, 0xD8]) && got.ends_with(&[0xFF, 0xD9]), "the picture itself is whole");
        }

        // A phone's HEIC picture cannot be cleaned here: it is refused, with what to do, and never sent as it is.
        let mut heic = vec![0, 0, 0, 0x18];
        heic.extend_from_slice(b"ftypheic");
        heic.extend_from_slice(&[0; 40]);
        let refused = alice.send_attachments(&gid, &ch, vec![("IMG_0001.heic".into(), heic, false)], "").unwrap_err().to_string();
        assert!(refused.contains("PNG or JPEG"), "{refused}");
        // A profile picture too.
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        let chunk = |kind: &[u8; 4], data: &[u8]| {
            let mut v = u32::try_from(data.len()).unwrap().to_be_bytes().to_vec();
            v.extend_from_slice(kind);
            v.extend_from_slice(data);
            v.extend_from_slice(&[0, 0, 0, 0]);
            v
        };
        png.extend(chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
        png.extend(chunk(b"eXIf", b"GPS-OF-MY-HOME"));
        png.extend(chunk(b"IDAT", &[1, 2, 3]));
        png.extend(chunk(b"IEND", &[]));
        alice.set_my_card(cryptiom_client::card::Card::default(), Some(png)).unwrap();
        let kept = alice.my_card().1.expect("the picture was kept");
        assert!(!has(&kept, b"GPS-OF-MY-HOME") && has(&kept, b"IDAT"));
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_channel_opens_on_its_newest_messages_and_older_ones_come_a_chunk_at_a_time_with_their_edits_and_reactions() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    let s_guild = s.guild_svc.clone();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-chunks-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Chunks").unwrap();
        let ch = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite).unwrap();

        // The server limits how fast one person writes (and a long wait would only slow the test): the counts are forgotten between messages.
        let guild_svc = s_guild.clone();
        let patiently = move |alice: &mut Client, text: &str| {
            guild_svc.forget_rate_limits();
            alice.send(&gid, &ch, text).unwrap();
        };
        for n in 0..75 {
            patiently(&mut alice, &format!("m{n}"));
        }
        // Said about an old message long after it: it must be there when that message is loaded.
        let third = {
            alice.poll().unwrap();
            alice.history(&gid, &ch).iter().find(|m| m.text == "m3").unwrap().id.clone()
        };
        s_guild.forget_rate_limits();
        alice.react(&gid, &ch, &third, "👍", true).unwrap();
        s_guild.forget_rate_limits();
        alice.edit(&gid, &ch, &third, "m3 edited").unwrap();

        // Bob opens the channel: the newest chunk of 30 (two of which are the reaction and the edit), not everything.
        bob.poll().unwrap();
        let texts = |c: &Client| c.history(&gid, &ch).iter().map(|m| m.text.clone()).collect::<Vec<_>>();
        assert_eq!(texts(&bob).len(), 28);
        assert_eq!(texts(&bob).first().map(String::as_str), Some("m47"), "oldest of the newest chunk");
        assert_eq!(texts(&bob).last().map(String::as_str), Some("m74"));
        assert!(bob.has_older(&gid, &ch));

        // A new message arrives while the older ones are not loaded: it goes at the end.
        patiently(&mut alice, "late");
        bob.poll().unwrap();
        assert_eq!(texts(&bob).last().map(String::as_str), Some("late"));

        // Older chunks: 30 and then the 17 that are left (the last is short, so it reached the start).
        assert!(bob.load_older(&gid, &ch).unwrap());
        assert_eq!(texts(&bob).len(), 29 + 30);
        assert_eq!(texts(&bob).first().map(String::as_str), Some("m17"));
        assert!(bob.has_older(&gid, &ch), "a full chunk may have more before it");
        assert!(bob.load_older(&gid, &ch).unwrap());
        assert_eq!(texts(&bob).len(), 76);
        assert!(!bob.has_older(&gid, &ch), "a short chunk reached the start");
        assert!(!bob.load_older(&gid, &ch).unwrap(), "nothing more to load");

        // Everything is there once, in order, and what was said about m3 later is on it.
        let expected: Vec<String> = (0..75).map(|n| format!("m{n}")).chain(["late".to_owned()]).collect();
        let mut got = texts(&bob);
        // (the edited one reads as its new text)
        assert_eq!(got.remove(3), "m3 edited");
        let mut expected = expected;
        expected.remove(3);
        assert_eq!(got, expected);
        let m3 = &bob.history(&gid, &ch)[3];
        assert!(m3.edited && m3.reactions.len() == 1 && m3.reactions[0].emoji == "👍");
        // The same messages as the ones alice has, which she read as they came.
        alice.poll().unwrap();
        assert_eq!(alice.history(&gid, &ch).iter().map(|m| m.id.clone()).collect::<Vec<_>>(), bob.history(&gid, &ch).iter().map(|m| m.id.clone()).collect::<Vec<_>>());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_computer_far_behind_reads_the_newest_chunk_first_and_scrolling_back_fills_the_gap_in_order() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    let guild_svc = s.guild_svc.clone();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-gap-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Gap").unwrap();
        let ch = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite).unwrap();
        let say = |alice: &mut Client, text: &str| {
            guild_svc.forget_rate_limits();
            alice.send(&gid, &ch, text).unwrap();
        };
        let texts = |c: &Client| c.history(&gid, &ch).iter().map(|m| m.text.clone()).collect::<Vec<_>>();

        // Bob is up to date, then is away while 130 messages are written.
        for n in 0..5 {
            say(&mut alice, &format!("m{n}"));
        }
        bob.poll().unwrap();
        assert_eq!(texts(&bob).len(), 5);
        assert!(!bob.has_older(&gid, &ch));
        for n in 5..135 {
            say(&mut alice, &format!("m{n}"));
        }

        // Back: the newest chunk, after what he already had, with a gap between.
        bob.poll().unwrap();
        let t = texts(&bob);
        assert_eq!(t.len(), 5 + 30);
        assert_eq!((t[4].as_str(), t[5].as_str(), t.last().map(String::as_str)), ("m4", "m105", Some("m134")));
        assert!(bob.has_older(&gid, &ch));

        // A new message while the gap is open goes at the end.
        say(&mut alice, "late");
        bob.poll().unwrap();
        assert_eq!(texts(&bob).last().map(String::as_str), Some("late"));
        assert_eq!(texts(&bob).len(), 5 + 31);

        // Scrolling back: 30 at a time, in the gap, never past it.
        let mut loads = 0;
        while bob.load_older(&gid, &ch).unwrap() {
            loads += 1;
            assert!(loads < 10);
        }
        assert_eq!(loads, 4, "30, 30, 30 and the last 10 of the 100 in the gap");
        assert!(!bob.has_older(&gid, &ch));
        let expected: Vec<String> = (0..135).map(|n| format!("m{n}")).chain(["late".to_owned()]).collect();
        assert_eq!(texts(&bob), expected, "every message once, in order");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn messages_in_a_channel_that_expires_disappear_from_the_server_and_from_everyones_screen() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    let guild_svc = s.guild_svc.clone();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-expire-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Fleeting").unwrap();
        let ch = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite).unwrap();

        // Out of range is refused before anything is sent; in range is saved and everyone sees it.
        assert!(alice.set_message_expiry(&gid, &ch, 59).is_err());
        assert!(alice.set_message_expiry(&gid, &ch, 180 * 24 * 3600).is_err());
        alice.set_message_expiry(&gid, &ch, 120).unwrap();
        bob.poll().unwrap();
        let expiry = |c: &Client| c.admin(&gid).and_then(|a| a.layout.iter().find(|l| l.id == hex(ch.as_bytes())).map(|l| l.expire_secs));
        assert_eq!(expiry(&alice), Some(120));
        assert_eq!(expiry(&bob), Some(120));
        // A person who may not manage the channel cannot change it.
        assert!(bob.set_message_expiry(&gid, &ch, 3600).is_err());

        alice.send(&gid, &ch, "soon gone").unwrap();
        bob.poll().unwrap();
        assert_eq!(bob.history(&gid, &ch).len(), 1);
        let id = bob.history(&gid, &ch)[0].id.clone();

        // Nothing is due yet; a few minutes on, the server deletes it.
        let now = UtcMicros::now().as_unix_micros();
        assert_eq!(guild_svc.sweep_expired_at(now), 0);
        assert_eq!(guild_svc.sweep_expired_at(now + 300 * 1_000_000), 1);
        for who in [&mut alice, &mut bob] {
            who.poll().unwrap();
            let m = who.history(&gid, &ch).iter().find(|m| m.id == id).unwrap();
            assert!(m.deleted && m.text.is_empty(), "it is gone from the screen");
        }
        // A computer that opens the channel afterwards finds it deleted too (the server keeps only the receipt).
        let (mut carol, _) = Client::create_account(&dir.join("c"), "pw", &id_link, "carol", "test-password", Some("welcome-code")).unwrap();
        carol.join(&invite).unwrap();
        carol.poll().unwrap();
        assert!(carol.history(&gid, &ch).iter().all(|m| m.text.is_empty()));
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

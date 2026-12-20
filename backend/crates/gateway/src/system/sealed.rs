//! What the guild's server cannot read: names, cards, answers.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_are_sealed_from_the_server_and_members_get_the_key_by_invite_or_from_each_other() {
    use cryptiom_client::Client;
    use cryptiom_guild_state::Permissions;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    let svc = s.guild_svc.clone();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-names-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob, mut carol, mut dave) = (mk("alice"), mk("bob"), mk("carol"), mk("dave"));
        let gid = alice.create_guild(&guild_link, "Secretive Guild").unwrap();
        alice.add_channel(&gid, "hidden-plans").unwrap();
        alice.create_role(&gid, "Insiders", 0, Permissions::VIEW_CHANNEL.bits()).unwrap();
        let names = |c: &Client| -> (String, Vec<String>) { (c.guilds()[0].name.clone(), c.guilds()[0].channels.iter().map(|ch| ch.name.clone()).collect()) };
        let roles = |c: &Client| -> Vec<String> { c.admin(&gid).unwrap().roles.iter().map(|r| r.name.clone()).collect() };

        // What the server holds has none of the names, in any event.
        let secret = |svc: &cryptiom_guild_service::GuildService<_>| -> Vec<String> {
            let log = svc.log_bytes_for_test(&gid).unwrap().concat();
            ["Secretive Guild", "hidden-plans", "Insiders"].into_iter().filter(|n| log.windows(n.len()).any(|w| w == n.as_bytes())).map(str::to_owned).collect()
        };
        assert_eq!(secret(&svc), Vec::<String>::new(), "the log the server stores has no name in it");
        assert_eq!(names(&alice).0, "Secretive Guild");
        assert!(names(&alice).1.contains(&"hidden-plans".to_owned()));
        assert!(roles(&alice).contains(&"Insiders".to_owned()));

        // Joining with an invite brings the keys it was made with: the names read at once.
        let old_invite = alice.invite(&gid).unwrap();
        bob.join(&old_invite).unwrap();
        carol.join(&old_invite).unwrap();
        assert_eq!(names(&bob).0, "Secretive Guild");
        assert!(names(&bob).1.contains(&"hidden-plans".to_owned()));
        bob.poll().unwrap();
        assert!(roles(&bob).contains(&"Insiders".to_owned()));
        assert_eq!(alice.name_key_epochs(&gid), vec![1]);

        // Someone who held the key is removed: it is replaced, and the people still here are given the new one by whoever looks next.
        alice.poll().unwrap();
        let carol_id = alice.admin(&gid).unwrap().members.iter().find(|m| m.name == "carol").unwrap().account.clone();
        alice.kick(&gid, &carol_id).unwrap();
        alice.poll().unwrap();
        alice.poll().unwrap();
        assert_eq!(alice.name_key_epochs(&gid), vec![1, 2], "a new key was made when carol was removed");
        bob.poll().unwrap();
        assert_eq!(bob.name_key_epochs(&gid), vec![1, 2], "and bob was given it, with the old one he needs to read what was already there");
        carol.poll().unwrap();
        assert!(carol.guilds().is_empty(), "carol is gone, and with her the keys she held");

        // A name made under the new key is not readable with an invite from before it, until a member shares the key.
        alice.add_channel(&gid, "after-the-removal").unwrap();
        assert_eq!(secret(&svc).len(), 0);
        dave.join(&old_invite).unwrap();
        assert_eq!(names(&dave).0, "Secretive Guild", "what was named under the old key still reads");
        assert!(names(&dave).1.contains(&"hidden-plans".to_owned()));
        assert!(!names(&dave).1.contains(&"after-the-removal".to_owned()), "the newer name is locked: {:?}", names(&dave).1);
        alice.poll().unwrap();
        dave.poll().unwrap();
        assert_eq!(dave.name_key_epochs(&gid), vec![1, 2]);
        assert!(names(&dave).1.contains(&"after-the-removal".to_owned()), "shared by a member: {:?}", names(&dave).1);

        // The name survives a restart of this computer: the keys are in the saved profile.
        drop(bob);
        let bob = Client::unlock(&dir.join("bob"), "pw", None).unwrap();
        assert!(names(&bob).1.contains(&"after-the-removal".to_owned()) || bob.name_key_epochs(&gid) == vec![1, 2]);
        assert_eq!(secret(&svc), Vec::<String>::new());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guild_with_plain_names_is_sealed_by_its_owner_and_stays_readable() {
    use cryptiom_client::Client;
    use cryptiom_guild_state::Permissions;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    let svc = s.guild_svc.clone();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-names-migrate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob) = (mk("alice"), mk("bob"));
        let gid = alice.create_guild_with_plain_names(&guild_link, "Plain Guild").unwrap();
        let has = |ev: &[u8], n: &str| ev.windows(n.len()).any(|w| w == n.as_bytes());
        assert!(svc.log_bytes_for_test(&gid).unwrap().iter().any(|e| has(e, "Plain Guild")), "made the old way, the name is in the log");
        assert_eq!(alice.name_key_epochs(&gid), Vec::<u32>::new());
        let before = svc.state_for_test(&gid).unwrap().1.len();

        // The owner's next look at the guild (adding a channel looks) makes the key and seals what is plain, over a look or two.
        alice.add_channel(&gid, "old-chat").unwrap();
        alice.create_role(&gid, "Veterans", 0, Permissions::VIEW_CHANNEL.bits()).unwrap();
        alice.poll().unwrap();
        alice.poll().unwrap();
        assert_eq!(alice.name_key_epochs(&gid), vec![1]);
        let (_, kinds) = svc.state_for_test(&gid).unwrap();
        assert!(kinds.len() > before && kinds.contains(&"name_key"), "{kinds:?}");
        let log = svc.log_bytes_for_test(&gid).unwrap();
        let last = |kind: &str| kinds.iter().rposition(|k| *k == kind).unwrap();
        assert!(!has(&log[last("settings_update")], "Plain Guild"), "the latest guild name is sealed");
        assert!(!has(&log[last("channel_upsert")], "old-chat") && !has(&log[last("role_upsert")], "Veterans"), "and so are the latest channel and role names");
        assert_eq!(alice.guilds()[0].name, "Plain Guild");
        assert!(alice.guilds()[0].channels.iter().any(|c| c.name == "old-chat"));
        assert!(alice.admin(&gid).unwrap().roles.iter().any(|r| r.name == "Veterans"));

        // Somebody who joins afterwards reads them with the keys the invite carries.
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        assert_eq!(bob.guilds()[0].name, "Plain Guild");
        assert!(bob.guilds()[0].channels.iter().any(|c| c.name == "old-chat"));
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn members_see_each_others_signed_profile_cards_and_avatars() {
    use cryptiom_client::Client;
    use cryptiom_client::card::Card;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    let svc = s.guild_svc.clone();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-card-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Home").unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();

        // Too long, or not a picture: refused here, before anything is sent.
        let long = Card { about: "x".repeat(601), ..Default::default() };
        assert!(alice.set_my_card(long, None).unwrap_err().to_string().contains("at most 600"));
        assert!(alice.set_my_card(Card::default(), Some(b"not a picture".to_vec())).unwrap_err().to_string().contains("not a PNG"));

        let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        // A real (if tiny and unreadable) PNG: its header, one data chunk with a recognisable run in it, and its end.
        let chunk = |kind: &[u8; 4], data: &[u8]| {
            let mut v = u32::try_from(data.len()).unwrap().to_be_bytes().to_vec();
            v.extend_from_slice(kind);
            v.extend_from_slice(data);
            v.extend_from_slice(&[0, 0, 0, 0]);
            v
        };
        png.extend(chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
        png.extend(chunk(b"IDAT", &[7; 300]));
        png.extend(chunk(b"IEND", &[]));
        let card = Card { display_name: "Alice Anderson".into(), status_text: "writing docs".into(), about: "I make the maps.".into(), accent: 0xE91E63, ..Default::default() };
        alice.set_my_card(card.clone(), Some(png.clone())).unwrap();
        let alice_hex = alice.my_sender_id();
        for _ in 0..3 {
            bob.poll().unwrap();
        }
        let seen = bob.admin(&gid).unwrap().members.iter().find(|m| m.account == alice_hex).and_then(|m| m.card.clone()).expect("bob sees alice's card");
        assert_eq!(seen.card, card);
        assert_eq!(bob.display_name(&alice_hex), "Alice Anderson", "the display name replaces the username everywhere");
        let id = seen.avatar.expect("the card names an avatar");
        assert_eq!(bob.avatar_bytes(&id), Some(png.as_slice()), "the picture arrived and matches its hash");
        assert!(bob.take_new_avatars().contains(&id));
        // What the guild's server holds of the card and the picture is sealed.
        let held = svc.profile_blobs_for_test(&gid).concat();
        assert!(!held.is_empty());
        assert!(!held.windows(12).any(|w| w == b"writing docs") && !held.windows(9).any(|w| w == b"the maps."[..9].as_ref()) && !held.windows(8).any(|w| w == &png[..8]), "neither the card nor the picture is readable there");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

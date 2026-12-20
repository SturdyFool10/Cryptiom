//! Roles, removals, key rotation and what the server refuses.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn newcomers_get_the_default_role_a_role_can_be_edited_and_a_timeout_stops_sending_until_it_ends() {
    use cryptiom_client::{Client, RoleSpec};
    use cryptiom_guild_state::Permissions;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-default-role-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob, mut carol) = (mk("alice"), mk("bob"), mk("carol"));
        let gid = alice.create_guild(&guild_link, "Roles").unwrap();
        let general = alice.guilds()[0].channels[0].id;

        // A role with a color that is given to everyone who joins.
        alice.create_role_with(&gid, &RoleSpec { name: "Member".into(), color: 0x3BA55D, permissions: Permissions::DEFAULT_EVERYONE.bits(), default: true, ..Default::default() }).unwrap();
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        carol.join(&invite).unwrap();
        alice.poll().unwrap();
        let view = |c: &Client, who: &str| c.admin(&gid).unwrap().members.iter().find(|m| m.name == who).unwrap().clone();
        assert_eq!(view(&alice, "bob").roles, vec!["Member".to_string()], "bob has the role the moment he is in");
        assert_eq!(view(&alice, "bob").color, 0x3BA55D, "so his name is colored from the start");
        assert_eq!(view(&alice, "alice").color, 0, "the owner did not join through the door");

        // Editing it changes the color for everyone who holds it, and the role keeps its place and its default flag.
        let role = alice.admin(&gid).unwrap().roles.iter().find(|r| r.name == "Member").unwrap().clone();
        alice.edit_role(&gid, &role.id, &RoleSpec { name: "Regular".into(), color: 0xED4245, permissions: role.permissions, default: true, ..Default::default() }).unwrap();
        alice.poll().unwrap();
        let edited = alice.admin(&gid).unwrap().roles.iter().find(|r| r.id == role.id).unwrap().clone();
        assert_eq!((edited.name.as_str(), edited.color, edited.position, edited.default), ("Regular", 0xED4245, role.position, true));
        assert_eq!(view(&alice, "bob").color, 0xED4245);

        // Nicknames: the owner renames bob, bob renames himself, and the name follows him in the guild's lists and messages.
        let bob_id = view(&alice, "bob").account;
        alice.set_nickname(&gid, &bob_id, "Bobby").unwrap();
        alice.poll().unwrap();
        assert_eq!(view(&alice, "Bobby").nickname.as_deref(), Some("Bobby"));
        assert_eq!(alice.display_name_in(&gid, &bob_id), "Bobby");
        bob.poll().unwrap();
        bob.set_nickname(&gid, &bob_id, "Bobster").unwrap();
        alice.poll().unwrap();
        assert_eq!(alice.display_name_in(&gid, &bob_id), "Bobster");
        assert!(carol.set_nickname(&gid, &bob_id, "Mine now").is_err(), "carol may not rename bob");
        bob.set_nickname(&gid, &bob_id, "").unwrap();
        alice.poll().unwrap();
        assert_eq!(alice.display_name_in(&gid, &bob_id), "bob");

        // Mentions are stored as the person's account, so they keep naming the same person whatever anyone is called, and two people who are
        // called the same are never mixed up.
        let carol_id = view(&alice, "carol").account;
        alice.set_nickname(&gid, &bob_id, "Twin").unwrap();
        alice.set_nickname(&gid, &carol_id, "Twin").unwrap();
        bob.poll().unwrap();
        carol.poll().unwrap();
        alice.send(&gid, &general, "by name @Twin").unwrap();
        alice.send(&gid, &general, &format!("by account <@{carol_id}>")).unwrap();
        bob.poll().unwrap();
        carol.poll().unwrap();
        let named = |c: &Client, text: &str| c.history(&gid, &general).iter().find(|m| m.text.contains(text)).map(|m| m.mentions_you).unwrap();
        assert!(!named(&bob, "by name") && !named(&carol, "by name"), "a name two people share names nobody");
        assert!(named(&carol, "by account") && !named(&bob, "by account"), "the account names exactly one person");
        // Renamed, the same stored mention still reaches the same person.
        alice.set_nickname(&gid, &carol_id, "Carol the Second").unwrap();
        alice.send(&gid, &general, &format!("after the rename <@{carol_id}>")).unwrap();
        carol.poll().unwrap();
        assert!(named(&carol, "after the rename"));
        alice.set_nickname(&gid, &bob_id, "").unwrap();
        alice.set_nickname(&gid, &carol_id, "").unwrap();

        // The server's profile: its owner sets it, a member who may not cannot, and members who have not chosen start from its default.
        use cryptiom_client::ServerProfile;
        let about = ServerProfile { name: "Cozy Corner".into(), description: "  A small place to talk about games.  ".into(), traits: vec!["Friendly".into(), "  Night   owls ".into(), String::new(), "x".repeat(60)], default_notify: Some(2) };
        assert!(bob.set_server_profile(&gid, &about).is_err(), "bob may not manage the server");
        assert!(alice.set_server_profile(&gid, &ServerProfile { name: "x".into(), ..about.clone() }).is_err(), "a name needs 2 characters");
        alice.set_server_profile(&gid, &about).unwrap();
        bob.poll().unwrap();
        let seen = bob.admin(&gid).unwrap().profile.clone();
        assert_eq!(seen.name, "Cozy Corner");
        assert_eq!(seen.description, "A small place to talk about games.");
        assert_eq!(seen.traits, vec!["Friendly".to_string(), "Night owls".to_string(), "x".repeat(24)], "cleaned, and cut to fit");
        assert_eq!(bob.guilds()[0].name, "Cozy Corner", "the new name shows");
        assert_eq!(bob.ping_level(&gid), cryptiom_pings::Level::All, "bob has not chosen, so the server's default applies");
        bob.set_ping_level(&gid, cryptiom_pings::Level::Nothing).unwrap();
        assert_eq!(bob.ping_level(&gid), cryptiom_pings::Level::Nothing, "what he chose wins");

        // A timeout: carol is told to be quiet for a while. She can no longer send; alice, the owner, can still reach her.
        bob.poll().unwrap();
        carol.poll().unwrap();
        carol.send(&gid, &general, "before").unwrap();
        alice.timeout(&gid, &view(&alice, "carol").account, 3600).unwrap();
        carol.poll().unwrap();
        assert!(view(&carol, "carol").timed_out_until.is_some(), "carol sees she is timed out");
        assert!(carol.send(&gid, &general, "during").is_err(), "a timed-out member cannot send");
        alice.end_timeout(&gid, &view(&alice, "carol").account).unwrap();
        carol.poll().unwrap();
        assert!(view(&carol, "carol").timed_out_until.is_none());
        carol.send(&gid, &general, "after").unwrap();
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn roles_kicks_and_bans_work_and_a_removed_member_loses_the_keys() {
    use cryptiom_client::Client;
    use cryptiom_guild_state::Permissions;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-mod-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob, mut carol) = (mk("alice"), mk("bob"), mk("carol"));
        let gid = alice.create_guild(&guild_link, "Mods").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        carol.join(&invite).unwrap();
        alice.poll().unwrap();

        // The member list shows real usernames and who owns the guild.
        let admin = alice.admin(&gid).unwrap().clone();
        let names: Vec<(&str, bool)> = admin.members.iter().map(|m| (m.name.as_str(), m.is_owner)).collect();
        assert_eq!(names[0], ("alice", true), "the owner is listed first");
        assert!(names.iter().any(|(n, _)| *n == "bob") && names.iter().any(|(n, _)| *n == "carol"), "{names:?}");
        let (bob_id, carol_id) = (admin.members.iter().find(|m| m.name == "bob").unwrap().account.clone(), admin.members.iter().find(|m| m.name == "carol").unwrap().account.clone());
        assert!(admin.members.iter().find(|m| m.name == "bob").unwrap().can_moderate, "the owner can moderate anyone");

        // Without a role, carol cannot kick anyone.
        carol.poll().unwrap();
        assert!(carol.kick(&gid, &bob_id).is_err(), "no KICK permission");

        // A role with KICK and BAN, given to carol.
        alice.create_role(&gid, "Moderators", 0, (Permissions::KICK | Permissions::BAN | Permissions::VIEW_CHANNEL | Permissions::MANAGE_MESSAGES).bits()).unwrap();
        let role = alice.admin(&gid).unwrap().roles.iter().find(|r| r.name == "Moderators").unwrap().id.clone();
        alice.set_role(&gid, &carol_id, &role, true).unwrap();
        carol.poll().unwrap();
        assert!(carol.admin(&gid).unwrap().members.iter().find(|m| m.name == "carol").unwrap().roles.contains(&"Moderators".to_string()));
        assert!(carol.admin(&gid).unwrap().members.iter().find(|m| m.name == "bob").unwrap().can_moderate, "now carol can moderate bob");
        assert!(!carol.admin(&gid).unwrap().members.iter().find(|m| m.name == "alice").unwrap().can_moderate, "but never the owner");

        // A name takes the color of the highest role that has one; roles without a color do not count.
        let color_of = |c: &Client, who: &str| c.admin(&gid).unwrap().members.iter().find(|m| m.name == who).unwrap().color;
        assert_eq!(color_of(&carol, "carol"), 0, "Moderators has no color");
        alice.create_role(&gid, "Green", 0x3BA55D, Permissions::VIEW_CHANNEL.bits()).unwrap();
        alice.create_role(&gid, "Red", 0xED4245, Permissions::VIEW_CHANNEL.bits()).unwrap();
        let find = |c: &Client, n: &str| c.admin(&gid).unwrap().roles.iter().find(|r| r.name == n).unwrap().id.clone();
        let (green, red) = (find(&alice, "Green"), find(&alice, "Red"));
        alice.set_role(&gid, &carol_id, &green, true).unwrap();
        alice.set_role(&gid, &carol_id, &red, true).unwrap();
        carol.poll().unwrap();
        assert_eq!(color_of(&carol, "carol"), 0xED4245, "the higher colored role wins");
        alice.set_role(&gid, &carol_id, &red, false).unwrap();
        carol.poll().unwrap();
        assert_eq!(color_of(&carol, "carol"), 0x3BA55D, "without it the next one shows");
        assert_eq!(color_of(&carol, "bob"), 0, "nobody else is colored");

        // Carol kicks bob. Bob is told, and the guild is gone from his client.
        bob.send(&gid, &general, "before the kick").unwrap();
        carol.kick(&gid, &bob_id).unwrap();
        bob.poll().unwrap();
        assert!(bob.guilds().is_empty(), "bob no longer has the guild");
        assert!(bob.take_notices().iter().any(|n| n.contains("no longer in Mods")));

        // The remaining members still talk, under keys bob never received.
        alice.send(&gid, &general, "after the kick").unwrap();
        carol.poll().unwrap();
        assert!(carol.history(&gid, &general).iter().any(|m| m.text == "after the kick"), "carol reads under the rotated keys");
        assert!(alice.admin(&gid).unwrap().members.iter().all(|m| m.name != "bob"));

        // A ban keeps someone out: bob cannot use the invite again.
        alice.ban(&gid, &bob_id).unwrap();
        assert_eq!(alice.admin(&gid).unwrap().banned.len(), 1);
        let again = bob.join(&invite);
        assert!(again.is_err(), "banned people cannot rejoin");
        alice.unban(&gid, &bob_id).unwrap();
        assert!(alice.admin(&gid).unwrap().banned.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_can_leave_a_guild_but_the_owner_cannot_and_the_rest_keep_talking() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-leave-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob, mut carol) = (mk("alice"), mk("bob"), mk("carol"));
        let gid = alice.create_guild(&guild_link, "Doors").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        carol.join(&invite).unwrap();
        alice.poll().unwrap();

        // The owner has to hand the guild over first.
        assert!(alice.leave_guild(&gid).is_err(), "the owner cannot leave");
        assert_eq!(alice.guilds().len(), 1, "and nothing was destroyed by the refusal");

        // Bob leaves: it is gone from his client at once, keys and history included.
        bob.send(&gid, &general, "before the leave").unwrap();
        bob.leave_guild(&gid).unwrap();
        assert!(bob.guilds().is_empty(), "the guild is gone from bob's client without waiting for a poll");
        assert!(!bob.holds_keys_for(&general), "no key group survives");
        assert!(bob.take_notices().iter().any(|n| n.contains("You left Doors")));
        assert!(bob.send(&gid, &general, "after").is_err(), "bob can no longer speak there");

        // The others see him go and keep talking, under keys his device was taken out of.
        alice.poll().unwrap();
        assert!(alice.admin(&gid).unwrap().members.iter().all(|m| m.name != "bob"));
        carol.poll().unwrap();
        alice.send(&gid, &general, "after the leave").unwrap();
        carol.poll().unwrap();
        assert!(carol.history(&gid, &general).iter().any(|m| m.text == "after the leave"));

        // Leaving is not a ban: a new invite lets him back.
        bob.join(&invite).unwrap();
        assert_eq!(bob.guilds().len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kick_rotates_every_key_first_cuts_access_last_and_the_kicked_device_destroys_everything() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-kick-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob, mut carol) = (mk("alice"), mk("bob"), mk("carol"));
        let gid = alice.create_guild(&guild_link, "Purge").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let lounge = alice.add_voice_channel(&gid, "lounge").unwrap();
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        carol.join(&invite).unwrap();
        alice.poll().unwrap();
        let ids = |c: &Client| -> Vec<cryptiom_core::ChannelId> { c.guilds()[0].channels.iter().map(|ch| ch.id).collect() };
        let all_channels = ids(&bob);
        assert!(all_channels.len() >= 3, "text, voice and the voice chat");
        bob.send(&gid, &general, "bob's secret history").unwrap();
        for ch in &all_channels {
            assert!(bob.holds_keys_for(ch), "before the kick bob holds the keys");
        }
        let bob_id = alice.admin(&gid).unwrap().members.iter().find(|m| m.name == "bob").unwrap().account.clone();
        let epoch_before = alice.history(&gid, &general).len();
        let _ = epoch_before;

        // The kick: afterwards the guild log shows the removal WITH its proof, never a bare removal.
        alice.kick(&gid, &bob_id).unwrap();
        let log_kinds: Vec<&'static str> = s.guild_svc.state_for_test(&gid).unwrap().1;
        assert!(log_kinds.contains(&"remove_rotated") && !log_kinds.contains(&"remove"), "{log_kinds:?}");

        // The kicked device notices and destroys everything it held from that access.
        bob.poll().unwrap();
        assert!(bob.guilds().is_empty(), "the guild, its channels and history are gone");
        for ch in &all_channels {
            assert!(!bob.holds_keys_for(ch), "no key group survives for {ch:?}");
        }
        assert!(bob.take_notices().iter().any(|n| n.contains("no longer in Purge") && n.contains("removed from this device")));
        assert!(bob.history(&gid, &general).is_empty(), "history is gone");
        // ...and so is the saved copy: a restart brings back nothing from that guild.
        drop(bob);
        let bob = Client::unlock(&dir.join("bob"), "pw", None).unwrap();
        assert!(bob.guilds().is_empty());
        for ch in &all_channels {
            assert!(!bob.holds_keys_for(ch));
        }

        // The others carry on, on new keys, in text and in voice.
        alice.send(&gid, &general, "after the kick").unwrap();
        carol.poll().unwrap();
        assert!(carol.history(&gid, &general).iter().any(|m| m.text == "after the kick"));
        let _ = lounge;
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_rotated_out_by_an_interrupted_removal_gets_back_in_and_nobody_is_half_removed() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-heal-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob) = (mk("alice"), mk("bob"));
        let gid = alice.create_guild(&guild_link, "Heal").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        alice.poll().unwrap();
        bob.set_rejoin_grace(std::time::Duration::ZERO);
        let bob_id = alice.admin(&gid).unwrap().members.iter().find(|m| m.name == "bob").unwrap().account.clone();

        // The rotation half ran and the event never did (alice's client died, say): bob is still a member,
        // but his keys were rotated away from him.
        alice.rotate_keys_excluding(&gid, &bob_id).unwrap();
        alice.send(&gid, &general, "said while bob was locked out of the keys").unwrap();
        bob.poll().unwrap();
        assert_eq!(bob.guilds().len(), 1, "he is still a member, so nothing is purged");
        // His next poll gets him back in (he rejoins by external commit with his admission) ...
        bob.poll().unwrap();
        bob.send(&gid, &general, "back in").unwrap();
        alice.poll().unwrap();
        assert!(alice.history(&gid, &general).iter().any(|m| m.text == "back in"), "alice reads bob again under the new keys");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_webhook_posts_plain_unverified_text_until_it_is_revoked() {
    use cryptiom_client::{Client, InviteSettings};
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    let dir = std::env::temp_dir().join(format!("cryptiom-hook-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let d2 = dir.clone();
    let (mut alice, mut bob, gid, general, url, hook_id) = tokio::task::spawn_blocking(move || {
        let (mut alice, _) = Client::create_account(&d2.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Hooks").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let invite = alice.create_invite(&gid, &InviteSettings::default()).unwrap();
        let (mut bob, _) = Client::create_account(&d2.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite).unwrap();
        assert!(bob.create_webhook(&gid, &general, "nope").is_err(), "an ordinary member cannot make one");
        let url = alice.create_webhook(&gid, &general, "builds").unwrap();
        let listed = alice.admin(&gid).unwrap().webhooks.clone();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].url.as_deref(), Some(url.as_str()), "the maker can see the URL again");
        (alice, bob, gid, general, url, listed[0].id.clone())
    })
    .await
    .unwrap();

    // A script posts with nothing but the URL: no account, no signature.
    let path = format!("/v1/{}", url.split_once("/v1/").unwrap().1);
    let (mut c, _) = s.guild().await;
    assert_eq!(c.call("POST", &path, None, b"build 42 passed".to_vec()).await.status, 204);
    assert_eq!(c.call("POST", &path, None, b"   ".to_vec()).await.status, 403, "empty posts are refused");
    assert_eq!(c.call("POST", &path, None, vec![b'x'; 2001]).await.status, 403, "long posts are refused");
    let wrong = format!("{}{}", path.strip_suffix(path.get(path.len() - 2..).unwrap()).unwrap(), if path.ends_with("00") { "11" } else { "00" });
    assert_eq!(c.call("POST", &wrong, None, b"hi".to_vec()).await.status, 404, "a wrong token looks like no webhook at all");

    let dir2 = dir.clone();
    let (mut alice, mut bob, path) = tokio::task::spawn_blocking(move || {
        for who in [&mut alice, &mut bob] {
            who.poll().unwrap();
            let h = who.history(&gid, &general);
            assert_eq!(h.len(), 1, "exactly the one valid post arrived");
            assert!(h[0].webhook && h[0].text == "build 42 passed" && h[0].name == "builds", "shown as a webhook post, unverified");
        }
        assert!(alice.admin(&gid).unwrap().webhooks[0].url.is_some());
        assert!(bob.admin(&gid).unwrap().webhooks[0].url.is_none(), "others never see the secret");
        assert!(!bob.admin(&gid).unwrap().webhooks[0].can_revoke);
        assert!(bob.revoke_webhook(&gid, &hook_id).is_err());
        alice.revoke_webhook(&gid, &hook_id).unwrap();
        assert!(alice.admin(&gid).unwrap().webhooks.is_empty());
        let _ = &dir2;
        (alice, bob, path)
    })
    .await
    .unwrap();
    assert_eq!(c.call("POST", &path, None, b"after revoke".to_vec()).await.status, 404, "a revoked webhook stops working");
    tokio::task::spawn_blocking(move || {
        bob.poll().unwrap();
        alice.poll().unwrap();
        assert_eq!(bob.history(&gid, &general).len(), 1);
    })
    .await
    .unwrap();
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_shows_exactly_who_holds_its_keys_and_it_changes_when_someone_is_removed() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-keyed-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob) = (mk("alice"), mk("bob"));
        let gid = alice.create_guild(&guild_link, "Keys").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let keyed = |c: &Client| c.guilds().iter().find(|g| g.id == gid).unwrap().channels.iter().find(|ch| ch.id == general).unwrap().keyed.clone().unwrap();

        alice.poll().unwrap();
        let k = keyed(&alice);
        assert_eq!(k.keyed, vec![("alice".to_owned(), 1)], "alone in the channel");
        assert!(k.matches() && k.waiting.is_empty());

        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        alice.poll().unwrap();
        bob.poll().unwrap();
        for c in [&alice, &bob] {
            let k = keyed(c);
            assert_eq!(k.keyed.iter().map(|(n, d)| (n.as_str(), *d)).collect::<Vec<_>>(), vec![("alice", 1), ("bob", 1)]);
            assert_eq!(k.devices(), 2);
            assert!(k.matches() && k.waiting.is_empty() && k.unverified_devices == 0, "everyone who should be keyed is, and nobody else");
        }

        // After a removal the removed person no longer holds keys, and it shows.
        let bob_id = alice.admin(&gid).unwrap().members.iter().find(|m| m.name == "bob").unwrap().account.clone();
        alice.kick(&gid, &bob_id).unwrap();
        alice.poll().unwrap();
        let k = keyed(&alice);
        assert_eq!(k.keyed, vec![("alice".to_owned(), 1)]);
        assert!(k.matches());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_restored_from_an_older_backup_is_noticed_and_repaired_by_the_people_who_signed() {
    use cryptiom_client::{Client, InviteSettings};
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    let (svc, store) = (s.guild_svc.clone(), s.guild_svc.store().clone());
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-rollback-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Backup").unwrap();
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        alice.poll().unwrap();

        // "The backup": the log as it is now. Then alice does more, and bob has seen all of it.
        let (backup_head, _) = svc.state_for_test(&gid).unwrap();
        alice.create_role(&gid, "Moderators", 0, 0b111).unwrap();
        alice.create_invite(&gid, &InviteSettings::default()).unwrap();
        bob.poll().unwrap();
        let (full_head, _) = svc.state_for_test(&gid).unwrap();
        assert!(full_head.seq > backup_head.seq);

        // The server is restored from the backup and starts in recovery: it has lost alice's later changes.
        store.discard_guild_events_after_for_test(&gid, backup_head.seq).unwrap();
        svc.forget_cached_states_for_test();
        svc.enter_recovery(std::time::Duration::from_secs(60));
        assert_eq!(svc.state_for_test(&gid).unwrap().0, backup_head);

        // While recovering, nobody can build something new on the old head...
        let e = bob.create_role(&gid, "Fresh", 0, 1).unwrap_err();
        assert!(e.to_string().contains("restored"), "{e}");

        // ...but alice, who signed the lost events, sends them back as soon as she looks.
        alice.poll().unwrap();
        assert_eq!(svc.state_for_test(&gid).unwrap().0, full_head, "the log is whole again, byte for byte");
        assert!(alice.take_notices().iter().any(|n| n.contains("restored")), "alice is told what was repaired");

        // Bob saw the same history all along; he sees nothing wrong, and no warning remains.
        bob.poll().unwrap();
        assert!(bob.admin(&gid).unwrap().warning.is_none());
        assert!(alice.admin(&gid).unwrap().warning.is_none());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_refuses_channel_changes_from_people_without_the_permission_and_orders_the_list() {
    use cryptiom_client::{Client, NewChannel};
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-layout-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Home").unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();

        let info = alice.create_channel(&gid, "Info", NewChannel::Category, None).unwrap();
        let (info_hex, id_hex) = (hex_of(&info), |c: &cryptiom_core::ChannelId| hex_of(c));
        let rules = alice.create_channel(&gid, "rules", NewChannel::Text, Some(&info_hex)).unwrap();
        let lounge = alice.create_channel(&gid, "lounge", NewChannel::Voice, Some(&info_hex)).unwrap();
        let names = |c: &Client| c.admin(&gid).unwrap().layout.iter().map(|l| (l.name.clone(), l.parent.clone())).collect::<Vec<_>>();
        let layout = names(&alice);
        assert!(layout.contains(&("Info".to_owned(), None)) && layout.contains(&("rules".to_owned(), Some(info_hex.clone()))) && layout.contains(&("lounge".to_owned(), Some(info_hex.clone()))), "{layout:?}");
        assert!(alice.admin(&gid).unwrap().layout.iter().all(|l| l.can_manage), "the owner manages everything");

        // Bob has no Manage Channels: the server turns away every kind of change, however it is asked.
        bob.poll().unwrap();
        for attempt in [bob.create_channel(&gid, "spam", NewChannel::Text, None), bob.create_channel(&gid, "spam", NewChannel::Text, Some(&info_hex)), bob.create_channel(&gid, "spam", NewChannel::Category, None)] {
            let e = attempt.expect_err("refused").to_string();
            assert!(e.to_lowercase().contains("permission") || e.to_lowercase().contains("manage"), "{e}");
        }
        assert!(bob.move_channels(&gid, &[(id_hex(&rules), None, 0)]).is_err());
        assert!(bob.delete_channel(&gid, &id_hex(&rules)).is_err());
        assert!(bob.admin(&gid).unwrap().layout.iter().all(|l| !l.can_manage), "and the app knows not to offer it");

        // Alice drags #rules out of the category and puts the category last.
        alice.move_channels(&gid, &[(id_hex(&rules), None, 0), (info_hex.clone(), None, 5)]).unwrap();
        let layout = names(&alice);
        assert!(layout.contains(&("rules".to_owned(), None)) && layout.contains(&("lounge".to_owned(), Some(info_hex.clone()))), "{layout:?}");
        let first_two: Vec<_> = alice.admin(&gid).unwrap().layout.iter().map(|l| l.name.clone()).collect();
        assert_eq!(first_two.last().map(String::as_str), Some("Info"), "{first_two:?}");
        bob.poll().unwrap();
        assert_eq!(names(&bob), names(&alice), "everyone sees the same list, from the same signed log");
        // The category goes; its voice channel stays, outside any category.
        alice.delete_channel(&gid, &info_hex).unwrap();
        assert!(names(&alice).contains(&("lounge".to_owned(), None)));
        let _ = lounge;
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_role_can_have_a_moving_gradient_a_glow_and_an_icon_and_a_card_a_clan_tag() {
    use cryptiom_client::card::Card;
    use cryptiom_client::{Client, RoleSpec};
    use cryptiom_guild_state::Permissions;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-look-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob) = (mk("alice"), mk("bob"));
        let gid = alice.create_guild(&guild_link, "Looks").unwrap();
        let icon = "ab".repeat(32);
        use cryptiom_client_model::app::{Motion, NameGradient};
        let flow = NameGradient { colors: vec![0xFF0000, 0x00FF00, 0x0000FF], positions: vec![0, 30, 100], angle: 135, motion: Motion::Backward, speed: 60, ..Default::default() };
        // Not a gradient (one color), a gradient that is too long (cut), an icon that is not a hash (dropped): the look is kept to what can be drawn.
        alice.create_role_with(&gid, &RoleSpec { name: "Glowing".into(), color: 0x111111, gradient: flow.clone(), bloom: 100, hoist: true, icon: icon.clone(), permissions: Permissions::DEFAULT_EVERYONE.bits(), default: true }).unwrap();
        alice.create_role_with(&gid, &RoleSpec { name: "Odd".into(), color: 0x222222, gradient: NameGradient { colors: vec![0xAAAAAA; 12], ..Default::default() }, bloom: 100, hoist: false, icon: "not a hash".into(), permissions: Permissions::DEFAULT_EVERYONE.bits(), default: false }).unwrap();
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        alice.poll().unwrap();
        let bob_view = |c: &Client| c.admin(&gid).unwrap().members.iter().find(|m| m.name == "bob").unwrap().clone();
        let view_hoisted = |c: &Client, who: &str| c.admin(&gid).unwrap().members.iter().find(|m| m.name == who).unwrap().hoisted.clone();
        let b = bob_view(&alice);
        assert_eq!((b.color, b.gradient.clone(), b.bloom, b.icon.as_str()), (0xFF0000, flow.clone(), 100, icon.as_str()), "the first color of the gradient is the color, and its places, angle and movement come through");
        let glowing = alice.admin(&gid).unwrap().roles.iter().find(|r| r.name == "Glowing").unwrap().clone();
        assert!(glowing.hoist, "the role is listed apart");
        assert_eq!(b.hoisted, glowing.id, "so bob is listed under it");
        assert_eq!(view_hoisted(&alice, "alice"), "", "and the owner, who does not hold it, is not");
        let odd = alice.admin(&gid).unwrap().roles.iter().find(|r| r.name == "Odd").unwrap().clone();
        assert_eq!((odd.gradient.colors.len(), odd.icon.as_str(), odd.bloom, odd.hoist), (8, "", 100, false), "eight colors at the most, and no icon that is not one");
        // A clan tag travels with the card, is shown to the guild, and a bad one is refused.
        assert!(alice.set_my_card(Card { clan_tag: "TOOLONG".into(), ..Default::default() }, None).is_err());
        assert!(alice.set_my_card(Card { clan_tag: "A B".into(), ..Default::default() }, None).is_err());
        alice.set_my_card(Card { display_name: "Alice A".into(), clan_tag: "AL1".into(), ..Default::default() }, None).unwrap();
        let alice_hex = alice.my_sender_id();
        for _ in 0..3 {
            bob.poll().unwrap();
        }
        let seen = bob.admin(&gid).unwrap().members.iter().find(|m| m.account == alice_hex).and_then(|m| m.card.clone()).expect("bob sees alice's card");
        assert_eq!(seen.card.clan_tag, "AL1");
        // The same from a member who is not the owner, seen by the owner without waiting for a beat: his card goes out as soon as he holds the key it is sealed under,
        // and hers looks for cards every few seconds while someone's has not been seen.
        let bob_hex = bob.my_sender_id();
        bob.set_my_card(Card { display_name: "Bobby".into(), clan_tag: "BOB1".into(), ..Default::default() }, None).unwrap();
        let mut seen = None;
        for _ in 0..80 {
            bob.poll().unwrap();
            alice.poll().unwrap();
            seen = alice.admin(&gid).unwrap().members.iter().find(|m| m.account == bob_hex).and_then(|m| m.card.clone());
            if seen.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        assert_eq!(seen.expect("alice sees bob's card within seconds").card.clan_tag, "BOB1");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

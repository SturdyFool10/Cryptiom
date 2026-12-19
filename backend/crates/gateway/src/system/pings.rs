//! Pings and mentions.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pings_reach_a_person_through_their_realm_and_are_filtered_by_their_own_lists() {
    use cryptiom_client::{Client, Presence};
    use cryptiom_pings::{Level, Reason};
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-ping-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Pings").unwrap();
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
        // Bob subscribes (mentions only, the default) and has a listener on his realm. Carol never subscribes.
        bob.subscribe_pings(&gid).unwrap();
        let mut bob_listener = bob.ping_listener().unwrap();
        let reasons = |notes: &[cryptiom_client::PingNote]| notes.iter().map(|n| n.reason).collect::<Vec<_>>();
        // Delivery is asynchronous: waits until `raw` pings have come in (up to ten seconds) and returns those the device keeps.
        let hear = |l: &mut cryptiom_client::PingListener, c: &mut Client, raw: usize| -> Vec<cryptiom_client::PingNote> {
            let (mut got, started) = (Vec::new(), std::time::Instant::now());
            while got.len() < raw && started.elapsed() < std::time::Duration::from_secs(10) {
                got.extend(l.wait_for(3).unwrap());
            }
            assert_eq!(got.len(), raw, "the realm held {} pings, expected {raw}", got.len());
            c.take_pings(got)
        };
        // Nothing is on its way: the realm has nothing for this person.
        let quiet = |l: &mut cryptiom_client::PingListener| {
            std::thread::sleep(std::time::Duration::from_millis(800));
            assert!(l.wait_for(0).unwrap().is_empty(), "something arrived that should not have");
        };

        // A message that names him: the ping is waiting for him without his having looked at the guild.
        alice.send(&gid, &ch, "hello @bob").unwrap();
        let notes = hear(&mut bob_listener, &mut bob, 1);
        assert_eq!(reasons(&notes), [Reason::Mention]);
        let (guild_hex, channel_hex) = (cryptiom_core::hex::encode(gid.as_bytes()), cryptiom_core::hex::encode(ch.as_bytes()));
        assert_eq!((notes[0].guild.as_str(), notes[0].channel.as_str()), (guild_hex.as_str(), channel_hex.as_str()));
        assert_eq!(bob.ping_unread().get(&guild_hex).map(|g| g.total), Some(1));
        let mut carol_listener = carol.ping_listener().unwrap();
        quiet(&mut carol_listener);

        // A held call is woken the moment one arrives (it does not wait out its time).
        let started = std::time::Instant::now();
        let held = std::thread::spawn(move || {
            let got = bob_listener.wait_for(20);
            (bob_listener, got)
        });
        std::thread::sleep(std::time::Duration::from_millis(800));
        alice.send(&gid, &ch, "again @bob").unwrap();
        let (mut bob_listener, got) = held.join().unwrap();
        assert_eq!(bob.take_pings(got.unwrap()).len(), 1);
        assert!(started.elapsed() < std::time::Duration::from_secs(10), "it woke when the ping arrived");

        // Someone you have blocked is filtered out by your own device, and nothing is counted or kept.
        let kept = bob.ping_notes().len();
        bob.block(&alice.my_sender_id()).unwrap();
        alice.send(&gid, &ch, "psst @bob").unwrap();
        assert!(hear(&mut bob_listener, &mut bob, 1).is_empty());
        assert_eq!(bob.ping_notes().len(), kept, "a blocked sender's ping was dropped");
        bob.unblock(&alice.my_sender_id()).unwrap();
        // An ignored one too.
        bob.ignore(&alice.my_sender_id()).unwrap();
        alice.send(&gid, &ch, "hey @bob").unwrap();
        assert!(hear(&mut bob_listener, &mut bob, 1).is_empty());
        bob.unignore(&alice.my_sender_id()).unwrap();

        // @everyone reaches every subscriber. Carol subscribes now and hears it too.
        carol.subscribe_pings(&gid).unwrap();
        alice.send(&gid, &ch, "all hands @everyone").unwrap();
        assert_eq!(reasons(&hear(&mut bob_listener, &mut bob, 1)), [Reason::Everyone]);
        assert_eq!(reasons(&hear(&mut carol_listener, &mut carol, 1)), [Reason::Everyone]);

        // @online reaches those who are online to their realm (they called in just now) and not someone who looks offline.
        carol.set_status(Presence::Invisible);
        let _ = carol_listener.wait_for(0);
        bob.set_status(Presence::Online);
        let _ = bob_listener.wait_for(0);
        alice.send(&gid, &ch, "stand-up @online").unwrap();
        assert_eq!(reasons(&hear(&mut bob_listener, &mut bob, 1)), [Reason::Online]);
        quiet(&mut carol_listener);

        // Asking for nothing stops it; asking for everything pings every message.
        bob.set_ping_level(&gid, Level::Nothing).unwrap();
        alice.send(&gid, &ch, "gone quiet @bob").unwrap();
        quiet(&mut bob_listener);
        bob.set_ping_level(&gid, Level::All).unwrap();
        alice.send(&gid, &ch, "no names at all").unwrap();
        assert_eq!(reasons(&hear(&mut bob_listener, &mut bob, 1)), [Reason::Message]);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_hears_of_guilds_it_is_not_looking_at_and_looks_only_at_the_ones_on_screen() {
    use cryptiom_client::Client;
    use cryptiom_pings::Reason;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-watch-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        // Three guilds, all with both in them.
        let guilds: Vec<_> = (0..3)
            .map(|i| {
                let g = alice.create_guild(&guild_link, &format!("Guild {i}")).unwrap();
                bob.join(&alice.invite(&g).unwrap()).unwrap();
                g
            })
            .collect();
        for _ in 0..2 {
            alice.poll().unwrap();
            bob.poll().unwrap();
        }
        let channel_of = |c: &Client, g: &cryptiom_core::GuildId| c.guilds().into_iter().find(|x| x.id == *g).unwrap().channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap();
        let (ch0, ch1, ch2) = (channel_of(&alice, &guilds[0]), channel_of(&alice, &guilds[1]), channel_of(&alice, &guilds[2]));

        // One tick starts the listener and subscribes every guild (there are fewer than its step).
        let tick = bob.pings_tick();
        assert!(tick.notes.is_empty());
        assert_eq!(bob.subscribe_pings_step(5), 0, "nothing was left to subscribe");

        // Only guild 0 is on screen. Messages arrive in all three, and Alice names Bob in guild 2.
        bob.set_watch(Some(vec![guilds[0]]));
        alice.send(&guilds[0], &ch0, "on screen").unwrap();
        alice.send(&guilds[1], &ch1, "elsewhere").unwrap();
        alice.send(&guilds[2], &ch2, "hey @bob, over here").unwrap();
        bob.poll().unwrap();
        let history = |c: &Client, g: &cryptiom_core::GuildId, ch: &cryptiom_core::ChannelId| c.history(g, ch).iter().filter(|m| !m.text.is_empty()).count();
        assert_eq!(history(&bob, &guilds[0], &ch0), 1, "the guild on screen is looked at");
        // One other guild is swept now and then; at most one of the two that are not on screen was looked at on that round.
        assert!(history(&bob, &guilds[1], &ch1) + history(&bob, &guilds[2], &ch2) <= 1, "guilds not on screen are not looked at every round");

        // The mention reaches him anyway, through his realm, naming the guild it is in.
        let started = std::time::Instant::now();
        let mut heard = Vec::new();
        while heard.is_empty() && started.elapsed() < std::time::Duration::from_secs(10) {
            heard = bob.pings_tick().notes;
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        assert_eq!(heard.len(), 1, "one ping, for the one message that named him");
        assert_eq!((heard[0].reason, heard[0].guild.clone()), (Reason::Mention, cryptiom_core::hex::encode(guilds[2].as_bytes())));
        assert_eq!(bob.ping_unread().get(&heard[0].guild).map(|g| g.total), Some(1));
        // Seeing the channel clears it.
        bob.clear_pings(&heard[0].guild, Some(&heard[0].channel));
        assert!(bob.ping_unread().is_empty());
        // Opening the guild looks at it, and then the message he was pinged for is there.
        bob.set_watch(Some(vec![guilds[2]]));
        bob.poll().unwrap();
        assert!(bob.history(&guilds[2], &ch2).iter().any(|m| m.text.contains("hey @bob") && m.mentions_you));
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reply_pings_the_person_it_answers_unless_it_is_sent_without() {
    use cryptiom_client::{Client, SendMode};
    use cryptiom_pings::Reason;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-reply-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Replies").unwrap();
        let ch = alice.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        for _ in 0..2 {
            alice.poll().unwrap();
            bob.poll().unwrap();
        }
        alice.subscribe_pings(&gid).unwrap();
        let mut listener = alice.ping_listener().unwrap();

        alice.send(&gid, &ch, "a question").unwrap();
        bob.poll().unwrap();
        let question = bob.history(&gid, &ch).iter().find(|m| m.text == "a question").unwrap().id.clone();

        // A reply, as Discord does it by default, pings the author of the message it answers.
        bob.send_as_replying(&gid, &ch, "an answer", Some(&question), true, &SendMode::Everyone).unwrap();
        let heard = alice.take_pings(wait_for_pings(&mut listener, 1));
        assert_eq!(heard.iter().map(|n| n.reason).collect::<Vec<_>>(), [Reason::Mention]);
        alice.poll().unwrap();
        let answer = alice.history(&gid, &ch).iter().find(|m| m.text == "an answer").unwrap().clone();
        assert_eq!(answer.reply_to, question);
        assert_eq!(answer.mentions, [alice.my_sender_id()], "the reply names its author, so the author's view can say it pinged them");
        assert!(answer.mentions_you, "and it is highlighted for them");

        // The same reply with the ping turned off still answers the message, but tells no one.
        bob.send_as_replying(&gid, &ch, "a quiet answer", Some(&question), false, &SendMode::Everyone).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(800));
        assert!(listener.wait_for(0).unwrap().is_empty(), "no ping");
        alice.poll().unwrap();
        let quiet = alice.history(&gid, &ch).iter().find(|m| m.text == "a quiet answer").unwrap().clone();
        assert_eq!(quiet.reply_to, question);
        assert!(quiet.mentions.is_empty() && !quiet.mentions_you);

        // `send_as` (the library's plain reply) pings, like the default.
        bob.send_as(&gid, &ch, "default answer", Some(&question), &SendMode::Everyone).unwrap();
        assert_eq!(wait_for_pings(&mut listener, 1).len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

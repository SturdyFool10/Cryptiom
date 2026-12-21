//! A member who was not there when their guild moved, or when its server went away, finds it again.

use super::*;
use frontend_client::Client;
use frontend_client::client::Standing;

fn make(dir: &std::path::Path, name: &str, id_link: &str) -> Client {
    Client::create_account(&dir.join(name), "pw", id_link, name, "test-password", Some("welcome-code")).unwrap().0
}

/// Calls `poll` until `done` (a poll may fail while a guild is unreachable: that is what is being looked at).
fn poll_until(client: &mut Client, mut done: impl FnMut(&Client) -> bool) -> bool {
    for _ in 0..40 {
        let _ = client.poll();
        if done(client) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_who_was_away_when_the_guild_moved_and_its_old_server_went_away_is_told_and_taken_there() {
    let s = start().await;
    s.svc.create_realm_invite(b"more", UtcMicros::from_unix_micros(UtcMicros::now().as_unix_micros() + DAY), 20).unwrap();
    let other = s.another_guild_server().await;
    let (id_link, old_link) = links(&s);
    let new_link = other.link();
    let s = Arc::new(s);
    let s2 = s.clone();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-gone-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut alice = make(&dir, "alice", &id_link);
        let mut bob = Client::create_account(&dir.join("bobby"), "pw", &id_link, "bobby", "test-password", Some("more")).unwrap().0;
        let gid = alice.create_guild(&old_link, "Home").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        alice.send(&gid, &general, "before the move").unwrap();
        bob.poll().unwrap();

        // Bob goes away. The administrator moves the guild, and the old server is shut down: bob has not heard, and nothing at the old address ever will.
        alice.move_guild(&gid, &new_link).unwrap();
        s2.stop_guild_server();
        std::thread::sleep(std::time::Duration::from_millis(300));

        // Bob comes back. The old server does not answer: he is told so at once (not an error that stops everything), and his identity server has a note from the administrator.
        assert!(bob.poll().is_err() || bob.guilds()[0].standing != Standing::Fine || bob.guild_server(&gid).unwrap() == new_link);
        assert!(poll_until(&mut bob, |c| c.guild_server(&gid).as_deref() == Some(new_link.as_str())), "he was taken to the guild's new home by the note");
        assert_eq!(bob.guilds()[0].standing, Standing::Fine);
        assert!(bob.take_notices().iter().any(|n| n.contains("moved to a new server")));
        // What he had read is as it was, and he and the administrator carry on there.
        assert!(bob.history(&gid, &general).iter().any(|m| m.text == "before the move"));
        bob.send(&gid, &general, "hello from the new place").unwrap();
        alice.poll().unwrap();
        assert!(alice.history(&gid, &general).iter().any(|m| m.text == "hello from the new place"));
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn when_a_guilds_server_goes_away_an_administrator_puts_it_up_on_a_standby_and_members_who_were_away_find_it() {
    let s = start().await;
    s.svc.create_realm_invite(b"more", UtcMicros::from_unix_micros(UtcMicros::now().as_unix_micros() + DAY), 20).unwrap();
    let standby = s.another_guild_server().await;
    let (id_link, old_link) = links(&s);
    let standby_link = standby.link();
    let s = Arc::new(s);
    let s2 = s.clone();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-standby-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut alice = make(&dir, "alice", &id_link);
        let mk = |n: &str| Client::create_account(&dir.join(n), "pw", &id_link, n, "test-password", Some("more")).unwrap().0;
        let (mut bob, mut carol) = (mk("bobby"), mk("carol"));
        let gid = alice.create_guild(&old_link, "Home").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        carol.join(&invite).unwrap();
        // Only administrators set the list, and it is in the log for every member to have.
        assert!(bob.set_guild_fallbacks(&gid, &[standby_link.clone()]).is_err());
        assert!(alice.set_guild_fallbacks(&gid, &["not a link".to_owned()]).is_err());
        alice.set_guild_fallbacks(&gid, &[standby_link.clone()]).unwrap();
        bob.poll().unwrap();
        carol.poll().unwrap();
        assert_eq!(bob.guild_fallbacks(&gid), [standby_link.clone()]);
        alice.send(&gid, &general, "while it lasted").unwrap();
        bob.poll().unwrap();

        // The server goes away for good. Everyone is told it is not answering, and nothing is put up yet (it is not known to be for good).
        s2.stop_guild_server();
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(poll_until(&mut alice, |c| matches!(c.guilds()[0].standing, Standing::Unreachable { .. })), "{:?}", alice.guilds()[0].standing);
        assert_eq!(alice.guild_server(&gid).unwrap(), old_link, "not at once");

        // A week on, with the network fine, the administrator's computer puts the guild up on the standby from its own copy of the log, and says so.
        alice.pretend_server_gone_for_test(&gid, 8);
        assert!(poll_until(&mut alice, |c| c.guild_server(&gid).as_deref() == Some(standby_link.as_str())), "put up on the standby");
        assert!(alice.take_notices().iter().any(|n| n.contains("put back up on a standby server")));
        assert_eq!(alice.guilds()[0].standing, Standing::Fine);
        // A member who was away comes back to a dead address: the administrator's note takes him there, and what he had read is still his.
        assert!(poll_until(&mut bob, |c| c.guild_server(&gid).as_deref() == Some(standby_link.as_str())), "bob found it by the note");
        assert!(bob.history(&gid, &general).iter().any(|m| m.text == "while it lasted"));
        // A message sent there reaches the others: the channels' keys were carried over and the numbering restarted without losing anything.
        bob.send(&gid, &general, "back together").unwrap();
        alice.poll().unwrap();
        assert!(alice.history(&gid, &general).iter().any(|m| m.text == "back together"), "{:?}", alice.history(&gid, &general).iter().map(|m| m.text.clone()).collect::<Vec<_>>());

        // Another member whose note was cleared (or who is not on the identity server the administrator could leave one at) still finds it from the standby list in the log.
        carol.forget_notes_for_test(&gid);
        carol.pretend_server_gone_for_test(&gid, 8);
        assert!(poll_until(&mut carol, |c| c.guild_server(&gid).as_deref() == Some(standby_link.as_str())), "carol found it from the list");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

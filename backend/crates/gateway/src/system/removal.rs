//! Owners handing things over before they leave, ending accounts, and the team's list of users, with real clients over real TLS.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owners_hand_over_before_they_leave_and_accounts_can_be_ended_by_their_person_or_by_the_team() {
    use frontend_client::Client;
    let s = start().await;
    s.svc.create_realm_invite(b"more", UtcMicros::from_unix_micros(UtcMicros::now().as_unix_micros() + DAY), 20).unwrap();
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-removal-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |n: &str, code: &str| Client::create_account(&dir.join(n), "pw", &id_link, n, "test-password", Some(code)).unwrap().0;
        // The first account on a server is its owner.
        let mut alice = mk("alice", "welcome-code");
        let (mut bob, mut carol, mut dave) = (mk("bobby", "more"), mk("carol", "more"), mk("dave", "more"));
        let gid = alice.create_guild(&guild_link, "Home").unwrap();
        let invite = alice.invite(&gid).unwrap();
        for c in [&mut bob, &mut carol, &mut dave] {
            c.join(&invite).unwrap();
        }
        let (bob_id, carol_id) = (bob.my_sender_id(), carol.my_sender_id());

        // A guild's owner cannot leave it, and cannot end their account, until they hand the guild over.
        assert!(alice.leave_guild(&gid).unwrap_err().to_string().contains("hand it over"));
        let refused = alice.delete_my_account("test-password").unwrap_err().to_string();
        assert!(refused.contains("you own Home"), "{refused}");
        assert_eq!(alice.guilds().len(), 1, "nothing was done");
        // Nobody else can hand it over for them, and a non-member cannot be the heir.
        assert!(bob.transfer_guild_ownership(&gid, &carol_id).is_err());
        alice.transfer_guild_ownership(&gid, &bob_id).unwrap();
        bob.poll().unwrap();
        alice.poll().unwrap();
        assert!(bob.admin(&gid).unwrap().members.iter().any(|m| m.is_me && m.is_owner), "the heir owns it now");
        // The new owner is held to the same rule.
        assert!(bob.leave_guild(&gid).is_err());

        // The one who owns the identity server cannot end their account either, until they hand that over.
        let refused = alice.delete_my_account("test-password").unwrap_err().to_string();
        assert!(refused.contains("you own the server your account is on"), "{refused}");

        // The team's list of users: who is registered, searched and paged.
        alice.refresh_team().unwrap();
        let team = alice.team().unwrap().clone();
        assert_eq!((team.users_total, team.users.len()), (4, 4));
        assert_eq!(team.users.iter().filter(|u| u.is_owner).map(|u| u.name.as_str()).collect::<Vec<_>>(), ["alice"]);
        alice.team_users("BOB", 0).unwrap();
        assert_eq!(alice.team().unwrap().users.iter().map(|u| u.name.clone()).collect::<Vec<_>>(), ["bobby"]);
        alice.team_users("%", 0).unwrap();
        assert!(alice.team().unwrap().users.is_empty(), "a percent sign is not a wildcard");
        alice.team_users("", 0).unwrap();
        // Someone with no part in running the server sees no list.
        carol.refresh_team().unwrap();
        assert!(carol.team().is_none());

        // The team ends an account; the person is out of the guild's keys and cannot come back as that name.
        alice.team_act("carol", "delete").unwrap();
        let after = alice.team().unwrap().users.iter().find(|u| u.name.starts_with("~deleted")).cloned();
        assert!(after.is_some_and(|u| u.status == "deleted"), "the account is deleted and its name is free");
        assert!(alice.team_act(&alice.my_sender_id(), "delete").is_err(), "not their own account this way, and never the owner's");

        // A person ends their own account with their password, and is out of every guild first.
        assert!(dave.delete_my_account("not the password").unwrap_err().to_string().contains("not your password"));
        assert_eq!(dave.guilds().len(), 1, "a wrong password leaves everything as it was");
        dave.delete_my_account("test-password").unwrap();
        assert!(dave.guilds().is_empty());
        alice.poll().unwrap();
        bob.poll().unwrap();
        assert_eq!(bob.admin(&gid).unwrap().members.iter().filter(|m| m.name == "dave").count(), 0, "dave left the guild before the account ended");
        alice.team_users("", 0).unwrap();
        assert_eq!(alice.team().unwrap().users.iter().filter(|u| u.status == "deleted").count(), 2);

        // The identity owner hands the server to bob, who now holds the same rule, and alice can end her account.
        alice.team_transfer_owner("bobby").unwrap();
        assert!(alice.team().is_none() || !alice.team().unwrap().owner, "she is no longer the owner");
        bob.refresh_team().unwrap();
        assert!(bob.team().unwrap().owner);
        assert!(bob.delete_my_account("test-password").unwrap_err().to_string().contains("you own"));
        alice.leave_guild(&gid).unwrap();
        alice.delete_my_account("test-password").unwrap();
        bob.team_users("", 0).unwrap();
        assert_eq!(bob.team().unwrap().users.iter().filter(|u| u.status == "deleted").count(), 3);
        // Only an owner can hand the server on.
        assert!(carol.team_transfer_owner("bobby").is_err());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

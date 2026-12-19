//! Pings to people through their realm.

use super::*;

#[test]
fn a_ping_gets_in_only_with_the_token_for_that_person_and_that_guild() {
    use cryptiom_core::GuildId;
    use cryptiom_pings::Parcel;
    let f = invite_only();
    f.svc.create_realm_invite(b"second", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 1).unwrap();
    let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let bob = register(&f, "bobby", Some(b"second"), None).unwrap();
    let (_, a) = alice.login(&f).unwrap();
    let (_, b) = bob.login(&f).unwrap();
    let (g1, g2) = (GuildId::from_bytes([1; 16]), GuildId::from_bytes([2; 16]));
    let token = f.svc.ping_token(&a.access, &g1).unwrap();
    assert_ne!(token, f.svc.ping_token(&a.access, &g2).unwrap(), "each guild has its own");
    assert_ne!(token, f.svc.ping_token(&b.access, &g1).unwrap(), "each person has their own");
    assert_eq!(token, f.svc.ping_token(&a.access, &g1).unwrap(), "the same every time, so nothing is stored");

    let parcel = |who: &Client, guild: GuildId, token: [u8; 32]| Parcel { subject: who.account.subject, token, ping: a_ping(guild, bob.account) };
    // The right token, in: the person's mailbox gains it and they are woken.
    let (woken, refused) = f.svc.ping_deliver(vec![parcel(&alice, g1, token)]);
    assert_eq!((woken, refused), (vec![alice.account], 0));
    // Alice's token for another guild, another person's token, a made-up one, and a ping about a guild the token is not for: all refused.
    let (woken, refused) = f.svc.ping_deliver(vec![
        parcel(&alice, g2, token),
        parcel(&alice, g1, f.svc.ping_token(&b.access, &g1).unwrap()),
        parcel(&alice, g1, [0; 32]),
        parcel(&bob, g1, token),
    ]);
    assert_eq!((woken.len(), refused), (0, 4));
    let mine = f.svc.pings_after(&a.access, 0, 50).unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!((mine[0].ping.guild, mine[0].ping.channel_seq), (g1, 5));
    assert!(f.svc.pings_after(&b.access, 0, 50).unwrap().is_empty(), "bob got nothing");
    assert_eq!(f.svc.pings_after(&a.access, mine[0].seq, 50).unwrap().len(), 0, "after the cursor there is nothing new");
    assert!(f.svc.pings_after(&Token([1; 32]), 0, 50).is_err(), "collecting needs a session");
    assert!(f.svc.ping_token(&Token([1; 32]), &g1).is_err(), "so does asking for a token");
}

#[test]
fn one_guild_cannot_flood_a_persons_mailbox() {
    use cryptiom_core::GuildId;
    use cryptiom_pings::Parcel;
    let f = invite_only();
    let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let (_, a) = alice.login(&f).unwrap();
    let g = GuildId::from_bytes([1; 16]);
    let token = f.svc.ping_token(&a.access, &g).unwrap();
    let parcels: Vec<Parcel> = (0..300).map(|_| Parcel { subject: alice.account.subject, token, ping: a_ping(g, alice.account) }).collect();
    let (_, refused) = f.svc.ping_deliver(parcels);
    assert!(refused >= 150, "only about a hundred and twenty a minute get through, not {}", 300 - refused);
    assert!(f.svc.pings_after(&a.access, 0, 200).unwrap().len() <= 125);
}

#[test]
fn an_online_ping_reaches_only_a_person_who_is_online_and_not_hiding() {
    use cryptiom_core::GuildId;
    use cryptiom_pings::{Parcel, Reason};
    let f = invite_only();
    let alice = register(&f, "alice", Some(b"welcome"), None).unwrap();
    let (_, a) = alice.login(&f).unwrap();
    let g = GuildId::from_bytes([1; 16]);
    let token = f.svc.ping_token(&a.access, &g).unwrap();
    let online_ping = || Parcel { subject: alice.account.subject, token, ping: cryptiom_pings::Ping { reason: Reason::Online, ..a_ping(g, alice.account) } };
    let count = || f.svc.pings_after(&a.access, 0, 200).unwrap().len();
    // Nobody has called in: it is not delivered (and that is not an error).
    assert_eq!(f.svc.ping_deliver(vec![online_ping()]), (vec![], 0));
    assert_eq!(count(), 0);
    // The device calls in; now it is.
    f.svc.pings_begin(&a.access, true).unwrap();
    assert_eq!(f.svc.ping_deliver(vec![online_ping()]).0, vec![alice.account]);
    assert_eq!(count(), 1);
    // Looking offline: not delivered, though a direct mention still would be.
    f.svc.pings_begin(&a.access, false).unwrap();
    assert!(f.svc.ping_deliver(vec![online_ping()]).0.is_empty());
    assert_eq!(f.svc.ping_deliver(vec![Parcel { ping: a_ping(g, alice.account), ..online_ping() }]).0, vec![alice.account], "a mention is not @online");
    assert_eq!(count(), 2);
}

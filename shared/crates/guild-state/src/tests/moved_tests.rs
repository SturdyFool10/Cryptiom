use super::*;

fn join_as_member(w: &mut World, owner: &User) -> User {
    let (inv, secret) = w.new_invite(owner, 0, false, vec![], 24);
    let member = user(&mut w.keys);
    w.join(&member, &inv, &secret).unwrap();
    member
}

#[test]
fn a_guild_moves_only_when_someone_who_administers_it_says_so_and_the_latest_word_stands() {
    let (mut w, owner) = World::new();
    let member = join_as_member(&mut w, &owner);
    assert!(w.state.moved_to().is_none());
    // An ordinary member cannot.
    assert!(w.submit(&member, EventBody::GuildMoved { to: "new.example:7443".into(), installation: [1; 32], renumbered: false }).is_err());
    // Someone holding Administrator can, though they are not the owner.
    let admin_role = role(5, Permissions::ADMINISTRATOR);
    w.ok(&owner, EventBody::RoleUpsert { role: admin_role.clone() });
    w.ok(&owner, EventBody::RoleAssign { target: member.acct, role_id: admin_role.id });
    w.ok(&member, EventBody::GuildMoved { to: "new.example:7443".into(), installation: [1; 32], renumbered: false });
    let at = w.state.head().seq;
    let m = w.state.moved_to().unwrap();
    assert_eq!((m.to.as_str(), m.installation, m.seq), ("new.example:7443", [1; 32], at));
    // It can move again, and the newest event is the one that counts.
    w.ok(&owner, EventBody::GuildMoved { to: "third.example:7443".into(), installation: [2; 32], renumbered: true });
    assert_eq!(w.state.moved_to().unwrap().installation, [2; 32]);
    assert!(w.state.moved_to().unwrap().renumbered, "a move can say the numbering restarts");
}

#[test]
fn the_move_event_survives_the_wire_and_a_replay_and_an_empty_or_huge_link_is_refused() {
    let (mut w, owner) = World::new();
    w.ok(&owner, EventBody::GuildMoved { to: "new.example:7443".into(), installation: [7; 32], renumbered: true });
    let last = w.log.last().unwrap().clone();
    assert_eq!(GuildEvent::decode(&last.encode()).unwrap(), last);
    // A replay from the start gives the same answer.
    let mut keys = MapKeys::default();
    keys.insert(owner.acct, owner.key.verifying_key());
    let mut again = GuildState::genesis(&w.log[0], &keys).unwrap();
    for ev in &w.log[1..] {
        again.apply(ev, &keys).unwrap();
    }
    assert_eq!(again.moved_to(), w.state.moved_to());
    // The wire refuses a link that is empty or far too long.
    for link in [String::new(), "x".repeat(5000)] {
        let ev = GuildEvent::new(&owner.key, owner.acct, Some(w.state.head()), t(99), EventBody::GuildMoved { to: link, installation: [7; 32], renumbered: false });
        assert!(GuildEvent::decode(&ev.encode()).is_err());
    }
}

#[test]
fn standby_servers_are_listed_by_an_administrator_and_the_latest_list_stands_and_at_most_four() {
    let (mut w, owner) = World::new();
    let member = join_as_member(&mut w, &owner);
    assert!(w.state.fallbacks().is_empty());
    assert!(w.submit(&member, EventBody::GuildFallbacks { links: vec!["a".into()] }).is_err(), "a member cannot");
    w.ok(&owner, EventBody::GuildFallbacks { links: vec!["cryptiom://one".into(), "cryptiom://two".into()] });
    assert_eq!(w.state.fallbacks(), ["cryptiom://one", "cryptiom://two"]);
    w.ok(&owner, EventBody::GuildFallbacks { links: vec![] });
    assert!(w.state.fallbacks().is_empty(), "an empty list takes them away");
    // On the wire: four at most, none empty, none huge.
    for links in [vec!["x".to_owned(); 5], vec![String::new()], vec!["y".repeat(5000)]] {
        let ev = GuildEvent::new(&owner.key, owner.acct, Some(w.state.head()), t(90), EventBody::GuildFallbacks { links });
        assert!(GuildEvent::decode(&ev.encode()).is_err());
    }
    let ok = GuildEvent::new(&owner.key, owner.acct, Some(w.state.head()), t(91), EventBody::GuildFallbacks { links: vec!["cryptiom://a".into(); 4] });
    assert_eq!(GuildEvent::decode(&ok.encode()).unwrap(), ok);
}

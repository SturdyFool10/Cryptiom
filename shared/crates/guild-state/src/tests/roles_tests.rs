//! Roles, timeouts, nicknames.

use super::*;

#[test]
fn guild_with_roles_channels_and_a_full_log_replay() {
    let (mut w, owner) = World::new();
    let admin_role = role(100, Permissions::ADMINISTRATOR);
    let mod_role = role(50, Permissions::KICK | Permissions::BAN | Permissions::CREATE_INVITE | Permissions::MANAGE_MESSAGES);
    w.ok(&owner, EventBody::RoleUpsert { role: admin_role.clone() });
    w.ok(&owner, EventBody::RoleUpsert { role: mod_role.clone() });
    let ch = Channel {
        id: ChannelId::new_v7(),
        meta: b"general".to_vec(),
        kind: ChannelKind::Text,
        overwrites: vec![],
        history: HistoryPolicy::Shareable,
        slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None, expire_secs: 0,
    };
    w.ok(&owner, EventBody::ChannelUpsert { channel: ch.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![mod_role.id], 1000);
    let alice = user(&mut w.keys);
    w.join(&alice, &inv, &secret).unwrap();
    assert!(w.state.member_roles(&alice.acct).unwrap().contains(&mod_role.id), "invite granted its role");
    w.ok(&owner, EventBody::SettingsUpdate { meta: b"renamed".to_vec() });
    w.ok(&alice, EventBody::Leave);
    w.ok(&owner, EventBody::ShardCommit { channel_id: ch.id, shard_id: 0, shard_epoch: 1, tree_hash: [5; 32], ces_commit: Some([6; 32]), root_key: Some([7; 32]) });
    w.ok(&owner, EventBody::InviteRevoke { invite_id: inv.invite_id });
    w.ok(&owner, EventBody::RoleDelete { role_id: mod_role.id });
    w.ok(&owner, EventBody::ChannelDelete { channel_id: ch.id });

    // Every event survives the wire, and a fresh verifier reaches the identical state.
    let decoded: Vec<GuildEvent> = w.log.iter().map(|e| GuildEvent::decode(&e.encode()).unwrap()).collect();
    assert_eq!(decoded, w.log);
    let replay = GuildState::from_log(&decoded, &w.keys).unwrap();
    assert_eq!(replay.head(), w.state.head());
    assert_eq!(replay.meta(), b"renamed");
    assert_eq!(replay.admissions().len(), 1, "only alice was admitted; the owner created the guild");
}

#[test]
fn role_hierarchy_blocks_escalation() {
    let (mut w, owner) = World::new();
    let admin_r = role(100, Permissions::ADMINISTRATOR);
    let mod_r = role(50, Permissions::KICK | Permissions::BAN | Permissions::MANAGE_ROLES | Permissions::CREATE_INVITE | Permissions::MANAGE_MESSAGES);
    let low_r = role(10, Permissions::MANAGE_MESSAGES);
    for r in [&admin_r, &mod_r, &low_r] {
        w.ok(&owner, EventBody::RoleUpsert { role: r.clone() });
    }
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (admin, moder, alice) = (user(&mut w.keys), user(&mut w.keys), user(&mut w.keys));
    for u in [&admin, &moder, &alice] {
        w.join(u, &inv, &secret).unwrap();
    }
    w.ok(&owner, EventBody::RoleAssign { target: admin.acct, role_id: admin_r.id });
    w.ok(&owner, EventBody::RoleAssign { target: moder.acct, role_id: mod_r.id });
    w.ok(&moder, EventBody::RoleAssign { target: alice.acct, role_id: low_r.id });

    // A moderator cannot hand out the admin role, nor a role with permissions they lack (a role at their own rank is theirs to give: it puts someone level with them).
    assert!(matches!(w.submit(&moder, EventBody::RoleAssign { target: alice.acct, role_id: admin_r.id }), Err(GuildError::Hierarchy(_))));
    assert!(matches!(w.submit(&moder, EventBody::RoleUpsert { role: role(50, Permissions::empty()) }), Err(GuildError::Hierarchy(_))));
    assert!(matches!(w.submit(&moder, EventBody::RoleUpsert { role: role(49, Permissions::MANAGE_CHANNELS) }), Err(GuildError::CannotGrant)));
    assert_eq!(w.submit(&moder, EventBody::RoleUpsert { role: admin_r.clone() }), Err(GuildError::CannotGrant), "cannot hand out ADMINISTRATOR");
    // Hierarchy on its own: a higher role whose permissions the moderator does hold.
    let senior = role(60, Permissions::KICK);
    w.ok(&owner, EventBody::RoleUpsert { role: senior.clone() });
    assert!(matches!(w.submit(&moder, EventBody::RoleUpsert { role: senior.clone() }), Err(GuildError::Hierarchy(_))), "cannot edit a higher role");
    assert!(matches!(w.submit(&moder, EventBody::RoleDelete { role_id: senior.id }), Err(GuildError::Hierarchy(_))));
    assert!(matches!(w.submit(&moder, EventBody::RoleUnassign { target: admin.acct, role_id: admin_r.id }), Err(GuildError::Hierarchy(_))), "cannot strip a higher role");
    assert!(matches!(w.submit(&moder, EventBody::RoleDelete { role_id: admin_r.id }), Err(GuildError::Hierarchy(_))));
    w.ok(&moder, EventBody::RoleUpsert { role: role(49, Permissions::KICK) });

    // Kick/ban follow rank: down is fine, up and sideways are not, the owner is untouchable.
    assert!(matches!(w.submit(&moder, EventBody::Remove { target: admin.acct }), Err(GuildError::Hierarchy(_))));
    assert_eq!(w.submit(&moder, EventBody::Ban { target: owner.acct }), Err(GuildError::OwnerRestricted));
    assert_eq!(w.submit(&admin, EventBody::Remove { target: owner.acct }), Err(GuildError::OwnerRestricted));
    w.ok(&admin, EventBody::Remove { target: moder.acct });
    assert!(!w.state.is_member(&moder.acct));
    // A plain member can do nothing administrative.
    assert!(matches!(w.submit(&alice, EventBody::Ban { target: admin.acct }), Err(GuildError::MissingPermission(_))));
    assert!(matches!(w.submit(&alice, EventBody::ChannelDelete { channel_id: ChannelId::new_v7() }), Err(GuildError::MissingPermission(_))));
}

#[test]
fn a_default_role_is_given_to_everyone_who_is_admitted_and_flags_survive_the_wire() {
    let (mut w, owner) = World::new();
    let mut member = role(1, Permissions::VIEW_CHANNEL);
    member.flags = Role::DEFAULT;
    w.ok(&owner, EventBody::RoleUpsert { role: member.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 100);
    let joiner = user(&mut w.keys);
    w.join(&joiner, &inv, &secret).unwrap();
    assert!(w.state.member_roles(&joiner.acct).unwrap().contains(&member.id), "the newcomer holds the default role at once");

    // It travels with the role, and a role without flags encodes as it always did.
    let ev = w.event(&owner, EventBody::RoleUpsert { role: member.clone() });
    assert_eq!(GuildEvent::decode(&ev.encode()).unwrap().body, EventBody::RoleUpsert { role: member.clone() });
    assert!(role(1, Permissions::empty()).to_value().get(4).is_none(), "no flags, no field");

    // @everyone cannot be the default role, and unknown flags are refused.
    let mut every = w.state.everyone_role().unwrap().clone();
    every.flags = Role::DEFAULT;
    assert!(w.submit(&owner, EventBody::RoleUpsert { role: every }).is_err());
    let mut odd = role(2, Permissions::empty());
    odd.flags = 0x80;
    assert!(w.submit(&owner, EventBody::RoleUpsert { role: odd }).is_err());
}

#[test]
fn a_timeout_takes_rights_away_until_it_runs_out_and_cannot_be_used_on_the_powerful() {
    let (mut w, owner) = World::new();
    let channel = ChannelId::from_bytes([7; 16]);
    w.ok(&owner, EventBody::ChannelUpsert { channel: Channel { id: channel, meta: vec![], kind: ChannelKind::Text, overwrites: vec![], history: HistoryPolicy::FromJoin, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None, expire_secs: 0 } });
    let mods = role(10, Permissions::MODERATE_MEMBERS | Permissions::VIEW_CHANNEL);
    w.ok(&owner, EventBody::RoleUpsert { role: mods.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 10_000);
    let (moderator, victim, boss) = (user(&mut w.keys), user(&mut w.keys), user(&mut w.keys));
    for u in [&moderator, &victim, &boss] {
        w.join(u, &inv, &secret).unwrap();
    }
    w.ok(&owner, EventBody::RoleAssign { target: moderator.acct, role_id: mods.id });
    let admin = role(20, Permissions::ADMINISTRATOR);
    w.ok(&owner, EventBody::RoleUpsert { role: admin.clone() });
    w.ok(&owner, EventBody::RoleAssign { target: boss.acct, role_id: admin.id });

    let quiet = Permissions::SEND_ENCRYPTED | Permissions::ADD_REACTIONS | Permissions::SPEAK;
    assert!(w.state.permissions_in(&victim.acct, &channel).contains(Permissions::SEND_ENCRYPTED));
    let until = t(w.clock + 5);
    let timeout = |target: &User| EventBody::TimedGrant { target: target.acct, until, allow: Permissions::empty(), deny: quiet, add_roles: vec![], remove_roles: vec![] };

    // Someone without the right cannot, a moderator cannot reach an administrator or the owner, and cannot reach upward.
    assert!(w.submit(&victim, timeout(&moderator)).is_err(), "no MODERATE_MEMBERS");
    assert!(w.submit(&moderator, timeout(&boss)).is_err());
    assert!(w.submit(&moderator, timeout(&owner)).is_err());

    w.ok(&moderator, timeout(&victim));
    // (These tests live in 1970, so the state is looked at as of their own moment, not the wall clock's.)
    let seen = w.state.as_of(t(w.clock)).permissions_in(&victim.acct, &channel);
    assert!(!seen.intersects(quiet), "sending, reacting and speaking are held back");
    assert!(seen.contains(Permissions::VIEW_CHANNEL), "reading is not");
    assert!(w.state.as_of(t(w.clock)).timed_out_until(&victim.acct).is_some());

    // It ends by itself: judged by the clock, not by another event.
    let later = w.state.as_of(t(w.clock + 6));
    assert!(later.permissions_in(&victim.acct, &channel).contains(Permissions::SEND_ENCRYPTED));
    assert!(later.timed_out_until(&victim.acct).is_none());

    // Clearing it by hand, and the rule that it must end soon but not never.
    w.ok(&moderator, EventBody::TimedClear { target: victim.acct });
    assert!(w.state.as_of(t(w.clock)).permissions_in(&victim.acct, &channel).contains(Permissions::SEND_ENCRYPTED));
    let too_far = EventBody::TimedGrant { target: victim.acct, until: t(w.clock + 24 * 29), allow: Permissions::empty(), deny: quiet, add_roles: vec![], remove_roles: vec![] };
    assert!(w.submit(&moderator, too_far).is_err());
    let past = EventBody::TimedGrant { target: victim.acct, until: t(w.clock), allow: Permissions::empty(), deny: quiet, add_roles: vec![], remove_roles: vec![] };
    assert!(w.submit(&moderator, past).is_err());
}

#[test]
fn a_temporary_role_is_held_only_for_its_time_and_only_by_someone_who_may_give_it() {
    let (mut w, owner) = World::new();
    let vip = role(5, Permissions::MENTION_EVERYONE);
    let helper_role = role(10, Permissions::MANAGE_ROLES | Permissions::MENTION_EVERYONE);
    w.ok(&owner, EventBody::RoleUpsert { role: vip.clone() });
    w.ok(&owner, EventBody::RoleUpsert { role: helper_role.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 10_000);
    let (helper, guest) = (user(&mut w.keys), user(&mut w.keys));
    w.join(&helper, &inv, &secret).unwrap();
    w.join(&guest, &inv, &secret).unwrap();
    w.ok(&owner, EventBody::RoleAssign { target: helper.acct, role_id: helper_role.id });

    let until = t(w.clock + 3);
    w.ok(&helper, EventBody::TimedGrant { target: guest.acct, until, allow: Permissions::empty(), deny: Permissions::empty(), add_roles: vec![vip.id], remove_roles: vec![] });
    assert!(w.state.as_of(t(w.clock)).base_permissions(&guest.acct).contains(Permissions::MENTION_EVERYONE));
    assert!(!w.state.member_roles(&guest.acct).unwrap().contains(&vip.id), "the role is not really theirs");
    assert!(w.state.as_of(t(w.clock)).effective_roles(&guest.acct).unwrap().contains(&vip.id));
    let later = w.state.as_of(t(w.clock + 4));
    assert!(!later.base_permissions(&guest.acct).contains(Permissions::MENTION_EVERYONE));

    // A role above the helper's own cannot be handed out, nor can a right the helper does not hold.
    let big = role(50, Permissions::empty());
    w.ok(&owner, EventBody::RoleUpsert { role: big.clone() });
    let grant = |add: Vec<[u8; 16]>, allow| EventBody::TimedGrant { target: guest.acct, until, allow, deny: Permissions::empty(), add_roles: add, remove_roles: vec![] };
    assert!(w.submit(&helper, grant(vec![big.id], Permissions::empty())).is_err());
    assert!(w.submit(&helper, grant(vec![], Permissions::BAN)).is_err());
}

#[test]
fn nicknames_follow_the_rules_of_who_may_change_whose() {
    let (mut w, owner) = World::new();
    let naming = role(10, Permissions::MANAGE_NICKNAMES);
    w.ok(&owner, EventBody::RoleUpsert { role: naming.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (clerk, a, b) = (user(&mut w.keys), user(&mut w.keys), user(&mut w.keys));
    for u in [&clerk, &a, &b] {
        w.join(u, &inv, &secret).unwrap();
    }
    w.ok(&owner, EventBody::RoleAssign { target: clerk.acct, role_id: naming.id });
    let set = |target: &User, name: &str| EventBody::NicknameSet { target: target.acct, nickname: name.to_owned() };

    // Anyone may rename themselves (a default right); nobody else's without MANAGE_NICKNAMES.
    w.ok(&a, set(&a, "Ace"));
    assert_eq!(w.state.nickname(&a.acct), Some("Ace"));
    assert!(w.submit(&a, set(&b, "Nope")).is_err());
    w.ok(&clerk, set(&b, "Bee"));
    assert_eq!(w.state.nickname(&b.acct), Some("Bee"));

    // The clerk cannot reach the owner, or someone who ranks the same or higher.
    assert!(w.submit(&clerk, set(&owner, "Boss")).is_err());
    w.ok(&owner, set(&clerk, "Clerk"));
    assert!(w.submit(&b, set(&clerk, "x")).is_err());

    // Shape: short, no control characters, no spaces at the ends; empty clears.
    assert!(w.submit(&a, set(&a, &"x".repeat(33))).is_err());
    assert!(w.submit(&a, set(&a, "tab\there")).is_err());
    assert!(w.submit(&a, set(&a, " padded")).is_err());
    w.ok(&a, set(&a, ""));
    assert_eq!(w.state.nickname(&a.acct), None);

    // Without the right to change their own, someone is stuck with what they have (a timeout-style deny).
    let mute = role(5, Permissions::empty());
    w.ok(&owner, EventBody::RoleUpsert { role: mute.clone() });
    let mut everyone = w.state.everyone_role().unwrap().clone();
    everyone.permissions -= Permissions::CHANGE_NICKNAME;
    w.ok(&owner, EventBody::RoleUpsert { role: everyone });
    assert!(w.submit(&a, set(&a, "Again")).is_err());

    // Leaving takes the nickname with it.
    w.ok(&b, EventBody::Leave);
    assert_eq!(w.state.nickname(&b.acct), None);
}

#[test]
fn roles_follow_who_is_at_or_below_the_author_and_a_role_that_grants_nothing_can_go_on_anyone() {
    let (mut w, owner) = World::new();
    let manage = Permissions::MANAGE_ROLES | Permissions::MANAGE_MESSAGES;
    let senior_r = role(80, manage);
    let mod_r = role(50, manage);
    let peer_r = role(50, Permissions::MANAGE_MESSAGES);
    let helper_r = role(10, Permissions::MANAGE_MESSAGES);
    let tag_r = role(5, Permissions::empty());
    let crown_r = role(70, Permissions::empty());
    for r in [&senior_r, &mod_r, &peer_r, &helper_r, &tag_r, &crown_r] {
        w.ok(&owner, EventBody::RoleUpsert { role: r.clone() });
    }
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (senior, moder, peer, alice) = (user(&mut w.keys), user(&mut w.keys), user(&mut w.keys), user(&mut w.keys));
    for u in [&senior, &moder, &peer, &alice] {
        w.join(u, &inv, &secret).unwrap();
    }
    w.ok(&owner, EventBody::RoleAssign { target: senior.acct, role_id: senior_r.id });
    w.ok(&owner, EventBody::RoleAssign { target: moder.acct, role_id: mod_r.id });
    w.ok(&owner, EventBody::RoleAssign { target: peer.acct, role_id: peer_r.id });
    let hierarchy = |r: Result<(), GuildError>| matches!(r, Err(GuildError::Hierarchy(_)));

    // Adding a role that grants something: to someone at or below the author, never to someone above them or to the owner.
    w.ok(&moder, EventBody::RoleAssign { target: alice.acct, role_id: helper_r.id });
    w.ok(&moder, EventBody::RoleAssign { target: peer.acct, role_id: helper_r.id });
    assert!(hierarchy(w.submit(&moder, EventBody::RoleAssign { target: senior.acct, role_id: helper_r.id })));
    assert_eq!(w.submit(&moder, EventBody::RoleAssign { target: owner.acct, role_id: helper_r.id }), Err(GuildError::OwnerRestricted));
    // A role at the author's own rank is theirs to give (it puts someone level), one above is not, and neither is one with permissions they lack.
    w.ok(&moder, EventBody::RoleAssign { target: alice.acct, role_id: mod_r.id });
    w.ok(&moder, EventBody::RoleUnassign { target: alice.acct, role_id: mod_r.id });
    assert!(hierarchy(w.submit(&moder, EventBody::RoleAssign { target: alice.acct, role_id: senior_r.id })));
    // A pure role (no permissions) can go on anyone, above the author or the owner included...
    w.ok(&moder, EventBody::RoleAssign { target: senior.acct, role_id: tag_r.id });
    w.ok(&moder, EventBody::RoleAssign { target: owner.acct, role_id: tag_r.id });
    // ...but not one that ranks above the author, even on the author: a pure role cannot be used to climb and then be made into more.
    assert!(hierarchy(w.submit(&moder, EventBody::RoleAssign { target: moder.acct, role_id: crown_r.id })));
    assert!(hierarchy(w.submit(&moder, EventBody::RoleAssign { target: alice.acct, role_id: crown_r.id })));
    assert!(hierarchy(w.submit(&moder, EventBody::RoleUpsert { role: Role { permissions: Permissions::MANAGE_MESSAGES, ..crown_r.clone() } })), "and a role above the author cannot be edited to carry anything");
    // Taking a role away: anything, from someone at or below the author; not from someone above them or the owner.
    w.ok(&moder, EventBody::RoleUnassign { target: peer.acct, role_id: helper_r.id });
    w.ok(&moder, EventBody::RoleUnassign { target: peer.acct, role_id: peer_r.id });
    assert!(hierarchy(w.submit(&moder, EventBody::RoleUnassign { target: senior.acct, role_id: tag_r.id })));
    assert!(hierarchy(w.submit(&moder, EventBody::RoleUnassign { target: senior.acct, role_id: senior_r.id })));
    assert_eq!(w.submit(&moder, EventBody::RoleUnassign { target: owner.acct, role_id: tag_r.id }), Err(GuildError::OwnerRestricted));
    // A person may change their own roles within what they may give.
    w.ok(&moder, EventBody::RoleAssign { target: moder.acct, role_id: helper_r.id });
    w.ok(&moder, EventBody::RoleUnassign { target: moder.acct, role_id: helper_r.id });
    // The senior may change the moderator, who ranks below them.
    w.ok(&senior, EventBody::RoleAssign { target: moder.acct, role_id: helper_r.id });
}

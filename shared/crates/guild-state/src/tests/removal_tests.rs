//! Bans, leaving, ownership and key rotation.

use super::*;

#[test]
fn bans_stick_and_leaving_works() {
    let (mut w, owner) = World::new();
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (a, b) = (user(&mut w.keys), user(&mut w.keys));
    w.join(&a, &inv, &secret).unwrap();
    w.join(&b, &inv, &secret).unwrap();
    w.ok(&owner, EventBody::Ban { target: a.acct });
    assert!(w.state.is_banned(&a.acct) && !w.state.is_member(&a.acct));
    assert_eq!(w.join(&a, &inv, &secret), Err(GuildError::Banned), "cannot rejoin");
    assert_eq!(w.submit(&a, EventBody::Leave), Err(GuildError::NotMember), "removed members have no voice");
    w.ok(&b, EventBody::Leave);
    assert!(!w.state.is_member(&b.acct));
    w.ok(&owner, EventBody::Unban { target: a.acct });
    w.join(&a, &inv, &secret).unwrap();
    assert_eq!(w.submit(&owner, EventBody::Leave), Err(GuildError::OwnerRestricted));
}

#[test]
fn ownership_transfer() {
    let (mut w, owner) = World::new();
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let heir = user(&mut w.keys);
    w.join(&heir, &inv, &secret).unwrap();
    assert_eq!(w.submit(&heir, EventBody::OwnershipTransfer { new_owner: heir.acct }), Err(GuildError::OwnerRestricted));
    let stranger = user(&mut w.keys);
    assert_eq!(w.submit(&owner, EventBody::OwnershipTransfer { new_owner: stranger.acct }), Err(GuildError::TargetNotMember));
    w.ok(&owner, EventBody::OwnershipTransfer { new_owner: heir.acct });
    assert_eq!(w.state.owner(), &heir.acct);
    assert_eq!(w.state.rank(&heir.acct), u64::MAX);
    assert!(w.state.base_permissions(&owner.acct).contains(Permissions::DEFAULT_EVERYONE));
    assert!(!w.state.base_permissions(&owner.acct).contains(Permissions::BAN), "the old owner is an ordinary member now");
}

#[test]
fn forged_and_stale_events_are_rejected_and_leave_state_untouched() {
    let (mut w, owner) = World::new();
    let before = w.state.head();
    let mallory = user(&mut w.keys);

    // Not a member.
    assert_eq!(w.submit(&mallory, EventBody::SettingsUpdate { meta: vec![] }), Err(GuildError::NotMember));
    // Right author, wrong key (signature does not match the claimed device).
    let mut forged = w.event(&owner, EventBody::SettingsUpdate { meta: b"x".to_vec() });
    forged.sig[3] ^= 1;
    assert_eq!(w.state.apply(&forged, &w.keys), Err(GuildError::InvalidSignature));
    // Mallory signs as the owner with her own key: the key lookup is by (account, device).
    let impostor = GuildEvent::new(&mallory.key, owner.acct, Some(w.state.head()), t(5), EventBody::SettingsUpdate { meta: b"x".to_vec() });
    assert_eq!(w.state.apply(&impostor, &w.keys), Err(GuildError::UnknownDevice));
    // Stale position and wrong prev_hash.
    let ok = w.event(&owner, EventBody::SettingsUpdate { meta: b"a".to_vec() });
    let mut wrong_prev = ok.clone();
    wrong_prev.prev_hash = [9; 32];
    assert_eq!(w.state.apply(&wrong_prev, &w.keys), Err(GuildError::BadPrevHash));
    w.state.apply(&ok, &w.keys).unwrap();
    assert_eq!(w.state.apply(&ok, &w.keys), Err(GuildError::BadSeq { expected: 2 }), "replay");
    assert_eq!(GuildError::BadSeq { expected: 2 }.code(), cryptiom_core::ErrorCode::StateConflict);
    // guild_create in the middle of a log, and as a second genesis.
    let gc = EventBody::GuildCreate { guild_id: GuildId::new_v7(), meta: vec![], min_suite: SuiteId::V1, everyone_permissions: 0 };
    assert!(matches!(w.submit(&owner, gc), Err(GuildError::Conflict(_))));
    assert_ne!(w.state.head(), before);

    // A tampered event in a replayed log is detected by any verifier.
    let mut log = w.log.clone();
    log.push(w.event(&owner, EventBody::SettingsUpdate { meta: b"z".to_vec() }));
    log[1].client_sent_at = t(99);
    assert!(GuildState::from_log(&log, &w.keys).is_err());
}

#[test]
fn rejected_events_do_not_change_state() {
    let (mut w, owner) = World::new();
    let (inv, secret) = w.new_invite(&owner, 1, false, vec![], 1000);
    let a = user(&mut w.keys);
    w.join(&a, &inv, &secret).unwrap();
    let (head, members) = (w.state.head(), w.state.members().count());
    let b = user(&mut w.keys);
    assert!(w.join(&b, &inv, &secret).is_err());
    assert_eq!((w.state.head(), w.state.members().count()), (head, members));
}

#[test]
fn a_removal_that_claims_a_rotation_is_refused_unless_the_remover_really_rotated() {
    let (mut w, owner) = World::new();
    let mod_role = role(50, Permissions::KICK | Permissions::BAN | Permissions::CREATE_INVITE);
    w.ok(&owner, EventBody::RoleUpsert { role: mod_role.clone() });
    let mk = |id: ChannelId, name: &[u8]| Channel { id, meta: name.to_vec(), kind: ChannelKind::Text, overwrites: vec![], history: HistoryPolicy::FromJoin, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None, expire_secs: 0 };
    let (a, b) = (ChannelId::new_v7(), ChannelId::new_v7());
    w.ok(&owner, EventBody::ChannelUpsert { channel: mk(a, b"a") });
    w.ok(&owner, EventBody::ChannelUpsert { channel: mk(b, b"b") });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![mod_role.id], 1000);
    let moderator = user(&mut w.keys);
    w.join(&moderator, &inv, &secret).unwrap();
    let (inv2, secret2) = w.new_invite(&owner, 0, false, vec![], 1000);
    let victim = user(&mut w.keys);
    w.join(&victim, &inv2, &secret2).unwrap();
    let commit = |channel_id: ChannelId, epoch: u64| EventBody::ShardCommit { channel_id, shard_id: 0, shard_epoch: epoch, tree_hash: [epoch as u8; 32], ces_commit: None, root_key: None };

    // No channel has a key schedule yet: nothing to rotate, an empty proof is fine.
    let mut plain = w.state.clone();
    let ev = w.event(&moderator, EventBody::RemoveRotated { target: victim.acct, rotations: vec![] });
    plain.apply(&ev, &w.keys).expect("no key schedules, nothing to prove");

    // Two channels with keys at epoch 1, committed by the moderator.
    w.ok(&moderator, commit(a, 1));
    w.ok(&moderator, commit(b, 1));
    let bad = |w: &mut World, rotations: Vec<(ChannelId, u64)>, who: &User| {
        let mut s = w.state.clone();
        let ev = w.event(who, EventBody::RemoveRotated { target: victim.acct, rotations });
        s.apply(&ev, &w.keys)
    };
    assert!(bad(&mut w, vec![], &moderator).is_err(), "omitting every channel");
    assert!(bad(&mut w, vec![(a, 1)], &moderator).is_err(), "omitting one channel the target can view");
    assert!(bad(&mut w, vec![(a, 1), (b, 0)], &moderator).is_err(), "a stale epoch");
    assert!(bad(&mut w, vec![(a, 1), (b, 2)], &moderator).is_err(), "an epoch that was never committed");
    assert!(bad(&mut w, vec![(a, 1), (b, 1), (ChannelId::new_v7(), 1)], &moderator).is_err(), "an invented channel");
    // The owner did not commit those epochs: only the remover's own rotation counts.
    assert!(bad(&mut w, vec![(a, 1), (b, 1)], &owner).is_err(), "rotation committed by someone else");

    // A rotation after the commit by someone else invalidates the proof (the keys moved without the remover).
    w.ok(&owner, commit(a, 2));
    assert!(bad(&mut w, vec![(a, 1), (b, 1)], &moderator).is_err());
    w.ok(&moderator, commit(a, 3));
    let ok = |w: &mut World, rotations: Vec<(ChannelId, u64)>| {
        let ev = w.event(&moderator, EventBody::RemoveRotated { target: victim.acct, rotations });
        w.state.apply(&ev, &w.keys)
    };
    ok(&mut w, vec![(a, 3), (b, 1)]).expect("a complete, current, own rotation is accepted");
    assert!(!w.state.is_member(&victim.acct));

    // Rotated bans follow the same rule, and the event survives the wire.
    let (inv3, secret3) = w.new_invite(&owner, 0, false, vec![], 1000);
    let other = user(&mut w.keys);
    w.join(&other, &inv3, &secret3).unwrap();
    let ev = w.event(&moderator, EventBody::BanRotated { target: other.acct, rotations: vec![(a, 3)] });
    assert!(w.state.clone().apply(&ev, &w.keys).is_err(), "b is missing");
    let ev = w.event(&moderator, EventBody::BanRotated { target: other.acct, rotations: vec![(a, 3), (b, 1)] });
    assert_eq!(GuildEvent::decode(&ev.encode()).unwrap(), ev);
    w.state.apply(&ev, &w.keys).unwrap();
    assert!(w.state.is_banned(&other.acct));

    // Rank and permission rules still apply on top.
    let (inv4, secret4) = w.new_invite(&owner, 0, false, vec![], 1000);
    let plain_user = user(&mut w.keys);
    w.join(&plain_user, &inv4, &secret4).unwrap();
    let ev = w.event(&plain_user, EventBody::RemoveRotated { target: moderator.acct, rotations: vec![(a, 3), (b, 1)] });
    assert!(w.state.clone().apply(&ev, &w.keys).is_err(), "no KICK permission");
}

#[test]
fn a_bare_removal_or_ban_cannot_bypass_the_rotation_proof_once_keys_exist() {
    let (mut w, owner) = World::new();
    let ch = Channel { id: ChannelId::new_v7(), meta: vec![], kind: ChannelKind::Text, overwrites: vec![], history: HistoryPolicy::FromJoin, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None, expire_secs: 0 };
    w.ok(&owner, EventBody::ChannelUpsert { channel: ch.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (a, b) = (user(&mut w.keys), user(&mut w.keys));
    w.join(&a, &inv, &secret).unwrap();
    w.join(&b, &inv, &secret).unwrap();
    // No keys yet: the bare forms still work (nothing to rotate).
    w.ok(&owner, EventBody::Remove { target: a.acct });
    assert!(!w.state.is_member(&a.acct));
    // Once the channel has a key schedule, they are refused for anyone who can view it.
    w.ok(&owner, EventBody::ShardCommit { channel_id: ch.id, shard_id: 0, shard_epoch: 1, tree_hash: [1; 32], ces_commit: None, root_key: None });
    assert!(matches!(w.submit(&owner, EventBody::Remove { target: b.acct }), Err(GuildError::Conflict(m)) if m.contains("rotated")));
    assert!(matches!(w.submit(&owner, EventBody::Ban { target: b.acct }), Err(GuildError::Conflict(_))));
    // Banning someone who already left is not access being cut, so it is still allowed.
    w.ok(&owner, EventBody::Ban { target: a.acct });
    // The rotated form is the way.
    w.ok(&owner, EventBody::RemoveRotated { target: b.acct, rotations: vec![(ch.id, 1)] });
    assert!(!w.state.is_member(&b.acct));
}

//! Channels, categories and permission overwrites.

use super::*;

#[test]
fn permission_overwrites_apply_in_the_documented_order() {
    let (mut w, owner) = World::new();
    let vip = role(10, Permissions::empty());
    w.ok(&owner, EventBody::RoleUpsert { role: vip.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (member, vip_member) = (user(&mut w.keys), user(&mut w.keys));
    w.join(&member, &inv, &secret).unwrap();
    w.join(&vip_member, &inv, &secret).unwrap();
    w.ok(&owner, EventBody::RoleAssign { target: vip_member.acct, role_id: vip.id });
    let ch = Channel {
        id: ChannelId::new_v7(),
        meta: vec![],
        kind: ChannelKind::Text,
        overwrites: vec![
            Overwrite { target: OverwriteTarget::Everyone, allow: Permissions::empty(), deny: Permissions::VIEW_CHANNEL | Permissions::SEND_ENCRYPTED },
            Overwrite { target: OverwriteTarget::Role(vip.id), allow: Permissions::VIEW_CHANNEL, deny: Permissions::empty() },
            Overwrite { target: OverwriteTarget::Member(vip_member.acct), allow: Permissions::empty(), deny: Permissions::ADD_REACTIONS },
        ],
        history: HistoryPolicy::FromJoin,
        slow_mode_secs: 30, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None, expire_secs: 0,
    };
    w.ok(&owner, EventBody::ChannelUpsert { channel: ch.clone() });
    let s = &w.state;
    let (pm, pv) = (s.permissions_in(&member.acct, &ch.id), s.permissions_in(&vip_member.acct, &ch.id));
    assert!(!pm.contains(Permissions::VIEW_CHANNEL), "@everyone deny applies");
    assert!(pv.contains(Permissions::VIEW_CHANNEL), "role allow beats @everyone deny");
    assert!(!pv.contains(Permissions::SEND_ENCRYPTED), "still denied by @everyone");
    assert!(!pv.contains(Permissions::ADD_REACTIONS), "member deny applies last");
    assert!(pm.contains(Permissions::ADD_REACTIONS));
    assert_eq!(s.permissions_in(&owner.acct, &ch.id), Permissions::all(), "owner ignores overwrites");
    // Without a VIEW grant, a member cannot commit a shard for the channel.
    assert!(matches!(w.submit(&member, EventBody::ShardCommit { channel_id: ch.id, shard_id: 0, shard_epoch: 1, tree_hash: [0; 32], ces_commit: None, root_key: None }), Err(GuildError::MissingPermission(_))));
    w.ok(&vip_member, EventBody::ShardCommit { channel_id: ch.id, shard_id: 0, shard_epoch: 2, tree_hash: [1; 32], ces_commit: None, root_key: None });
    assert!(matches!(w.submit(&vip_member, EventBody::ShardCommit { channel_id: ch.id, shard_id: 0, shard_epoch: 1, tree_hash: [2; 32], ces_commit: None, root_key: None }), Err(GuildError::Conflict(_))));
}

#[test]
fn overwrites_cannot_grant_what_the_author_lacks() {
    let (mut w, owner) = World::new();
    let chm = role(10, Permissions::MANAGE_CHANNELS);
    w.ok(&owner, EventBody::RoleUpsert { role: chm.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let m = user(&mut w.keys);
    w.join(&m, &inv, &secret).unwrap();
    w.ok(&owner, EventBody::RoleAssign { target: m.acct, role_id: chm.id });
    let ch = |allow| Channel {
        id: ChannelId::new_v7(),
        meta: vec![],
        kind: ChannelKind::Text,
        overwrites: vec![Overwrite { target: OverwriteTarget::Everyone, allow, deny: Permissions::empty() }],
        history: HistoryPolicy::FromJoin,
        slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None, expire_secs: 0,
    };
    assert_eq!(w.submit(&m, EventBody::ChannelUpsert { channel: ch(Permissions::BAN) }), Err(GuildError::CannotGrant));
    w.ok(&m, EventBody::ChannelUpsert { channel: ch(Permissions::VIEW_CHANNEL) });
}

#[test]
fn min_suite_cannot_be_lowered_or_repeated_and_unknown_bits_are_refused() {
    let (mut w, owner) = World::new();
    assert!(matches!(w.submit(&owner, EventBody::MinSuiteRaise { suite: SuiteId::V1 }), Err(GuildError::Conflict(_))));
    // Unknown permission bits in a role are rejected at decode time, not guessed at.
    assert!(Permissions::from_wire(1 << 60).is_none());
    let bad_role = role(1, Permissions::empty()).to_value();
    let cryptiom_wire::Value::Map(mut e) = bad_role else { panic!("a role is a map") };
    for (k, v) in e.iter_mut() {
        if *k == cryptiom_wire::Value::Uint(2) {
            *v = cryptiom_wire::Value::Uint(1 << 60);
        }
    }
    assert!(Role::from_value(&cryptiom_wire::Value::Map(e)).is_err());
}

#[test]
fn every_voice_and_stage_channel_gets_an_attached_text_channel_that_follows_it() {
    let (mut w, owner) = World::new();
    let mut voice = chan(ChannelKind::Voice);
    voice.user_limit = 8;
    voice.slow_mode_secs = 5;
    w.ok(&owner, EventBody::ChannelUpsert { channel: voice.clone() });

    // The companion exists, is a text channel, and has a derived id every client agrees on.
    let companion = w.state.channel(&companion_id(&voice.id)).expect("created automatically").clone();
    assert_eq!((companion.kind, companion.attached_to, companion.user_limit, companion.slow_mode_secs), (ChannelKind::Text, Some(voice.id), 0, 5));
    assert_eq!(companion_id(&voice.id), companion_id(&voice.id));
    assert_ne!(companion_id(&voice.id), voice.id);
    assert!(ChannelKind::Text.carries_messages() && !ChannelKind::Voice.carries_messages());

    // Stage channels get one too.
    let stage = chan(ChannelKind::Stage);
    w.ok(&owner, EventBody::ChannelUpsert { channel: stage.clone() });
    assert_eq!(w.state.channel(&companion_id(&stage.id)).unwrap().attached_to, Some(stage.id));

    // Editing the voice channel edits the chat: same audience, history, slow mode.
    let mut edited = voice.clone();
    edited.overwrites = vec![Overwrite { target: OverwriteTarget::Everyone, allow: Permissions::empty(), deny: Permissions::VIEW_CHANNEL }];
    edited.history = HistoryPolicy::FromJoin;
    edited.slow_mode_secs = 30;
    w.ok(&owner, EventBody::ChannelUpsert { channel: edited.clone() });
    let companion = w.state.channel(&companion_id(&voice.id)).unwrap().clone();
    assert_eq!((companion.overwrites.clone(), companion.history, companion.slow_mode_secs), (edited.overwrites, HistoryPolicy::FromJoin, 30));

    // Clients cannot forge, edit, or delete a companion directly; deleting the voice channel removes both.
    let forged = Channel { attached_to: Some(voice.id), ..chan(ChannelKind::Text) };
    assert!(matches!(w.submit(&owner, EventBody::ChannelUpsert { channel: forged }), Err(GuildError::Conflict(_))));
    let mut hijack = companion.clone();
    hijack.meta = b"mine".to_vec();
    assert!(matches!(w.submit(&owner, EventBody::ChannelUpsert { channel: hijack }), Err(GuildError::Conflict(_))));
    assert!(matches!(w.submit(&owner, EventBody::ChannelDelete { channel_id: companion_id(&voice.id) }), Err(GuildError::Conflict(_))));
    w.ok(&owner, EventBody::ChannelDelete { channel_id: voice.id });
    assert!(w.state.channel(&voice.id).is_none() && w.state.channel(&companion_id(&voice.id)).is_none());
    assert!(w.state.channel(&stage.id).is_some() && w.state.channel(&companion_id(&stage.id)).is_some(), "other channels are untouched");
}

#[test]
fn the_companion_is_visible_to_exactly_the_people_who_can_see_the_voice_channel() {
    let (mut w, owner) = World::new();
    let vip = role(10, Permissions::empty());
    w.ok(&owner, EventBody::RoleUpsert { role: vip.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (member, vip_member) = (user(&mut w.keys), user(&mut w.keys));
    w.join(&member, &inv, &secret).unwrap();
    w.join(&vip_member, &inv, &secret).unwrap();
    w.ok(&owner, EventBody::RoleAssign { target: vip_member.acct, role_id: vip.id });
    let mut voice = chan(ChannelKind::Voice);
    voice.overwrites = vec![
        Overwrite { target: OverwriteTarget::Everyone, allow: Permissions::empty(), deny: Permissions::VIEW_CHANNEL | Permissions::CONNECT_VOICE },
        Overwrite { target: OverwriteTarget::Role(vip.id), allow: Permissions::VIEW_CHANNEL | Permissions::CONNECT_VOICE, deny: Permissions::empty() },
    ];
    w.ok(&owner, EventBody::ChannelUpsert { channel: voice.clone() });
    let text = companion_id(&voice.id);
    for who in [&member, &vip_member, &owner] {
        let a = w.state.permissions_in(&who.acct, &voice.id).contains(Permissions::VIEW_CHANNEL);
        let b = w.state.permissions_in(&who.acct, &text).contains(Permissions::VIEW_CHANNEL);
        assert_eq!(a, b, "the chat's audience equals the call's");
    }
    assert!(!w.state.permissions_in(&member.acct, &text).contains(Permissions::VIEW_CHANNEL));
    assert!(w.state.permissions_in(&vip_member.acct, &text).contains(Permissions::SEND_ENCRYPTED));
}

#[test]
fn categories_group_channels_and_pass_their_permissions_down() {
    let (mut w, owner) = World::new();
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let m = user(&mut w.keys);
    w.join(&m, &inv, &secret).unwrap();
    let mut cat = chan(ChannelKind::Category);
    cat.overwrites = vec![Overwrite { target: OverwriteTarget::Everyone, allow: Permissions::empty(), deny: Permissions::VIEW_CHANNEL }];
    w.ok(&owner, EventBody::ChannelUpsert { channel: cat.clone() });
    let (mut text, mut voice, mut forum, mut news) = (chan(ChannelKind::Text), chan(ChannelKind::Voice), chan(ChannelKind::Forum), chan(ChannelKind::Announcement));
    for c in [&mut text, &mut voice, &mut forum, &mut news] {
        c.parent = Some(cat.id);
        w.ok(&owner, EventBody::ChannelUpsert { channel: c.clone() });
    }
    // The category's deny reaches every kind of child, and the voice companion.
    for id in [text.id, voice.id, forum.id, news.id, companion_id(&voice.id)] {
        assert!(!w.state.permissions_in(&m.acct, &id).contains(Permissions::VIEW_CHANNEL), "hidden by the category");
        assert_eq!(w.state.channel(&id).unwrap().parent, Some(cat.id));
    }
    // Seeing is the category's to decide: a channel cannot re-allow it.
    let mut open = text.clone();
    open.overwrites = vec![Overwrite { target: OverwriteTarget::Everyone, allow: Permissions::VIEW_CHANNEL, deny: Permissions::empty() }];
    w.ok(&owner, EventBody::ChannelUpsert { channel: open });
    assert!(!w.state.permissions_in(&m.acct, &text.id).contains(Permissions::VIEW_CHANNEL), "the category's deny holds");
    // Everything else is the channel's own: a category's deny of another permission does not reach it, and its own allow does.
    let mut quiet = voice.clone();
    quiet.overwrites = vec![Overwrite { target: OverwriteTarget::Everyone, allow: Permissions::empty(), deny: Permissions::SPEAK }];
    w.ok(&owner, EventBody::ChannelUpsert { channel: quiet });
    assert!(!w.state.permissions_in(&m.acct, &voice.id).contains(Permissions::SPEAK));
    assert!(w.state.permissions_in(&m.acct, &forum.id).contains(Permissions::SPEAK), "a sibling's own overwrites are its own");

    // Deleting the category un-categorises its children instead of deleting them.
    w.ok(&owner, EventBody::ChannelDelete { channel_id: cat.id });
    for id in [text.id, voice.id, companion_id(&voice.id), forum.id, news.id] {
        assert_eq!(w.state.channel(&id).unwrap().parent, None);
    }
    assert!(w.state.permissions_in(&m.acct, &forum.id).contains(Permissions::VIEW_CHANNEL), "the inherited deny is gone with its category");
}

#[test]
fn channel_structure_rules() {
    let (mut w, owner) = World::new();
    let (cat, text) = (chan(ChannelKind::Category), chan(ChannelKind::Text));
    w.ok(&owner, EventBody::ChannelUpsert { channel: cat.clone() });
    w.ok(&owner, EventBody::ChannelUpsert { channel: text.clone() });
    let up = |c: Channel| EventBody::ChannelUpsert { channel: c };
    // Parents must exist and be categories; categories do not nest.
    assert!(matches!(w.submit(&owner, up(Channel { parent: Some(ChannelId::new_v7()), ..chan(ChannelKind::Text) })), Err(GuildError::NotFound(_))));
    assert!(matches!(w.submit(&owner, up(Channel { parent: Some(text.id), ..chan(ChannelKind::Text) })), Err(GuildError::Conflict(_))), "a text channel is not a category");
    assert!(matches!(w.submit(&owner, up(Channel { parent: Some(cat.id), ..chan(ChannelKind::Category) })), Err(GuildError::Conflict(_))));
    // A channel's kind is fixed, and only voice/stage channels have a user limit.
    assert!(matches!(w.submit(&owner, up(Channel { id: text.id, ..chan(ChannelKind::Voice) })), Err(GuildError::Conflict(_))));
    assert!(matches!(w.submit(&owner, up(Channel { user_limit: 5, ..chan(ChannelKind::Text) })), Err(GuildError::Conflict(_))));
    assert!(matches!(w.submit(&owner, up(Channel { nsfw: true, ..chan(ChannelKind::Category) })), Err(GuildError::Conflict(_))));
    w.ok(&owner, up(Channel { user_limit: 99, position: 3, nsfw: true, ..chan(ChannelKind::Stage) }));
    w.ok(&owner, up(Channel { nsfw: true, position: 7, parent: Some(cat.id), ..chan(ChannelKind::Forum) }));

    // Everything, including the new fields and a companion, survives the wire and a full replay.
    let decoded: Vec<GuildEvent> = w.log.iter().map(|e| GuildEvent::decode(&e.encode()).unwrap()).collect();
    assert_eq!(decoded, w.log);
    let replay = GuildState::from_log(&decoded, &w.keys).unwrap();
    assert_eq!(replay.head(), w.state.head());
    assert_eq!(replay.channels().count(), w.state.channels().count());
    assert!(replay.channels().any(|c| c.attached_to.is_some()));
}

#[test]
fn a_category_can_grant_channel_management_inside_itself_and_nowhere_else() {
    let (mut w, owner) = World::new();
    let helper = role(10, Permissions::empty());
    w.ok(&owner, EventBody::RoleUpsert { role: helper.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let m = user(&mut w.keys);
    w.join(&m, &inv, &secret).unwrap();
    w.ok(&owner, EventBody::RoleAssign { target: m.acct, role_id: helper.id });
    let mut cat = chan(ChannelKind::Category);
    cat.overwrites = vec![Overwrite { target: OverwriteTarget::Role(helper.id), allow: Permissions::MANAGE_CHANNELS, deny: Permissions::empty() }];
    let other = chan(ChannelKind::Category);
    w.ok(&owner, EventBody::ChannelUpsert { channel: cat.clone() });
    w.ok(&owner, EventBody::ChannelUpsert { channel: other.clone() });
    assert!(w.state.permissions_in(&m.acct, &cat.id).contains(Permissions::MANAGE_CHANNELS));
    assert!(!w.state.permissions_in(&m.acct, &other.id).contains(Permissions::MANAGE_CHANNELS));

    // Inside the category they may make channels, but not outside it, and not another category's, and not categories.
    let inside = make(&mut w, &m, ChannelKind::Text, Some(cat.id), 0);
    let voice = make(&mut w, &m, ChannelKind::Voice, Some(cat.id), 1);
    for forbidden in [Channel { parent: None, ..chan(ChannelKind::Text) }, Channel { parent: Some(other.id), ..chan(ChannelKind::Text) }, chan(ChannelKind::Category)] {
        assert!(matches!(w.submit(&m, EventBody::ChannelUpsert { channel: forbidden }), Err(GuildError::MissingPermission(_))));
    }
    // They may delete what is inside it, but not the category's neighbours.
    w.ok(&m, EventBody::ChannelDelete { channel_id: voice.id });
    assert!(matches!(w.submit(&m, EventBody::ChannelDelete { channel_id: other.id }), Err(GuildError::MissingPermission(_))));
    // And they cannot pull a channel out of the category, or push one in from outside it.
    let outside = make(&mut w, &owner, ChannelKind::Text, None, 5);
    assert!(matches!(w.submit(&m, EventBody::ChannelsMove { moves: vec![ChannelMove { channel_id: inside.id, parent: None, position: 0 }] }), Err(GuildError::MissingPermission(_))));
    assert!(matches!(w.submit(&m, EventBody::ChannelsMove { moves: vec![ChannelMove { channel_id: outside.id, parent: Some(cat.id), position: 0 }] }), Err(GuildError::MissingPermission(_))));
    w.ok(&m, EventBody::ChannelsMove { moves: vec![ChannelMove { channel_id: inside.id, parent: Some(cat.id), position: 7 }] });
}

#[test]
fn moving_channels_is_all_or_nothing_and_keeps_voice_companions_with_their_channel() {
    let (mut w, owner) = World::new();
    let (a, b) = (make(&mut w, &owner, ChannelKind::Category, None, 0), make(&mut w, &owner, ChannelKind::Category, None, 1));
    let text = make(&mut w, &owner, ChannelKind::Text, Some(a.id), 0);
    let voice = make(&mut w, &owner, ChannelKind::Voice, Some(a.id), 1);
    // One bad entry (a category inside a category) and nothing at all moves.
    let bad = EventBody::ChannelsMove { moves: vec![ChannelMove { channel_id: text.id, parent: Some(b.id), position: 0 }, ChannelMove { channel_id: a.id, parent: Some(b.id), position: 0 }] };
    assert!(matches!(w.submit(&owner, bad), Err(GuildError::Conflict(_))));
    assert_eq!(w.state.channel(&text.id).unwrap().parent, Some(a.id));
    // A real move: the voice channel goes under the other category, taking its text companion; the categories swap places.
    w.ok(&owner, EventBody::ChannelsMove { moves: vec![ChannelMove { channel_id: voice.id, parent: Some(b.id), position: 0 }, ChannelMove { channel_id: a.id, parent: None, position: 1 }, ChannelMove { channel_id: b.id, parent: None, position: 0 }] });
    let comp = w.state.channel(&companion_id(&voice.id)).unwrap();
    assert_eq!((comp.parent, comp.position), (Some(b.id), 0), "the companion followed");
    assert_eq!(w.state.channel(&voice.id).unwrap().parent, Some(b.id));
    assert_eq!((w.state.channel(&a.id).unwrap().position, w.state.channel(&b.id).unwrap().position), (1, 0));
    // Not allowed: the companion on its own, an unknown channel, the same channel twice, nothing at all, or without the permission.
    for moves in [
        vec![ChannelMove { channel_id: companion_id(&voice.id), parent: None, position: 0 }],
        vec![ChannelMove { channel_id: ChannelId::new_v7(), parent: None, position: 0 }],
        vec![ChannelMove { channel_id: text.id, parent: None, position: 0 }, ChannelMove { channel_id: text.id, parent: None, position: 1 }],
        vec![],
    ] {
        assert!(w.submit(&owner, EventBody::ChannelsMove { moves }).is_err());
    }
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let nobody = user(&mut w.keys);
    w.join(&nobody, &inv, &secret).unwrap();
    assert!(matches!(w.submit(&nobody, EventBody::ChannelsMove { moves: vec![ChannelMove { channel_id: text.id, parent: None, position: 0 }] }), Err(GuildError::MissingPermission(_))));
    // The event survives the wire.
    let round = EventBody::ChannelsMove { moves: vec![ChannelMove { channel_id: text.id, parent: Some(a.id), position: 3 }, ChannelMove { channel_id: b.id, parent: None, position: 0 }] };
    let ev = w.event(&owner, round.clone());
    assert_eq!(GuildEvent::decode(&ev.encode()).unwrap().body, round);
}

#[test]
fn a_channels_messages_may_be_set_to_expire_after_a_minute_up_to_six_months_and_a_voice_channels_chat_follows() {
    use cryptiom_wire::Value;
    use cryptiom_constants::shared::guild_state::channel::{EXPIRE_LIMIT_SECS, EXPIRE_MIN_SECS};
    let (mut w, owner) = World::new();
    let mut text = chan(ChannelKind::Text);
    for bad in [1, EXPIRE_MIN_SECS - 1, EXPIRE_LIMIT_SECS, u32::MAX] {
        text.expire_secs = bad;
        assert!(matches!(w.submit(&owner, EventBody::ChannelUpsert { channel: text.clone() }), Err(GuildError::Conflict(_))), "{bad} seconds");
    }
    for good in [EXPIRE_MIN_SECS, 3600, EXPIRE_LIMIT_SECS - 1] {
        text.expire_secs = good;
        w.ok(&owner, EventBody::ChannelUpsert { channel: text.clone() });
        assert_eq!(w.state.channel(&text.id).unwrap().expire_secs, good);
    }
    // A category has no messages; a voice channel's attached chat has the voice channel's setting.
    let mut category = chan(ChannelKind::Category);
    category.expire_secs = 120;
    assert!(matches!(w.submit(&owner, EventBody::ChannelUpsert { channel: category }), Err(GuildError::Conflict(_))));
    let mut voice = chan(ChannelKind::Voice);
    voice.expire_secs = 600;
    w.ok(&owner, EventBody::ChannelUpsert { channel: voice.clone() });
    assert_eq!(w.state.channel(&companion_id(&voice.id)).unwrap().expire_secs, 600);
    // Never is left out of the bytes, so a channel without it is the same event as before, and what is there reads back.
    let never = chan(ChannelKind::Text);
    let mut set = never.clone();
    set.expire_secs = 90;
    assert_eq!(Channel::from_value(&never.to_value()).unwrap(), never);
    assert_eq!(Channel::from_value(&set.to_value()).unwrap(), set);
    assert!(matches!(never.to_value(), Value::Map(m) if m.iter().all(|(k, _)| !matches!(k, Value::Uint(12)))));
    // A zero written out is a second way to say never: refused.
    let mut zero = match set.to_value() {
        Value::Map(m) => m,
        _ => panic!("a map"),
    };
    zero.retain(|(k, _)| !matches!(k, Value::Uint(12)));
    zero.push((Value::Uint(12), Value::Uint(0)));
    assert!(Channel::from_value(&Value::Map(zero)).is_err());
}

//! Webhooks, events, emoji and moves.

use super::*;

#[test]
fn public_personas_are_member_authored_guild_state_and_disappear_when_members_leave() {
    let (mut w, owner) = World::new();
    let persona = b"public persona bytes".to_vec();
    let event = w.event(&owner, EventBody::PersonaUpdate { meta: persona.clone() });
    let encoded = event.encode();
    let decoded = GuildEvent::decode(&encoded).unwrap();
    assert_eq!(decoded.body, EventBody::PersonaUpdate { meta: persona.clone() });
    w.state.apply(&decoded, &w.keys).unwrap();
    w.log.push(decoded);
    assert_eq!(w.state.persona(&owner.acct), Some(persona.as_slice()));

    w.ok(&owner, EventBody::PersonaUpdate { meta: vec![] });
    assert_eq!(w.state.persona(&owner.acct), None);
}

#[test]
fn webhooks_need_the_permission_a_text_channel_and_can_be_revoked() {
    let (mut w, owner) = World::new();
    let text = chan(ChannelKind::Text);
    let voice = chan(ChannelKind::Voice);
    w.ok(&owner, EventBody::ChannelUpsert { channel: text.clone() });
    w.ok(&owner, EventBody::ChannelUpsert { channel: voice.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 100);
    let alice = user(&mut w.keys);
    w.join(&alice, &inv, &secret).unwrap();

    let h = hook(text.id, "builds");
    assert!(w.submit(&alice, EventBody::WebhookCreate { webhook: h.clone() }).is_err(), "an ordinary member cannot make one");
    w.ok(&owner, EventBody::WebhookCreate { webhook: h.clone() });
    assert!(w.submit(&owner, EventBody::WebhookCreate { webhook: h.clone() }).is_err(), "ids are unique");
    assert!(w.submit(&owner, EventBody::WebhookCreate { webhook: hook(voice.id, "x") }).is_err(), "not into a voice channel");
    assert!(w.submit(&owner, EventBody::WebhookCreate { webhook: hook(ChannelId::new_v7(), "x") }).is_err(), "not into a channel that is not there");
    assert!(w.submit(&owner, EventBody::WebhookRevoke { webhook_id: [1; 16] }).is_err());

    assert!(w.submit(&alice, EventBody::WebhookRevoke { webhook_id: h.id }).is_err(), "a member cannot revoke someone else's");
    assert!(!w.state.webhook(&h.id).unwrap().revoked);
    w.ok(&owner, EventBody::WebhookRevoke { webhook_id: h.id });
    assert!(w.state.webhook(&h.id).unwrap().revoked);

    // Deleting a channel revokes its webhooks, and the whole thing survives the wire and a replay.
    let h2 = hook(text.id, "alerts");
    w.ok(&owner, EventBody::WebhookCreate { webhook: h2.clone() });
    w.ok(&owner, EventBody::ChannelDelete { channel_id: text.id });
    assert!(w.state.webhook(&h2.id).unwrap().revoked);
    let decoded: Vec<GuildEvent> = w.log.iter().map(|e| GuildEvent::decode(&e.encode()).unwrap()).collect();
    assert_eq!(GuildState::from_log(&decoded, &w.keys).unwrap().head(), w.state.head());
}

#[test]
fn a_webhook_name_must_be_present_and_short() {
    let (mut w, owner) = World::new();
    let text = chan(ChannelKind::Text);
    w.ok(&owner, EventBody::ChannelUpsert { channel: text.clone() });
    for bad in ["".to_string(), "x".repeat(81)] {
        let ev = w.event(&owner, EventBody::WebhookCreate { webhook: hook(text.id, &bad) });
        assert!(GuildEvent::decode(&ev.encode()).is_err(), "a bad name does not decode");
    }
}

#[test]
fn events_are_planned_changed_and_answered_by_the_right_people() {
    let (mut w, owner) = World::new();
    let planner = role(10, Permissions::CREATE_EVENTS);
    w.ok(&owner, EventBody::RoleUpsert { role: planner.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (maker, guest) = (user(&mut w.keys), user(&mut w.keys));
    for u in [&maker, &guest] {
        w.join(u, &inv, &secret).unwrap();
    }
    w.ok(&owner, EventBody::RoleAssign { target: maker.acct, role_id: planner.id });
    let game = ScheduledEvent { id: [7; 16], title: "Game night".into(), description: "Bring snacks".into(), starts_at: t(100), ends_at: t(103), channel: None };

    // Only someone allowed to create events can plan one; the shape is checked.
    assert!(w.submit(&guest, EventBody::EventUpsert { event: game.clone() }).is_err());
    let mut untitled = game.clone();
    untitled.title = "  ".into();
    assert!(w.submit(&maker, EventBody::EventUpsert { event: untitled }).is_err());
    let mut backwards = game.clone();
    backwards.ends_at = t(99);
    assert!(w.submit(&maker, EventBody::EventUpsert { event: backwards }).is_err());
    w.ok(&maker, EventBody::EventUpsert { event: game.clone() });
    assert_eq!(w.state.events().len(), 1);

    // Anyone may say they are interested, and change their mind; leaving takes it back.
    w.ok(&guest, EventBody::EventInterest { event_id: game.id, interested: true });
    assert_eq!(w.state.event_interest(&game.id).count(), 1);
    assert!(w.submit(&guest, EventBody::EventInterest { event_id: [9; 16], interested: true }).is_err());

    // The maker changes it; the guest cannot, and cannot delete it; the owner (who manages events) can.
    let mut moved = game.clone();
    moved.starts_at = t(120);
    moved.ends_at = t(0);
    w.ok(&maker, EventBody::EventUpsert { event: moved.clone() });
    assert_eq!(w.state.events()[0].0.starts_at, t(120));
    assert!(w.submit(&guest, EventBody::EventUpsert { event: game.clone() }).is_err());
    assert!(w.submit(&guest, EventBody::EventDelete { event_id: game.id }).is_err());
    w.ok(&guest, EventBody::EventInterest { event_id: game.id, interested: false });
    w.ok(&owner, EventBody::EventDelete { event_id: game.id });
    assert!(w.state.events().is_empty());
}

#[test]
fn custom_emoji_and_sounds_have_no_count_limit_and_follow_who_may_add_and_remove() {
    let (mut w, owner) = World::new();
    let artist = role(10, Permissions::CREATE_EXPRESSIONS);
    w.ok(&owner, EventBody::RoleUpsert { role: artist.clone() });
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (maker, guest) = (user(&mut w.keys), user(&mut w.keys));
    for u in [&maker, &guest] {
        w.join(u, &inv, &secret).unwrap();
    }
    w.ok(&owner, EventBody::RoleAssign { target: maker.acct, role_id: artist.id });
    let emoji = |n: u8, name: &str| Expression { id: [n; 16], kind: ExpressionKind::Emoji, name: name.into(), media_type: "image/gif".into(), hash: [n; 32], size: 10 };

    assert!(w.submit(&guest, EventBody::ExpressionUpsert { expression: emoji(1, "party") }).is_err(), "guests may not add");
    // Names and file types are checked.
    for bad in ["x", "has space", "dash-ed", &"a".repeat(33)] {
        assert!(w.submit(&maker, EventBody::ExpressionUpsert { expression: emoji(2, bad) }).is_err(), "{bad}");
    }
    let mut wrong = emoji(2, "fine");
    wrong.media_type = "audio/mpeg".into();
    assert!(w.submit(&maker, EventBody::ExpressionUpsert { expression: wrong }).is_err(), "a sound is not an emoji");
    w.ok(&maker, EventBody::ExpressionUpsert { expression: emoji(1, "party") });
    // Names are unique within a kind, ignoring case; an emoji and a sound may share one.
    assert!(w.submit(&maker, EventBody::ExpressionUpsert { expression: emoji(2, "PARTY") }).is_err());
    let sound = Expression { id: [3; 16], kind: ExpressionKind::Sound, name: "party".into(), media_type: "audio/ogg".into(), hash: [3; 32], size: 99 };
    w.ok(&maker, EventBody::ExpressionUpsert { expression: sound });

    // As many as anyone likes.
    for n in 10..=200u8 {
        w.ok(&maker, EventBody::ExpressionUpsert { expression: emoji(n, &format!("emoji_{n}")) });
    }
    assert_eq!(w.state.expressions().len(), 193);
    assert!(w.state.expression_by_hash(&[7; 32]).is_some() || w.state.expression_by_hash(&[10; 32]).is_some());

    // The maker may change or remove their own; the guest may not touch it; someone who manages expressions may.
    let mut renamed = emoji(1, "party_time");
    renamed.size = 11;
    w.ok(&maker, EventBody::ExpressionUpsert { expression: renamed });
    assert!(w.submit(&guest, EventBody::ExpressionDelete { expression_id: [1; 16] }).is_err());
    w.ok(&maker, EventBody::ExpressionDelete { expression_id: [1; 16] });
    w.ok(&owner, EventBody::ExpressionDelete { expression_id: [3; 16] });
    assert_eq!(w.state.expressions().len(), 191);
    assert!(w.submit(&owner, EventBody::ExpressionDelete { expression_id: [3; 16] }).is_err());
}

#[test]
fn a_member_who_moves_keeps_everything_and_nobody_can_fake_it() {
    let (mut w, owner) = World::new();
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (old, thief) = (user(&mut w.keys), user(&mut w.keys));
    for u in [&old, &thief] {
        w.join(u, &inv, &secret).unwrap();
    }
    let badge = role(3, Permissions::empty());
    w.ok(&owner, EventBody::RoleUpsert { role: badge.clone() });
    w.ok(&owner, EventBody::RoleAssign { target: old.acct, role_id: badge.id });
    w.ok(&old, EventBody::NicknameSet { target: old.acct, nickname: "Olly".into() });

    let ark = SigningKey::generate().unwrap();
    let genesis = AccountKeyLog::create(&ark, t(0)).genesis_hash();
    w.ok(&old, EventBody::ArkPin { genesis });
    assert!(w.submit(&old, EventBody::ArkPin { genesis: [9; 32] }).is_err(), "pinned once");

    w.ok(&owner, EventBody::NameKey { epoch: 1, wraps: vec![wrap_for(&owner, 1), wrap_for(&old, 2)] });
    w.ok(&old, EventBody::NameKey { epoch: 1, wraps: vec![wrap_for(&thief, 3)] });

    let fresh = user(&mut w.keys);
    let (_, proof) = moved_log(&ark, fresh.acct);

    // Someone else cannot use that proof, a stranger's log is not the pinned one, and an unpinned member cannot be moved.
    let other = user(&mut w.keys);
    assert!(w.submit(&other, EventBody::AccountMove { from: old.acct, log: proof.clone() }).is_err());
    let (_, wrong) = moved_log(&SigningKey::generate().unwrap(), fresh.acct);
    assert!(w.submit(&fresh, EventBody::AccountMove { from: old.acct, log: wrong }).is_err());
    assert!(w.submit(&fresh, EventBody::AccountMove { from: thief.acct, log: proof.clone() }).is_err());

    w.ok(&fresh, EventBody::AccountMove { from: old.acct, log: proof });
    assert!(!w.state.is_member(&old.acct));
    assert!(w.state.is_member(&fresh.acct));
    assert_eq!(w.state.nickname(&fresh.acct), Some("Olly"));
    assert!(w.state.member_roles(&fresh.acct).unwrap().contains(&badge.id));
    assert_eq!(w.state.resolve(&old.acct), fresh.acct, "old mentions still point at the person");
    assert!(w.state.pin(&fresh.acct).is_some());
    // The new account acts as the member from now on.
    w.ok(&fresh, EventBody::NicknameSet { target: fresh.acct, nickname: "Ollie".into() });
}

#[test]
fn the_owner_can_move_and_stays_the_owner() {
    let (mut w, owner) = World::new();
    let ark = SigningKey::generate().unwrap();
    w.ok(&owner, EventBody::ArkPin { genesis: AccountKeyLog::create(&ark, t(0)).genesis_hash() });
    let fresh = user(&mut w.keys);
    let (_, proof) = moved_log(&ark, fresh.acct);
    w.ok(&fresh, EventBody::AccountMove { from: owner.acct, log: proof });
    assert_eq!(*w.state.owner(), fresh.acct);
}

use super::*;
use shared_core::{ChannelId, DeviceId, Head, IssuerId, MessageId, SubjectId};
use crypto_suite::SuiteId;
use crypto_suite::sign::SigningKey;
use guild_state::{Channel, ChannelKind, EventBody, GuildEvent, HistoryPolicy, MapKeys};
use messaging::{Mentions, SecurityMode};

fn now() -> UtcMicros {
    UtcMicros::from_unix_micros(1_700_000_000_000_000)
}

struct World {
    state: GuildState,
    channel: ChannelId,
    owner: AccountRef,
    alice: AccountRef,
    bob: AccountRef,
    carol: AccountRef,
    outsider: AccountRef,
    mods: [u8; 16],
}

/// A guild with an owner and three members; bob holds the Moderators role; one account is not in it.
fn world() -> World {
    let mut keys = MapKeys::default();
    let person = |keys: &mut MapKeys| {
        let (a, k) = (AccountRef::new(IssuerId::random(), SubjectId::random()), SigningKey::generate().unwrap());
        keys.insert(a, k.verifying_key());
        (a, k)
    };
    let ((owner, ok), (alice, ak), (bob, bk), (carol, ck), (outsider, _)) = (person(&mut keys), person(&mut keys), person(&mut keys), person(&mut keys), person(&mut keys));
    let genesis = GuildEvent::new(&ok, owner, None, now(), EventBody::GuildCreate { guild_id: GuildId::new_v7(), meta: vec![], min_suite: SuiteId::V1, everyone_permissions: Permissions::DEFAULT_EVERYONE.bits() });
    let mut state = GuildState::genesis(&genesis, &keys).unwrap();
    let channel = ChannelId::new_v7();
    let ev = GuildEvent::new(&ok, owner, Some(state.head()), now(), EventBody::ChannelUpsert { channel: Channel { id: channel, meta: vec![], kind: ChannelKind::Text, overwrites: vec![], history: HistoryPolicy::Shareable, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None, expire_secs: 0 } });
    state.apply(&ev, &keys).unwrap();
    let mods = [7u8; 16];
    let ev = GuildEvent::new(&ok, owner, Some(state.head()), now(), EventBody::RoleUpsert { role: guild_state::Role { id: mods, meta: vec![], permissions: Permissions::DEFAULT_EVERYONE, position: 1, flags: 0 } });
    state.apply(&ev, &keys).unwrap();
    for (who, key) in [(alice, &ak), (bob, &bk), (carol, &ck)] {
        let (inv, secret) = shared_invites::Invite::create(&ok, shared_invites::NewInvite { guild_id: state.guild_id(), issuer: owner, roles: vec![], max_uses: 0, expires_at: UtcMicros::from_unix_micros(now().as_unix_micros() + 1_000_000_000), requires_approval: false, server_installation: shared_core::InstallationId::from_installation_key(b"s"), address: "h:1".into() }).unwrap();
        let ev = GuildEvent::new(&ok, owner, Some(state.head()), now(), EventBody::InviteCreate { invite: Box::new(inv.clone()) });
        state.apply(&ev, &keys).unwrap();
        let ev = GuildEvent::new(key, who, Some(state.head()), now(), EventBody::Admission { invite_id: inv.invite_id, secret: secret.0 });
        state.apply(&ev, &keys).unwrap();
    }
    let ev = GuildEvent::new(&ok, owner, Some(state.head()), now(), EventBody::RoleAssign { target: bob, role_id: mods });
    state.apply(&ev, &keys).unwrap();
    World { state, channel, owner, alice, bob, carol, outsider, mods }
}

fn header(w: &World, sender: AccountRef, mentions: Mentions) -> Header {
    let mut h = Header::new(SecurityMode::Encrypted, w.state.guild_id(), w.channel, MessageId::new_v7(), sender, DeviceId::from_bytes([4; 16]), 1, now(), w.state.head(), Head::new(1, [1; 32]), Head::new(0, [0; 32]));
    h.mentions = mentions;
    h
}

fn sub(token: u8, level: Level) -> Subscription {
    Subscription { token: [token; 32], level, renewed: now() }
}

fn who(d: &[Delivery]) -> Vec<(AccountRef, Reason)> {
    let mut v: Vec<_> = d.iter().map(|d| (d.account, d.ping.reason)).collect();
    v.sort_by_key(|(a, _)| *a);
    v
}

fn subscribed(w: &World, level: Level) -> Vec<(AccountRef, Subscription)> {
    [w.alice, w.bob, w.carol, w.outsider].into_iter().enumerate().map(|(i, a)| (a, sub(i as u8, level))).collect()
}

#[test]
fn naming_a_person_pings_that_person_and_only_them_and_not_the_sender() {
    let w = world();
    let named = Mentions { accounts: vec![w.alice, w.carol], ..Mentions::default() };
    let d = plan(&w.state, &header(&w, w.carol, named), 9, &subscribed(&w, Level::Mentions), now());
    assert_eq!(who(&d), vec![(w.alice, Reason::Mention)], "carol sent it, so she is not told; bob was not named");
    assert_eq!((d[0].ping.channel_seq, d[0].ping.sender, d[0].token), (9, w.carol, [0; 32]));
}

#[test]
fn a_role_everyone_and_online_reach_the_right_people() {
    let w = world();
    let subs = subscribed(&w, Level::Mentions);
    let role = plan(&w.state, &header(&w, w.owner, Mentions { roles: vec![w.mods], ..Mentions::default() }), 1, &subs, now());
    assert_eq!(who(&role), vec![(w.bob, Reason::Role)], "only the holder of the role");
    let all = plan(&w.state, &header(&w, w.alice, Mentions { everyone: true, ..Mentions::default() }), 1, &subs, now());
    let mut want = vec![(w.bob, Reason::Everyone), (w.carol, Reason::Everyone)];
    want.sort_by_key(|(a, _)| *a);
    assert_eq!(who(&all), want, "every member who is subscribed, not the sender, not someone who is not in the guild");
    let online = plan(&w.state, &header(&w, w.alice, Mentions { online: true, ..Mentions::default() }), 1, &subs, now());
    let mut want = vec![(w.bob, Reason::Online), (w.carol, Reason::Online)];
    want.sort_by_key(|(a, _)| *a);
    assert_eq!(who(&online), want, "everyone subscribed is sent it; the realm drops it for anyone not online");
}

#[test]
fn what_a_person_asked_for_decides_whether_an_unnamed_message_pings_them() {
    let w = world();
    let plain = header(&w, w.owner, Mentions::default());
    assert_eq!(plan(&w.state, &plain, 1, &subscribed(&w, Level::Mentions), now()), vec![], "nothing names anyone");
    assert_eq!(plan(&w.state, &plain, 1, &subscribed(&w, Level::Nothing), now()), vec![]);
    let every = plan(&w.state, &plain, 1, &subscribed(&w, Level::All), now());
    assert_eq!(who(&every).iter().map(|(_, r)| *r).collect::<Vec<_>>(), [Reason::Message; 3], "alice, bob and carol, who are members; the outsider is not");
    // Asking for nothing wins even when named.
    let named = header(&w, w.owner, Mentions { accounts: vec![w.alice], everyone: true, ..Mentions::default() });
    let mut subs = subscribed(&w, Level::Mentions);
    subs.retain(|(a, _)| *a == w.alice);
    subs[0].1.level = Level::Nothing;
    assert_eq!(plan(&w.state, &named, 1, &subs, now()), vec![]);
}

#[test]
fn someone_who_is_not_in_the_guild_hears_nothing_however_they_subscribed() {
    let w = world();
    let d = plan(&w.state, &header(&w, w.owner, Mentions { everyone: true, ..Mentions::default() }), 1, &[(w.outsider, sub(1, Level::All))], now());
    assert_eq!(d, vec![]);
}

#[test]
fn subscriptions_expire_when_not_renewed_and_can_be_withdrawn() {
    let board = PingBoard::default();
    let (g, a) = (GuildId::from_bytes([1; 16]), AccountRef::new(IssuerId::from_bytes([1; 16]), SubjectId::from_bytes([2; 16])));
    board.set(g, a, sub(1, Level::Mentions));
    assert_eq!(board.live(&g, now()).len(), 1);
    assert_eq!(board.live(&g, UtcMicros::from_unix_micros(now().as_unix_micros() + SUBSCRIPTION_TTL_MICROS + 1)).len(), 0, "not renewed in 48 hours");
    board.set(g, a, sub(1, Level::Mentions));
    board.remove(&g, &a);
    assert!(board.live(&g, now()).is_empty());
}

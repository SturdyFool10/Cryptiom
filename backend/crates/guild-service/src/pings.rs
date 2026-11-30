//! Pings: telling people who are not looking at a guild that something in it is for them.
//!
//! A person can be in thousands of guilds, on many servers, and cannot hold a connection to each. So a person subscribes, once per guild,
//! saying how much they want to hear (only what names them, or every message). When a message is accepted this server works out who it is
//! for, from what the message declares in its signed header (see `messaging::mention`), and sends each of them a short ping, through the
//! person's own realm, which they keep one connection to. A ping says that something happened and where; it is a hint, never the message,
//! and the person's device checks the message itself (signatures and all) before it shows anything.
//!
//! A subscription is held in memory and expires if not renewed, like presence: devices renew when they start and about daily.
//!
//! Who is told, for a message from someone else in a channel the person may read:
//! * the people it names, the holders of a role it names, everyone if it says `@everyone`, the people who are online if it says `@online`
//!   (naming roles, everyone or online needs the permission to mention everyone, which acceptance has already enforced);
//! * and, if the person asked for every message, them too.

use cryptiom_core::MutexExt;
use std::collections::HashMap;
use std::sync::Mutex;

use cryptiom_core::{AccountRef, ErrorCode, GuildId, ProtocolError, UtcMicros};
use cryptiom_guild_state::{GuildState, Permissions};
use cryptiom_messaging::Header;
use cryptiom_storage::GuildBackend;

use crate::service::{GuildService, Session};

/// A subscription not renewed in this long is dropped.
pub const SUBSCRIPTION_TTL_MICROS: i64 = 48 * 3600 * 1_000_000;

pub use cryptiom_pings::{Level, Ping, Reason};

/// One person's subscription to one guild.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Subscription {
    /// What the person's realm gave them for this guild; it proves to the realm that the ping is wanted.
    pub token: [u8; 32],
    pub level: Level,
    pub renewed: UtcMicros,
}

/// A ping on its way to a person's realm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub account: AccountRef,
    pub token: [u8; 32],
    pub ping: Ping,
}

/// Where pings go: to each person's realm, which keeps them until the person's device collects them. Never blocks, and never fails the
/// message that caused them; a ping that cannot be delivered is lost, and the person finds out the next time they open the guild.
pub trait PingSink: Send + Sync {
    fn deliver(&self, deliveries: Vec<Delivery>);
}

/// Who is subscribed, by guild.
#[derive(Default)]
pub struct PingBoard {
    subs: Mutex<HashMap<GuildId, HashMap<AccountRef, Subscription>>>,
}

impl PingBoard {
    pub fn set(&self, guild: GuildId, account: AccountRef, sub: Subscription) {
        self.subs.lock_or_recover().entry(guild).or_default().insert(account, sub);
    }

    pub fn remove(&self, guild: &GuildId, account: &AccountRef) {
        let mut all = self.subs.lock_or_recover();
        if let Some(map) = all.get_mut(guild) {
            map.remove(account);
            if map.is_empty() {
                all.remove(guild);
            }
        }
    }

    /// Everyone subscribed to a guild who has renewed recently enough, dropping the rest.
    fn live(&self, guild: &GuildId, now: UtcMicros) -> Vec<(AccountRef, Subscription)> {
        let mut all = self.subs.lock_or_recover();
        let Some(map) = all.get_mut(guild) else { return Vec::new() };
        map.retain(|_, s| now.since(s.renewed) <= SUBSCRIPTION_TTL_MICROS);
        map.iter().map(|(a, s)| (*a, *s)).collect()
    }
}

/// Who a message is for, and why: what `header` declares, checked against the guild as it is now. Only people with a subscription are
/// considered, so the work is the number of subscribers, never the number of members.
///
/// `@online` names everyone subscribed here with the reason [`Reason::Online`], and it is the person's realm that drops it for anyone who is
/// not online at that moment: the realm is the one place that knows (it holds the person's connection), and this server cannot know about
/// people who are not looking at it.
pub fn plan(state: &GuildState, header: &Header, channel_seq: u64, subs: &[(AccountRef, Subscription)], now: UtcMicros) -> Vec<Delivery> {
    let mut out = Vec::new();
    for (account, sub) in subs {
        if sub.level == Level::Nothing || *account == header.sender || !state.is_member(account) || !state.permissions_in(account, &header.channel_id).contains(Permissions::VIEW_CHANNEL) {
            continue;
        }
        let mentions = &header.mentions;
        let reason = if mentions.accounts.contains(account) {
            Some(Reason::Mention)
        } else if state.member_roles(account).is_some_and(|mine| mentions.roles.iter().any(|r| mine.contains(r))) {
            Some(Reason::Role)
        } else if mentions.everyone {
            Some(Reason::Everyone)
        } else if mentions.online {
            Some(Reason::Online)
        } else if sub.level == Level::All {
            Some(Reason::Message)
        } else {
            None
        };
        if let Some(reason) = reason {
            out.push(Delivery { account: *account, token: sub.token, ping: Ping { guild: header.guild_id, channel: header.channel_id, message: header.message_id, channel_seq, sender: header.sender, reason, at: now } });
        }
    }
    out
}

fn perr(code: ErrorCode, msg: &str) -> ProtocolError {
    ProtocolError { message: Some(msg.to_owned()), ..ProtocolError::new(code) }
}

impl<S: GuildBackend + 'static> GuildService<S> {
    /// Sets where pings go. Called once when the server starts; until then nobody is pinged.
    pub fn set_ping_sink(&self, sink: std::sync::Arc<dyn PingSink>) {
        let _ = self.ping_sink().set(sink);
    }

    /// The caller asks to be pinged about this guild at `level`, with the `token` their realm gave them for it. Members only; renewing is
    /// the same call.
    pub fn ping_subscribe(&self, session: &Session, guild: &GuildId, token: [u8; 32], level: Level) -> Result<(), ProtocolError> {
        self.authenticate_public(session)?;
        let state = self.state_public(guild)?;
        if !state.is_member(&session.account) {
            return Err(perr(ErrorCode::Forbidden, "not a member of this guild"));
        }
        self.ping_board().set(*guild, session.account, Subscription { token, level, renewed: self.directory_public().now() });
        Ok(())
    }

    /// The caller no longer wants pings about this guild.
    pub fn ping_unsubscribe(&self, session: &Session, guild: &GuildId) -> Result<(), ProtocolError> {
        self.authenticate_public(session)?;
        self.ping_board().remove(guild, &session.account);
        Ok(())
    }

    /// After a message is accepted: tells the people it is for. Best effort; cannot fail the message.
    pub(crate) fn route_pings(&self, state: &GuildState, header: &Header, channel_seq: u64) {
        let Some(sink) = self.ping_sink().get() else { return };
        let now = self.directory_public().now();
        let subs = self.ping_board().live(&header.guild_id, now);
        if subs.is_empty() {
            return;
        }
        let deliveries = plan(state, header, channel_seq, &subs, now);
        if !deliveries.is_empty() {
            sink.deliver(deliveries);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_core::{ChannelId, DeviceId, Head, IssuerId, MessageId, SubjectId};
    use cryptiom_crypto_suite::SuiteId;
    use cryptiom_crypto_suite::sign::SigningKey;
    use cryptiom_guild_state::{Channel, ChannelKind, EventBody, GuildEvent, HistoryPolicy, MapKeys};
    use cryptiom_messaging::{Mentions, SecurityMode};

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
        let ev = GuildEvent::new(&ok, owner, Some(state.head()), now(), EventBody::ChannelUpsert { channel: Channel { id: channel, meta: vec![], kind: ChannelKind::Text, overwrites: vec![], history: HistoryPolicy::Shareable, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None } });
        state.apply(&ev, &keys).unwrap();
        let mods = [7u8; 16];
        let ev = GuildEvent::new(&ok, owner, Some(state.head()), now(), EventBody::RoleUpsert { role: cryptiom_guild_state::Role { id: mods, meta: vec![], permissions: Permissions::DEFAULT_EVERYONE, position: 1, flags: 0 } });
        state.apply(&ev, &keys).unwrap();
        for (who, key) in [(alice, &ak), (bob, &bk), (carol, &ck)] {
            let (inv, secret) = cryptiom_invites::Invite::create(&ok, cryptiom_invites::NewInvite { guild_id: state.guild_id(), issuer: owner, roles: vec![], max_uses: 0, expires_at: UtcMicros::from_unix_micros(now().as_unix_micros() + 1_000_000_000), requires_approval: false, server_installation: cryptiom_core::InstallationId::from_installation_key(b"s"), address: "h:1".into() }).unwrap();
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
}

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

use shared_core::MutexExt;
use std::collections::HashMap;
use std::sync::Mutex;

use shared_core::{AccountRef, GuildId, ProtocolError, UtcMicros};
use guild_state::{GuildState, Permissions};
use messaging::Header;
use storage::GuildBackend;

use crate::service::{GuildService, Session};

pub use constants::backend::guild_service::pings::SUBSCRIPTION_TTL_MICROS;

pub use shared_pings::{Level, Ping, Reason};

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
            return Err(Self::refusal(&state, &session.account, "membership"));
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
mod tests;

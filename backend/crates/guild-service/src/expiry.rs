//! Messages that expire: a channel can be set so its messages live for a while and are then deleted by the server.
//!
//! The server looks at a channel's messages occasionally, never more than once a minute, and less and less as nothing in it is due: after a look the next one is when the
//! oldest message that can expire will be due (at the soonest a minute from now, at the latest an hour), and a new message in a quiet channel brings the next look forward to
//! when it will be due. A message that is pinned does not expire. The first report of a message starts its timer over and makes it live twice as long as the channel's messages do; later reports change nothing (see [`MessageStore::restart_life`](cryptiom_storage::MessageStore::restart_life)).
//!
//! An expired message is deleted the way a deleted one is: its ciphertext goes, its receipt stays so the history still verifies. Devices that still show it learn from the
//! channel's list of expired messages (`expired_messages`), which they read as they look for news.

use cryptiom_core::MutexExt;
use std::collections::HashMap;
use std::sync::Mutex;

use cryptiom_constants::backend::guild_service::expiry::{MAX_CHECK_SECS, MAX_PER_CHECK, MIN_CHECK_SECS, PAGE};
use cryptiom_core::{ChannelId, ErrorCode, GuildId, GuildScope, MessageId, ProtocolError};
use cryptiom_guild_state::Permissions;
use cryptiom_storage::GuildBackend;

use crate::service::{GuildService, Session};

/// When a channel is next to be looked at, and what the look was based on.
#[derive(Clone, Copy)]
struct Look {
    /// Unix microseconds.
    next_at: i64,
    /// How long messages lived in the channel then: a channel whose setting changed is looked at again at once.
    expire_secs: u32,
    /// Where the oldest message that was still there began: messages before it are gone, so a look starts here.
    floor: u64,
}

/// What the server remembers between looks. Nothing here needs to survive a restart: it only decides when to look.
#[derive(Default)]
pub struct ExpiryBoard {
    looks: Mutex<HashMap<(GuildId, ChannelId), Look>>,
}

impl ExpiryBoard {
    /// A message was accepted in a channel whose messages live `expire_secs`: it will be due that long after `now`, which may be sooner than the next look.
    pub(crate) fn note_message(&self, guild: GuildId, channel: ChannelId, expire_secs: u32, now: i64) {
        let due = now.saturating_add(i64::from(expire_secs) * 1_000_000);
        let soonest = now.saturating_add(MIN_CHECK_SECS * 1_000_000);
        if let Some(look) = self.looks.lock_or_recover().get_mut(&(guild, channel)) {
            look.next_at = look.next_at.min(due.max(soonest));
        }
    }
}

impl<S: GuildBackend + 'static> GuildService<S> {
    /// Looks at the channels that are due to be looked at and deletes the messages that have outlived them. How many were deleted.
    pub fn sweep_expired(&self) -> usize {
        self.sweep_expired_at(self.directory().now().as_unix_micros())
    }

    /// [`sweep_expired`](Self::sweep_expired) at a given time (Unix microseconds).
    pub fn sweep_expired_at(&self, now: i64) -> usize {
        let Ok(guilds) = self.store().guilds() else { return 0 };
        let mut total = 0;
        for guild in guilds {
            let Ok(state) = self.state_public(&guild) else { continue };
            for channel in state.channels().filter(|c| c.expire_secs != 0) {
                let known = self.expiry.looks.lock_or_recover().get(&(guild, channel.id)).copied();
                let due = known.is_none_or(|k| now >= k.next_at || k.expire_secs != channel.expire_secs);
                if !due {
                    continue;
                }
                let (removed, look) = self.look_at(&guild, &channel.id, channel.expire_secs, now, known.map_or(0, |k| k.floor));
                total += removed;
                self.expiry.looks.lock_or_recover().insert((guild, channel.id), look);
            }
        }
        total
    }

    /// One look at one channel: deletes what is due, and works out when to look again.
    fn look_at(&self, guild: &GuildId, channel: &ChannelId, expire_secs: u32, now: i64, floor: u64) -> (usize, Look) {
        let scope = GuildScope::new(*guild);
        let (mut removed, mut after, mut earliest, mut new_floor) = (0usize, floor, None::<i64>, None::<u64>);
        'pages: loop {
            let Ok(page) = self.store().live_messages(&scope, channel, after, PAGE) else { break };
            if page.is_empty() {
                break;
            }
            for m in &page {
                after = m.channel_seq;
                match m.due(expire_secs) {
                    // Pinned: stays, and is where the next look need not start before.
                    None => {
                        new_floor.get_or_insert(m.channel_seq.saturating_sub(1));
                    }
                    Some(due) if due <= now => {
                        if removed >= MAX_PER_CHECK {
                            earliest = Some(now);
                            new_floor.get_or_insert(m.channel_seq.saturating_sub(1));
                            break 'pages;
                        }
                        if self.store().expire(&scope, channel, m.message_id.as_bytes()).unwrap_or(false) {
                            removed += 1;
                        }
                    }
                    Some(due) => {
                        new_floor.get_or_insert(m.channel_seq.saturating_sub(1));
                        earliest = Some(earliest.map_or(due, |e| e.min(due)));
                        // One that never had its timer started over is due before any after it (they were accepted later), so nothing past it is due yet.
                        if m.restarted_at.is_none() && m.factor <= 1 {
                            break 'pages;
                        }
                    }
                }
            }
            if page.len() < PAGE {
                break;
            }
        }
        let wait = earliest.map_or(MAX_CHECK_SECS * 1_000_000, |e| (e - now).clamp(MIN_CHECK_SECS * 1_000_000, MAX_CHECK_SECS * 1_000_000));
        (removed, Look { next_at: now.saturating_add(wait), expire_secs, floor: new_floor.unwrap_or(after) })
    }

    /// Notes that a message was accepted in a channel (so a quiet channel is looked at when it will be due).
    pub(crate) fn expiry_note_message(&self, guild: &GuildId, channel: &ChannelId, expire_secs: u32) {
        if expire_secs != 0 {
            self.expiry.note_message(*guild, *channel, expire_secs, self.directory().now().as_unix_micros());
        }
    }

    /// A report names the message it is about (the reporter says which, in the open: the report itself stays sealed): its timer starts over and its life doubles if it is the first report of it,
    /// and the reporter may see it. Nothing happens for a message that is not in that channel or is gone.
    pub(crate) fn expiry_report(&self, session: &Session, guild: &GuildId, channel: &ChannelId, message: &[u8; 16]) -> Result<(), ProtocolError> {
        let state = self.state_public(guild)?;
        let Some(ch) = state.channel(channel) else { return Err(ProtocolError { message: Some("unknown channel".into()), ..ProtocolError::new(ErrorCode::NotFound) }) };
        if !state.permissions_in(&session.account, channel).contains(Permissions::VIEW_CHANNEL | Permissions::READ_HISTORY) {
            return Err(ProtocolError { message: Some("a report is about a message you can see".into()), ..ProtocolError::new(ErrorCode::Forbidden) });
        }
        // A channel whose messages never expire has nothing to restart.
        if ch.expire_secs == 0 {
            return Ok(());
        }
        self.store().restart_life(&GuildScope::new(*guild), channel, message, self.directory().now()).map_err(|e| ProtocolError { message: Some(e.to_string()), ..ProtocolError::new(e.code()) })?;
        Ok(())
    }

    /// The messages of a channel that expired after the `after`th expiry, as `(n, id)`: devices take them off their screens. The same checks as reading the messages.
    pub fn expired_messages(&self, session: &Session, guild: &GuildId, channel: &ChannelId, after: u64, limit: usize) -> Result<Vec<(u64, MessageId)>, ProtocolError> {
        self.authenticate_public(session)?;
        let state = self.state_public(guild)?;
        if state.channel(channel).is_none() {
            return Err(ProtocolError { message: Some("unknown channel".into()), ..ProtocolError::new(ErrorCode::NotFound) });
        }
        if !state.permissions_in(&session.account, channel).contains(Permissions::VIEW_CHANNEL | Permissions::READ_HISTORY) {
            return Err(ProtocolError { message: Some("VIEW_CHANNEL and READ_HISTORY".into()), ..ProtocolError::new(ErrorCode::Forbidden) });
        }
        self.store().expired_since(&GuildScope::new(*guild), channel, after, limit.clamp(1, 500)).map_err(|e| ProtocolError { message: Some(e.to_string()), ..ProtocolError::new(e.code()) })
    }
}

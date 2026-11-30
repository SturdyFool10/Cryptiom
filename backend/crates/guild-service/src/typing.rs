//! Typing: who is typing in which channel right now.
//!
//! A client says it started typing and says so again every [`TYPING_HEARTBEAT_SECS`] seconds while it goes on; it says it
//! stopped when it sends, clears the box, or leaves. The server does not wait for that: it takes typing to have stopped
//! [`TYPING_TTL_SECS`] seconds after the last start, so a crashed or disconnected client never leaves someone typing
//! forever. It is held in memory only, never stored, and is not encrypted (the server can read who is typing where, as it
//! can read presence).

use cryptiom_core::MutexExt;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use cryptiom_core::{AccountRef, ChannelId, ErrorCode, GuildId, ProtocolError, UtcMicros};
use cryptiom_guild_state::Permissions;
use cryptiom_storage::GuildBackend;

use crate::service::{GuildService, Session};

/// The server treats typing as stopped this long after the last start.
pub const TYPING_TTL_SECS: u64 = 30;
/// Clients repeat a start this often while the person is still typing (inside the expiry, with room for a slow network).
pub const TYPING_HEARTBEAT_SECS: u64 = 25;

const TTL_MICROS: i64 = TYPING_TTL_SECS as i64 * 1_000_000;

type Key = (GuildId, ChannelId);

#[derive(Default)]
pub struct TypingBoard {
    /// Who is typing in each channel, and when they last said so.
    seen: Mutex<HashMap<Key, BTreeMap<AccountRef, UtcMicros>>>,
}

impl TypingBoard {
    /// Records a start (or a repeat). True when this person was not typing a moment ago, so others should be told.
    pub fn start(&self, key: Key, who: AccountRef, now: UtcMicros) -> bool {
        let mut all = self.seen.lock_or_recover();
        let previous = all.entry(key).or_default().insert(who, now);
        previous.is_none_or(|at| now.since(at) > TTL_MICROS)
    }

    /// Records a stop. True when they were typing, so others should be told.
    pub fn stop(&self, key: Key, who: &AccountRef, now: UtcMicros) -> bool {
        let mut all = self.seen.lock_or_recover();
        let Some(map) = all.get_mut(&key) else { return false };
        let was = map.remove(who).is_some_and(|at| now.since(at) <= TTL_MICROS);
        if map.is_empty() {
            all.remove(&key);
        }
        was
    }

    /// Everyone typing in the channel who has not run out.
    pub fn current(&self, key: &Key, now: UtcMicros) -> Vec<AccountRef> {
        let all = self.seen.lock_or_recover();
        all.get(key).map(|m| m.iter().filter(|(_, at)| now.since(**at) <= TTL_MICROS).map(|(a, _)| *a).collect()).unwrap_or_default()
    }

    /// Drops everyone who has run out and returns them, so the others can be told they stopped.
    pub fn expire(&self, now: UtcMicros) -> Vec<(GuildId, ChannelId, AccountRef)> {
        let mut all = self.seen.lock_or_recover();
        let mut gone = Vec::new();
        for ((guild, channel), map) in all.iter_mut() {
            map.retain(|who, at| {
                let alive = now.since(*at) <= TTL_MICROS;
                if !alive {
                    gone.push((*guild, *channel, *who));
                }
                alive
            });
        }
        all.retain(|_, m| !m.is_empty());
        gone
    }
}

fn perr(code: ErrorCode, msg: &str) -> ProtocolError {
    ProtocolError { message: Some(msg.to_owned()), ..ProtocolError::new(code) }
}

impl<S: GuildBackend + 'static> GuildService<S> {
    /// The caller started (or is still) typing in a channel they may send in. True when this is news to the others.
    pub fn typing_start(&self, session: &Session, guild: &GuildId, channel: &ChannelId) -> Result<bool, ProtocolError> {
        self.authenticate_public(session)?;
        let state = self.state_public(guild)?;
        state.channel(channel).ok_or_else(|| perr(ErrorCode::NotFound, "unknown channel"))?;
        let perms = state.permissions_in(&session.account, channel);
        if !perms.contains(Permissions::VIEW_CHANNEL) || !perms.intersects(Permissions::SEND_ENCRYPTED | Permissions::SEND_SIGN_ONLY) {
            return Err(perr(ErrorCode::Forbidden, "not allowed to send in this channel"));
        }
        Ok(self.typing_board().start((*guild, *channel), session.account, self.directory_public().now()))
    }

    /// The caller stopped typing. True when they had been, so the others should be told.
    pub fn typing_stop(&self, session: &Session, guild: &GuildId, channel: &ChannelId) -> Result<bool, ProtocolError> {
        self.authenticate_public(session)?;
        Ok(self.typing_board().stop((*guild, *channel), &session.account, self.directory_public().now()))
    }

    /// Who else is typing in a channel the caller may view.
    pub fn typing_in(&self, session: &Session, guild: &GuildId, channel: &ChannelId) -> Result<Vec<AccountRef>, ProtocolError> {
        self.authenticate_public(session)?;
        let state = self.state_public(guild)?;
        state.channel(channel).ok_or_else(|| perr(ErrorCode::NotFound, "unknown channel"))?;
        if !state.permissions_in(&session.account, channel).contains(Permissions::VIEW_CHANNEL) {
            return Err(perr(ErrorCode::Forbidden, "not allowed to view this channel"));
        }
        let now = self.directory_public().now();
        Ok(self.typing_board().current(&(*guild, *channel), now).into_iter().filter(|a| *a != session.account && state.is_member(a)).collect())
    }

    /// Ends typing that has run out and returns it, for the transport to announce.
    pub fn typing_expire_due(&self) -> Vec<(GuildId, ChannelId, AccountRef)> {
        self.typing_board().expire(self.directory_public().now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_core::{IssuerId, SubjectId};

    fn who(n: u8) -> AccountRef {
        AccountRef::new(IssuerId::from_bytes([1; 16]), SubjectId::from_bytes([n; 16]))
    }

    fn key() -> Key {
        (GuildId::from_bytes([7; 16]), ChannelId::from_bytes([8; 16]))
    }

    fn at(secs: i64) -> UtcMicros {
        UtcMicros::from_unix_micros(secs * 1_000_000)
    }

    #[test]
    fn a_start_is_news_once_and_a_repeat_keeps_it_alive() {
        let b = TypingBoard::default();
        assert!(b.start(key(), who(1), at(0)));
        assert!(!b.start(key(), who(1), at(25)), "the repeat is not news");
        assert_eq!(b.current(&key(), at(50)), vec![who(1)], "25 seconds after the repeat is still within the 30");
        assert!(b.current(&key(), at(56)).is_empty(), "31 seconds after the last start it has run out");
    }

    #[test]
    fn typing_stops_by_itself_thirty_seconds_after_the_last_start() {
        let b = TypingBoard::default();
        b.start(key(), who(1), at(0));
        assert!(b.expire(at(30)).is_empty(), "exactly 30 seconds is still typing");
        assert_eq!(b.expire(at(31)), vec![(key().0, key().1, who(1))]);
        assert!(b.expire(at(32)).is_empty(), "it is announced once");
        assert!(b.start(key(), who(1), at(100)), "after running out, a start is news again");
    }

    #[test]
    fn an_explicit_stop_is_news_only_if_they_were_typing() {
        let b = TypingBoard::default();
        assert!(!b.stop(key(), &who(1), at(0)));
        b.start(key(), who(1), at(0));
        b.start(key(), who(2), at(1));
        assert!(b.stop(key(), &who(1), at(2)));
        assert!(!b.stop(key(), &who(1), at(3)));
        assert_eq!(b.current(&key(), at(3)), vec![who(2)]);
    }

    #[test]
    fn a_stop_after_the_expiry_is_not_news() {
        let b = TypingBoard::default();
        b.start(key(), who(1), at(0));
        assert!(!b.stop(key(), &who(1), at(60)), "the server already took it as stopped");
    }
}

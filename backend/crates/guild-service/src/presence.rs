//! Presence: the status each online member's client declares ("online", "idle", "do not disturb").
//!
//! The client decides and says so; the server infers nothing. It is ephemeral (never persisted), held only for
//! members of the guild, and expires when the client stops refreshing it, so a closed app drops offline by itself.
//! "Invisible" is not a status the server ever sees: a client that wants to look offline sends nothing.
//! The server can read these (they are not encrypted), the same as it can read the guild's structure.

use cryptiom_core::MutexExt;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use cryptiom_core::{AccountRef, ErrorCode, GuildId, ProtocolError, UtcMicros};

use crate::service::{GuildService, Session};
use cryptiom_storage::GuildBackend;

/// A declaration older than this is dropped. Clients refresh about every 30 seconds.
pub const PRESENCE_TTL_MICROS: i64 = 90 * 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Online,
    Idle,
    DoNotDisturb,
}

impl Status {
    pub fn code(self) -> u8 {
        match self {
            Self::Online => 0,
            Self::Idle => 1,
            Self::DoNotDisturb => 2,
        }
    }

    pub fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            0 => Self::Online,
            1 => Self::Idle,
            2 => Self::DoNotDisturb,
            _ => return None,
        })
    }
}

fn perr(code: ErrorCode, msg: &str) -> ProtocolError {
    ProtocolError { message: Some(msg.to_owned()), ..ProtocolError::new(code) }
}

/// Each online member's declared status and when it was last refreshed.
type Declared = BTreeMap<AccountRef, (Status, UtcMicros)>;

#[derive(Default)]
pub struct PresenceBoard {
    seen: Mutex<HashMap<GuildId, Declared>>,
}

impl<S: GuildBackend + 'static> GuildService<S> {
    /// Declares the caller's status in this guild, or with `None` goes offline. Members only.
    pub fn set_presence(&self, session: &Session, guild: &GuildId, status: Option<Status>) -> Result<(), ProtocolError> {
        self.authenticate_public(session)?;
        let state = self.state_public(guild)?;
        if !state.is_member(&session.account) {
            return Err(perr(ErrorCode::Forbidden, "not a member of this guild"));
        }
        let now = self.directory_public().now();
        let mut all = self.presence_board().seen.lock_or_recover();
        let guild_map = all.entry(*guild).or_default();
        match status {
            Some(s) => {
                guild_map.insert(session.account, (s, now));
            }
            None => {
                guild_map.remove(&session.account);
            }
        }
        Ok(())
    }

    /// Who is online in this guild and how they said they are. Members only; only current members are listed.
    pub fn presence(&self, session: &Session, guild: &GuildId) -> Result<Vec<(AccountRef, Status)>, ProtocolError> {
        self.authenticate_public(session)?;
        let state = self.state_public(guild)?;
        if !state.is_member(&session.account) {
            return Err(perr(ErrorCode::Forbidden, "not a member of this guild"));
        }
        let now = self.directory_public().now();
        let mut all = self.presence_board().seen.lock_or_recover();
        let Some(map) = all.get_mut(guild) else { return Ok(vec![]) };
        map.retain(|a, (_, at)| now.since(*at) <= PRESENCE_TTL_MICROS && state.is_member(a));
        Ok(map.iter().map(|(a, (s, _))| (*a, *s)).collect())
    }
}

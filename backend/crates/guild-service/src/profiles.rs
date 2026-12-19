//! Member profile cards: the display name, status line, about text, pronouns, color and avatar a member chooses to show.
//!
//! The card is an opaque, signed blob made by the member's client; the server only checks that the sender is a member, that
//! the sizes are sane, and hands the blobs to other members, who verify the signature themselves (so the server cannot write
//! words in someone's mouth). Like presence it is held in memory, not stored: clients publish again when they connect, and
//! the server can read all of it (a card is not encrypted, the same as the guild's names and structure).

use cryptiom_core::MutexExt;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use cryptiom_core::{AccountRef, ErrorCode, GuildId, ProtocolError};

use crate::service::{GuildService, Session};
use cryptiom_storage::GuildBackend;

pub use cryptiom_constants::backend::guild_service::profiles::MAX_CARD_BYTES;
pub use cryptiom_constants::backend::guild_service::profiles::MAX_AVATAR_BYTES;

fn perr(code: ErrorCode, msg: &str) -> ProtocolError {
    ProtocolError { message: Some(msg.to_owned()), ..ProtocolError::new(code) }
}

/// One member's published card and avatar.
type Entry = (Vec<u8>, Option<Vec<u8>>);

#[derive(Default)]
pub struct ProfileBoard {
    cards: Mutex<HashMap<GuildId, BTreeMap<AccountRef, Entry>>>,
}

impl<S: GuildBackend + 'static> GuildService<S> {
    fn member_only(&self, session: &Session, guild: &GuildId) -> Result<cryptiom_guild_state::GuildState, ProtocolError> {
        self.authenticate_public(session)?;
        let state = self.state_public(guild)?;
        if !state.is_member(&session.account) {
            return Err(Self::refusal(&state, &session.account, "membership"));
        }
        Ok(state)
    }

    /// Publishes the caller's card (and avatar, if it has one). Members only.
    pub fn set_profile(&self, session: &Session, guild: &GuildId, card: Vec<u8>, avatar: Option<Vec<u8>>) -> Result<(), ProtocolError> {
        self.member_only(session, guild)?;
        if card.len() > MAX_CARD_BYTES {
            return Err(perr(ErrorCode::Forbidden, &format!("a profile card may be at most {MAX_CARD_BYTES} bytes; this one is {}", card.len())));
        }
        if let Some(a) = &avatar
            && a.len() > MAX_AVATAR_BYTES
        {
            return Err(perr(ErrorCode::Forbidden, &format!("an avatar may be at most {} KiB; this one is {} KiB", MAX_AVATAR_BYTES / 1024, a.len() / 1024)));
        }
        self.profile_board().cards.lock_or_recover().entry(*guild).or_default().insert(session.account, (card, avatar));
        Ok(())
    }

    /// For tests: the card and avatar blobs the server holds for a guild, as it holds them.
    #[doc(hidden)]
    pub fn profile_blobs_for_test(&self, guild: &GuildId) -> Vec<Vec<u8>> {
        self.profile_board().cards.lock_or_recover().get(guild).map(|m| m.values().flat_map(|(c, a)| std::iter::once(c.clone()).chain(a.clone())).collect()).unwrap_or_default()
    }

    /// Every current member's published card. Members only.
    pub fn profiles(&self, session: &Session, guild: &GuildId) -> Result<Vec<(AccountRef, Vec<u8>)>, ProtocolError> {
        let state = self.member_only(session, guild)?;
        let mut all = self.profile_board().cards.lock_or_recover();
        let Some(map) = all.get_mut(guild) else { return Ok(vec![]) };
        map.retain(|a, _| state.is_member(a));
        Ok(map.iter().map(|(a, (card, _))| (*a, card.clone())).collect())
    }

    /// One member's avatar picture, if they published one. Members only.
    pub fn avatar(&self, session: &Session, guild: &GuildId, who: &AccountRef) -> Result<Vec<u8>, ProtocolError> {
        self.member_only(session, guild)?;
        let all = self.profile_board().cards.lock_or_recover();
        all.get(guild).and_then(|m| m.get(who)).and_then(|(_, a)| a.clone()).ok_or_else(|| perr(ErrorCode::NotFound, "no avatar"))
    }
}

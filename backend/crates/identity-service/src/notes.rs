//! Where a guild went, left for a member who may not be around to hear it.
//!
//! When a guild moves to another server, or is put back up on a new one after the old one went away, the people who run it leave a note about it at each member's own identity
//! server. A member whose computer was off for months finds the notes when it next signs in (the identity server is the one place everyone comes back to), and follows them.
//! A note is only a hint: it says nothing a computer believes. Before it goes anywhere the computer checks the guild's own signed log at the place the note names (that it is
//! the same guild, continues what it knows, and says it moved there). So anyone may leave a note, and the most a false one can do is fill a few lines of someone's list, which
//! is why there are limits on that.

use super::*;

/// How many different places are kept for one guild, how many guilds for one account, and how long a note lasts.
pub const NOTES_PER_GUILD: usize = 3;
pub const NOTES_PER_ACCOUNT: usize = 200;
pub const NOTE_KEPT_MICROS: i64 = 400 * 86_400 * 1_000_000;
/// The longest link that is kept.
pub const MAX_NOTE_LINK: usize = 4096;

impl<S: IdentityStore> IdentityService<S> {
    /// Leaves a note for an account of this server: guild `guild` can be found at `link`. For anyone signed in (rate limited): the note is checked by whoever reads it.
    pub fn note_guild(&self, token: &Token, target: &AccountRef, guild: &[u8; 16], link: &str) -> Result<(), ProtocolError> {
        let writer = self.authenticate(token)?.account;
        self.rate(11, cryptiom_core::prefix(&sha256(writer.subject.as_bytes())), Limit::new(120, 3600, 120))?;
        if target.issuer != self.issuer {
            return Err(perr(ErrorCode::Forbidden, "that account is on another server"));
        }
        if link.is_empty() || link.len() > MAX_NOTE_LINK || !link.starts_with("cryptiom://") || !link.chars().all(|c| c.is_ascii_graphic()) {
            return Err(perr(ErrorCode::Forbidden, "that is not a link to a server"));
        }
        match self.store.account(&target.issuer, &target.subject).map_err(store_err)? {
            Some(r) if r.status == AccountStatus::Active => {}
            _ => return Err(perr(ErrorCode::NotFound, "unknown account")),
        }
        let now = self.now();
        let keep_after = UtcMicros::from_unix_micros(now.as_unix_micros().saturating_sub(NOTE_KEPT_MICROS));
        self.store.put_guild_note(target, guild, link, now, NOTES_PER_GUILD, NOTES_PER_ACCOUNT, keep_after).map_err(store_err)
    }

    /// What was left for the signed-in account, newest first.
    pub fn my_guild_notes(&self, token: &Token) -> Result<Vec<cryptiom_storage::GuildNote>, ProtocolError> {
        let me = self.authenticate(token)?.account;
        let keep_after = self.now().as_unix_micros().saturating_sub(NOTE_KEPT_MICROS);
        Ok(self.store.guild_notes(&me).map_err(store_err)?.into_iter().filter(|n| n.at.as_unix_micros() >= keep_after).collect())
    }

    /// The signed-in account has found the guild: the notes about it are taken away.
    pub fn forget_guild_notes(&self, token: &Token, guild: &[u8; 16]) -> Result<(), ProtocolError> {
        let me = self.authenticate(token)?.account;
        self.store.delete_guild_notes(&me, guild).map_err(store_err)?;
        Ok(())
    }
}

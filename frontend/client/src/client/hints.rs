//! Finding a guild again after it moved, or its server went away, when this computer was not there for it.
//!
//! Three things work together, none of which needs the old server:
//! * **Notes.** Whoever moves a guild, or puts it back up, leaves a note about it at each member's own identity server (the one place a member always comes back to), and this
//!   computer reads them when it is back. A note is only a pointer: before this computer goes anywhere it checks the guild's own signed log at the place the note names: that it
//!   is the same guild, that it carries on from what this computer knows, and that it says it is the guild's home now. So a false note can send nobody anywhere.
//! * **Standby servers.** The guild's administrators list where it is to be put back up (`GuildFallbacks`). An administrator's computer that finds the guild's server gone for a
//!   week puts it up on the first standby that answers, from its own verified copy of the log, says so in the log, and leaves the notes. A member's computer that finds
//!   its server gone looks at the standbys itself.
//! * **Saying so.** Each guild shows whether its server answers, is gone, or moved (`standing`), and a person who knows where it went can point this computer there.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use cryptiom_guild_state::DeviceKeys;

use super::*;
use crate::guild::{LogCheck, compare_logs};

/// How long a guild's server may be gone before an administrator's computer puts it back up on a standby server.
const PUT_UP_AFTER: Duration = Duration::from_secs(7 * 86_400);
/// How often notes are read, and how often a guild's standby servers are tried.
const NOTES_EVERY: Duration = Duration::from_secs(300);
const STANDBY_EVERY: Duration = Duration::from_secs(3600);

/// What this computer remembers while it runs about looking for guilds.
#[derive(Default)]
pub(crate) struct Hints {
    notes_at: Option<Instant>,
    standby_tried: HashMap<GuildId, Instant>,
}

/// The log this computer holds was checked in full when it was fetched: replaying it here for what it says does not ask for the keys again.
struct Checked;

impl DeviceKeys for Checked {
    fn device_key(&self, _: &AccountRef, _: &cryptiom_core::DeviceId) -> Option<cryptiom_crypto_suite::sign::VerifyingKey> {
        None
    }

    fn trusts_unknown(&self) -> bool {
        true
    }
}

impl Client {
    /// What this computer's copy of the guild's log says now.
    pub(super) fn known_state(&self, gi: usize) -> Option<GuildState> {
        GuildState::from_log(self.guilds.get(gi)?.known_log.iter(), &Checked).ok()
    }

    /// The standby servers the guild lists.
    pub fn guild_fallbacks(&self, guild: &GuildId) -> Vec<String> {
        self.index(guild).ok().and_then(|gi| self.known_state(gi)).map(|s| s.fallbacks().to_vec()).unwrap_or_default()
    }

    /// Lists where the guild is to be put back up if its server goes away (administrators only; four at most, in the order to try; none takes the list away).
    pub fn set_guild_fallbacks(&mut self, guild: &GuildId, links: &[String]) -> Result<()> {
        let links: Vec<String> = links.iter().map(|l| l.trim().to_owned()).filter(|l| !l.is_empty()).collect();
        for l in &links {
            Enrollment::parse(l).map_err(|e| local(format!("\"{l}\" is not a link to a server: {e}")))?;
        }
        self.guild_event(guild, EventBody::GuildFallbacks { links })
    }

    // ---- leaving notes ----

    /// Leaves a note at each member's identity server (those on this account's own: that is the server this account can write to) saying the guild is at `link` now.
    pub(super) fn leave_notes(&mut self, guild: &GuildId, members: Vec<AccountRef>, link: &str) {
        let Ok(access) = self.fresh_access() else { return };
        let (mut left, mut tried) = (0usize, 0usize);
        for m in members.into_iter().filter(|m| *m != self.me.account && m.issuer == self.me.account.issuer) {
            tried += 1;
            match self.ident.note_guild(&access, m, guild.as_bytes(), link) {
                Ok(()) => left += 1,
                // Slowed down: the rest is left for the next administrator's computer that learns of the move.
                Err(ClientError::Server { code: ErrorCode::RateLimited, .. }) => break,
                Err(e) => tracing::debug!(error = %e, "could not leave a note for a member"),
            }
        }
        tracing::info!(left, tried, "left notes about where a guild is");
    }

    // ---- following ----

    /// Goes to the guild at `link`, if the place is what it says: the same guild, carrying on from what this computer knows, and saying it is the guild's home (or where
    /// it went on from there). Errors say why not, in words.
    pub fn reconnect_guild(&mut self, guild: &GuildId, link: &str) -> Result<()> {
        let gi = self.index(guild)?;
        self.follow_hint(gi, link.trim())
    }

    pub(super) fn follow_hint(&mut self, gi: usize, link: &str) -> Result<()> {
        let guild = live_mut!(self, gi).id;
        let mut next = Enrollment::parse(link).map_err(|e| local(format!("that is not a link to a server: {e}")))?;
        if next.installation_key == live_mut!(self, gi).server.installation_key {
            return Err(local("that is the server it is on already"));
        }
        // The guild may have moved on again from there: that is followed, a few steps at most.
        for _ in 0..4 {
            let (mut conn, session) = self.connect_guild(&next)?;
            let (state, log) = conn.state_with_log(&session, &guild, &mut self.ident, &mut self.peers)?;
            if !state.is_member(&self.me.account) {
                return Err(local("that server has the guild, but this account is not in it there"));
            }
            if compare_logs(&live_mut!(self, gi).known_log, &log) != LogCheck::Consistent {
                return Err(local("that server's history of the guild does not carry on from what this computer knows, so it was not trusted"));
            }
            match state.moved_to() {
                Some(m) if m.installation == next.installation_key => {
                    live_mut!(self, gi).moved = Some(m.clone());
                    return self.follow_guild_move(gi).map(|_| ());
                }
                Some(m) => {
                    next = Enrollment::parse(&m.to).map_err(local)?;
                    if next.installation_key != m.installation {
                        return Err(local("a link in the guild's history does not name the key it said"));
                    }
                }
                None => return Err(local("that server has the guild, but does not say it is the guild's home")),
            }
        }
        Err(local("the guild moved on too many times to follow"))
    }

    /// Reads the notes left for this account and follows those about guilds whose server does not answer (or is waiting to be followed). A note about a guild that is where it
    /// was is only cleared.
    pub(super) fn follow_notes(&mut self) {
        if self.hints.notes_at.is_some_and(|at| at.elapsed() < NOTES_EVERY) {
            return;
        }
        // Only when something needs finding: a computer whose guilds all answer does not ask its identity server every few minutes.
        if self.guilds.iter().all(|g| g.standing() == Standing::Fine) {
            return;
        }
        self.hints.notes_at = Some(Instant::now());
        let Ok(access) = self.fresh_access() else { return };
        let Ok(notes) = self.ident.guild_notes(&access) else { return };
        for (guild, link, _) in notes {
            let id = GuildId::from_bytes(guild);
            let Ok(gi) = self.index(&id) else { continue };
            if self.guilds.get(gi).is_none_or(|g| g.standing() == Standing::Fine) {
                continue;
            }
            match self.follow_hint(gi, &link) {
                Ok(()) => {
                    let _ = self.ident.forget_guild_notes(&access, &guild);
                    break;
                }
                Err(e) => tracing::debug!(error = %e, "a note about a guild could not be followed yet"),
            }
        }
    }

    // ---- putting a guild back up ----

    /// Puts the guild up on the server at `link` from this computer's copy of its log, when its own server is gone (administrators only): the log is handed to the new server,
    /// which replays it; the log says the guild is there now; every channel gets a fresh epoch there; this computer goes there; and each member is left a note. Messages that
    /// were only on the old server are not on the new one: everyone keeps what they had read. If it stops partway, doing it again carries on.
    pub fn rehost_guild(&mut self, guild: &GuildId, link: &str) -> Result<()> {
        let gi = self.index(guild)?;
        let target = Enrollment::parse(link.trim()).map_err(|e| local(format!("that is not a link to a server: {e}")))?;
        if target.installation_key == live_mut!(self, gi).server.installation_key {
            return Err(local("that is the server the guild is on already"));
        }
        let known = self.known_state(gi).ok_or_else(|| local("this computer has no copy of the guild's history to put it up from"))?;
        if !known.base_permissions(&self.me.account).contains(Permissions::ADMINISTRATOR) {
            return Err(local("only someone with the Administrator permission can put a guild up on a new server"));
        }
        let log = live_mut!(self, gi).known_log.clone();
        let (mut new, session) = self.connect_guild(&target)?;
        let installation = new.key().to_bytes();
        new.import_begin(&session, &log)?;
        let mut state = new.state(&session, guild, &mut self.ident, &mut self.peers)?;
        if !state.moved_to().is_some_and(|m| m.installation == installation) {
            new.submit_event(&session, &self.me, &state, EventBody::GuildMoved { to: target.to_link(), installation, renumbered: true })?;
            state = new.state(&session, guild, &mut self.ident, &mut self.peers)?;
        }
        // The new server has no handshakes or epoch records: each channel moves to a new epoch published there, which everyone carries on from.
        {
            let Self { guilds, dev, me, .. } = self;
            let g = guilds.get_mut(gi).ok_or_else(|| local("the guild is gone"))?;
            for ch in &mut g.channels {
                if ch.session.is_removed() {
                    continue;
                }
                ch.session.restart_numbering();
                if let Err(e) = new.rekey_channel(&session, me, dev, &state, &mut ch.session) {
                    tracing::warn!(error = %e, channel = %ch.name, "could not give a channel a new epoch on the new server");
                }
            }
        }
        let moved = state.moved_to().cloned().ok_or_else(|| local("the new server's log does not say the guild is there"))?;
        let members: Vec<AccountRef> = state.members().copied().collect();
        live_mut!(self, gi).moved = Some(moved);
        self.follow_guild_move(gi)?;
        self.leave_notes(guild, members, &target.to_link());
        Ok(())
    }

    /// Once in a while: an administrator's computer finds a guild's server gone for long and puts the guild up on the first standby server that answers; any member's computer
    /// looks at the standbys for a guild whose server is gone, in case an administrator has.
    pub(super) fn tend_standby(&mut self) {
        let now = UtcMicros::now().as_unix_micros();
        for gi in 0..self.guilds.len() {
            let Some((id, standing, name)) = self.guilds.get(gi).map(|g| (g.id, g.standing(), g.name.clone())) else { continue };
            let since = match standing {
                Standing::Unreachable { since, last_ok } => if last_ok > 0 { last_ok } else { since },
                Standing::Gone { last_ok } => last_ok,
                _ => continue,
            };
            if self.hints.standby_tried.get(&id).is_some_and(|at| at.elapsed() < STANDBY_EVERY) {
                continue;
            }
            let Some(state) = self.known_state(gi) else { continue };
            let links = state.fallbacks().to_vec();
            if links.is_empty() {
                continue;
            }
            self.hints.standby_tried.insert(id, Instant::now());
            // Another administrator may have done it already (or someone follows a note): that is followed first, by every computer.
            if links.iter().any(|l| self.follow_hint(gi, l).is_ok()) {
                continue;
            }
            // Putting it up needs the server gone for long, and this computer's own connection to be fine (another server and the identity server answer): a computer that
            // is off the network for a week must not decide that every guild it is in is gone.
            let long_enough = since > 0 && now - since >= i64::try_from(PUT_UP_AFTER.as_micros()).unwrap_or(i64::MAX);
            let administrator = state.base_permissions(&self.me.account).contains(Permissions::ADMINISTRATOR);
            if !long_enough || !administrator || !self.network_is_fine() {
                continue;
            }
            for link in links {
                match self.rehost_guild(&id, &link) {
                    Ok(()) => {
                        self.notices.push(format!("{name}'s server stopped answering, so it was put back up on a standby server. Its members are told where, and are taken there when they come back."));
                        break;
                    }
                    Err(e) => tracing::debug!(error = %e, "could not put a guild up on a standby server"),
                }
            }
        }
    }

    /// Whether this computer can reach its own identity server just now.
    fn network_is_fine(&mut self) -> bool {
        self.fresh_access().ok().is_some_and(|access| self.ident.team_me(&access).is_ok())
    }
}

// ---- for tests ----

impl Client {
    /// For tests: makes the guild's server look as if it has not answered for `days`.
    #[doc(hidden)]
    pub fn pretend_server_gone_for_test(&mut self, guild: &GuildId, days: i64) {
        if let Some(g) = self.guilds.iter_mut().find(|g| g.id == *guild) {
            let then = UtcMicros::now().as_unix_micros() - days * 86_400_000_000;
            g.reach.last_ok = then;
            g.reach.failing_since = then;
        }
        self.hints.standby_tried.clear();
    }

    /// For tests: takes away the notes left at this account's identity server about a guild.
    #[doc(hidden)]
    pub fn forget_notes_for_test(&mut self, guild: &GuildId) {
        if let Ok(access) = self.fresh_access() {
            let _ = self.ident.forget_guild_notes(&access, guild.as_bytes());
        }
    }
}

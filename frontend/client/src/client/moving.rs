//! Moving a guild to another server, and following a guild that moved.
//!
//! An Administrator moves a guild (the Administrator permission is all it takes: no owner is needed). Everything the old server held is ciphertext or public: the signed log,
//! the sealed messages and files, the key groups' public parts. This computer reads it out of the old server and puts it into the new one, and the members' computers follow by
//! themselves, each after checking the whole log for itself and finding that the new server holds it up to the event that moved the guild. Invites made before the move name
//! the old server and stop working; the people already in the guild lose nothing.

use std::io::Seek;

use cryptiom_messaging::TransferItem;

use super::*;
use super::live::Reach;

/// What a move carried over.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MoveReport {
    /// Messages kept at their places (a message that was deleted keeps its place too, without its words).
    pub messages: usize,
    pub files: usize,
}

impl Client {
    /// Moves `guild` to the server at `to_link` (an enrollment link, like the one used to start a server there). Does everything: says so in the guild's log (after which the
    /// old server takes nothing new), copies what the old server holds to the new one, and then follows the guild there. If it stops partway (the new server went away, say),
    /// call it again: what was already copied is not copied twice.
    pub fn move_guild(&mut self, guild: &GuildId, to_link: &str) -> Result<MoveReport> {
        let gi = self.index(guild)?;
        let target = Enrollment::parse(to_link).map_err(local)?;
        let from = live_mut!(self, gi).server.clone();
        if target.installation_key == from.installation_key {
            return Err(local("the guild is already on that server"));
        }
        let (mut old, old_session) = self.connect_guild(&from)?;
        let (mut state, mut log) = old.state_with_log(&old_session, guild, &mut self.ident, &mut self.peers)?;
        if !state.base_permissions(&self.me.account).contains(Permissions::ADMINISTRATOR) {
            return Err(local("only someone with the Administrator permission can move a server"));
        }
        let (mut new, new_session) = self.connect_guild(&target)?;
        let installation = new.key().to_bytes();
        // Said first: from here the old server takes nothing new, so nothing can be written after what is copied.
        if !state.moved_to().is_some_and(|m| m.installation == installation) {
            old.submit_event(&old_session, &self.me, &state, EventBody::GuildMoved { to: target.to_link(), installation, renumbered: false })?;
            (state, log) = old.state_with_log(&old_session, guild, &mut self.ident, &mut self.peers)?;
        }
        debug_assert!(state.moved_to().is_some());
        new.import_begin(&new_session, &log)?;
        let mut report = MoveReport::default();
        let mut cursor: Vec<u8> = vec![];
        loop {
            let page = old.export_page(&old_session, guild, &cursor)?;
            new.import_page(&new_session, guild, &page)?;
            for item in &page.items {
                match item {
                    TransferItem::Message(m) if m.envelope.is_some() => report.messages += 1,
                    TransferItem::Blob(blob) => {
                        // Through a file that is not named and goes away when it is closed: the bytes are ciphertext, and nothing is held whole.
                        let mut file = tempfile::tempfile().map_err(local)?;
                        old.export_file(&old_session, guild, &blob.id, &mut file, blob.len)?;
                        file.rewind().map_err(local)?;
                        new.import_file(&new_session, guild, blob, &mut file)?;
                        report.files += 1;
                    }
                    _ => {}
                }
            }
            match page.next {
                Some(next) => cursor = next,
                None => break,
            }
        }
        // This computer follows like every other one will.
        live_mut!(self, gi).moved = state.moved_to().cloned();
        self.follow_guild_move(gi)?;
        Ok(report)
    }

    /// The link of the server a guild is on now.
    pub fn guild_server(&self, guild: &GuildId) -> Option<String> {
        self.guilds.iter().find(|g| g.id == *guild).map(|g| g.server_link())
    }

    /// If the guild's server said it moved, goes there: checks that the link names the key it says, that the new server holds the guild's log and that its log (checked in
    /// full, here) holds the move and agrees with everything seen before, then keeps that server from now on. `Ok(false)` when the guild has not moved. An error means it
    /// cannot be followed yet (the new server is not up, or has not got the guild yet): the guild stays as it is and the next look tries again.
    pub(super) fn follow_guild_move(&mut self, gi: usize) -> Result<bool> {
        use crate::guild::{LogCheck, compare_logs};
        let Some(moved) = live_mut!(self, gi).moved.clone() else { return Ok(false) };
        let (guild, name) = (live_mut!(self, gi).id, live_mut!(self, gi).name.clone());
        let target = Enrollment::parse(&moved.to).map_err(local)?;
        if target.installation_key != moved.installation {
            return Err(local("the link the guild moved to does not name the key the move said"));
        }
        let (mut conn, session) = self.connect_guild(&target)?;
        let (state, log) = conn.state_with_log(&session, &guild, &mut self.ident, &mut self.peers)?;
        if state.moved_to() != Some(&moved) {
            return Err(local("the new server does not have the guild's log up to the move yet"));
        }
        if !state.is_member(&self.me.account) {
            return Err(local("the new server's log does not have this account in the guild"));
        }
        if compare_logs(&live_mut!(self, gi).known_log, &log) != LogCheck::Consistent {
            return Err(local("the new server's history does not match what this computer saw before, so the guild was not followed"));
        }
        let (members, administrator): (Vec<AccountRef>, bool) = (state.members().copied().collect(), state.base_permissions(&self.me.account).contains(Permissions::ADMINISTRATOR));
        let link = target.to_link();
        let g = live_mut!(self, gi);
        g.server = target;
        g.conn = Some((conn, session));
        g.known_log = log;
        g.warning = None;
        g.moved = None;
        g.reach = Reach { last_ok: UtcMicros::now().as_unix_micros(), ..Reach::default() };
        // The new server restarted the numbering: every channel is read from its start there.
        if moved.renumbered {
            for ch in &mut g.channels {
                ch.session.restart_numbering();
            }
        }
        // Whoever administers the guild and learns of the move helps it be found: the members are left a note (those on this account's own identity server).
        if administrator {
            self.leave_notes(&guild, members, &link);
        }
        self.notices.push(format!("{} moved to a new server. This computer went with it; your messages and keys are as they were.", if name.is_empty() { "A server you are in" } else { &name }));
        self.save()?;
        Ok(true)
    }
}

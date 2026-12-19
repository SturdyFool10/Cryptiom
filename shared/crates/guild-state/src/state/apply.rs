//! Applying an event to the state, by what it is about.

use super::*;

mod channels;
mod content;
mod invites;
mod keys;
mod members;
mod roles;

impl GuildState {
    pub(super) fn validate_and_apply(&mut self, ev: &GuildEvent, keys: &dyn DeviceKeys) -> Result<(), GuildError> {
        let author = ev.author;
        // Events by someone who is not (yet) a member: only these two may do that.
        if matches!(ev.body, EventBody::JoinRequest { .. } | EventBody::Admission { .. } | EventBody::AccountMove { .. }) {
            if self.members.contains_key(&author) {
                return Err(GuildError::AlreadyMember);
            }
            if self.banned.contains(&author) {
                return Err(GuildError::Banned);
            }
        } else {
            self.require_member(&author)?;
        }

        if matches!(ev.body, EventBody::GuildCreate { .. }) {
            return Err(GuildError::Conflict("guild_create is only valid as the first event"));
        }
        let parts: [fn(&mut GuildState, &GuildEvent, &dyn DeviceKeys, AccountRef) -> Result<bool, GuildError>; 6] = [GuildState::apply_channels, GuildState::apply_content, GuildState::apply_invites, GuildState::apply_keys, GuildState::apply_members, GuildState::apply_roles];
        for part in parts {
            if part(self, ev, keys, author)? {
                return Ok(());
            }
        }
        Err(GuildError::Conflict("an event of a kind this guild does not know"))
    }
}

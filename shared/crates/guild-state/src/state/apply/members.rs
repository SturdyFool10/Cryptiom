//! Events about who is in the guild.

use super::*;

impl GuildState {
    /// Applies the event if it is one of these kinds (after the checks every event passes); says whether it was.
    #[allow(unused_variables)]
    pub(in crate::state) fn apply_members(&mut self, ev: &GuildEvent, keys: &dyn DeviceKeys, author: AccountRef) -> Result<bool, GuildError> {
        match &ev.body {
            EventBody::ArkPin { genesis } => {
                if self.pins.contains_key(&author) {
                    return Err(GuildError::Conflict("an account log is pinned once"));
                }
                self.pins.insert(author, *genesis);
            }

            EventBody::AccountMove { from, log } => {
                if !self.members.contains_key(from) {
                    return Err(GuildError::TargetNotMember);
                }
                let pinned = self.pins.get(from).ok_or(GuildError::Conflict("that member never pinned an account log, so a move cannot be checked"))?;
                let events = log.iter().map(|b| LogEvent::decode(b)).collect::<Result<Vec<_>, _>>().map_err(|_| GuildError::Conflict("the account log does not decode"))?;
                let proof = AccountKeyLog::from_events(events).map_err(|_| GuildError::Conflict("the account log does not verify"))?;
                if proof.genesis_hash() != *pinned {
                    return Err(GuildError::Conflict("that is not the account log the member pinned"));
                }
                if proof.moved_to() != Some(author) {
                    return Err(GuildError::Conflict("the account log does not say it moved to the author"));
                }
                self.rehome(from, &author);
            }

            EventBody::Leave => {
                if author == self.owner {
                    return Err(GuildError::OwnerRestricted);
                }
                self.remove_member(&author);
            }

            EventBody::Remove { target } => {
                self.require(&author, Permissions::KICK)?;
                self.require_member_target(target)?;
                self.check_outranks(&author, target)?;
                self.refuse_unrotated(target)?;
                self.remove_member(target);
            }

            EventBody::Ban { target } => {
                self.require(&author, Permissions::BAN)?;
                if self.members.contains_key(target) {
                    self.check_outranks(&author, target)?;
                    self.refuse_unrotated(target)?;
                } else if *target == self.owner {
                    return Err(GuildError::OwnerRestricted);
                }
                self.remove_member(target);
                self.banned.insert(*target);
            }

            EventBody::RemoveRotated { target, rotations } => {
                self.require(&author, Permissions::KICK)?;
                self.require_member_target(target)?;
                self.check_outranks(&author, target)?;
                self.check_rotations(&author, target, rotations)?;
                self.remove_member(target);
            }

            EventBody::BanRotated { target, rotations } => {
                self.require(&author, Permissions::BAN)?;
                if self.members.contains_key(target) {
                    self.check_outranks(&author, target)?;
                    self.check_rotations(&author, target, rotations)?;
                } else if *target == self.owner {
                    return Err(GuildError::OwnerRestricted);
                }
                self.remove_member(target);
                self.banned.insert(*target);
            }

            EventBody::Unban { target } => {
                self.require(&author, Permissions::BAN)?;
                if !self.banned.remove(target) {
                    return Err(GuildError::NotFound("ban"));
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

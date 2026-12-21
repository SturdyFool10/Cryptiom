//! Events about who is in the guild.

use super::*;

impl GuildState {
    /// Applies the event if it is one of these kinds (after the checks every event passes); says whether it was.
    #[allow(unused_variables)]
    pub(in crate::state) fn apply_members(&mut self, ev: &GuildEvent, keys: &dyn DeviceKeys, author: AccountRef) -> Result<bool, GuildError> {
        match &ev.body {
            EventBody::ArkPin { genesis } => self.apply_ark_pin(genesis, author)?,
            EventBody::AccountMove { from, log } => self.apply_account_move(from, log, author)?,
            EventBody::Leave => self.apply_leave(author)?,
            EventBody::Remove { target } => self.apply_remove(target, author)?,
            EventBody::Ban { target } => self.apply_ban(target, author)?,
            EventBody::RemoveRotated { target, rotations } => self.apply_remove_rotated(target, rotations, author)?,
            EventBody::BanRotated { target, rotations } => self.apply_ban_rotated(target, rotations, author)?,
            EventBody::Unban { target } => self.apply_unban(target, author)?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// The effect of a `ArkPin` event, once the checks every event passes are done.
    fn apply_ark_pin(&mut self, genesis: &[u8; 32], author: AccountRef) -> Result<(), GuildError> {
        if self.pins.contains_key(&author) {
            return Err(GuildError::Conflict("an account log is pinned once"));
        }
        self.pins.insert(author, *genesis);
        Ok(())
    }

    /// The effect of a `AccountMove` event, once the checks every event passes are done.
    fn apply_account_move(&mut self, from: &AccountRef, log: &Vec<Vec<u8>>, author: AccountRef) -> Result<(), GuildError> {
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
        Ok(())
    }

    /// The effect of a `Leave` event, once the checks every event passes are done.
    fn apply_leave(&mut self, author: AccountRef) -> Result<(), GuildError> {
        if author == self.owner {
            return Err(GuildError::OwnerRestricted);
        }
        self.remove_member(&author);
        Ok(())
    }

    /// The effect of a `Remove` event, once the checks every event passes are done.
    fn apply_remove(&mut self, target: &AccountRef, author: AccountRef) -> Result<(), GuildError> {
        self.require(&author, Permissions::KICK)?;
        self.require_member_target(target)?;
        self.check_outranks(&author, target)?;
        self.refuse_unrotated(target)?;
        self.remove_member(target);
        Ok(())
    }

    /// The effect of a `Ban` event, once the checks every event passes are done.
    fn apply_ban(&mut self, target: &AccountRef, author: AccountRef) -> Result<(), GuildError> {
        self.require(&author, Permissions::BAN)?;
        if self.members.contains_key(target) {
            self.check_outranks(&author, target)?;
            self.refuse_unrotated(target)?;
        } else if *target == self.owner {
            return Err(GuildError::OwnerRestricted);
        }
        self.remove_member(target);
        self.banned.insert(*target);
        Ok(())
    }

    /// The effect of a `RemoveRotated` event, once the checks every event passes are done.
    fn apply_remove_rotated(&mut self, target: &AccountRef, rotations: &Vec<(ChannelId, u64)>, author: AccountRef) -> Result<(), GuildError> {
        self.require(&author, Permissions::KICK)?;
        self.require_member_target(target)?;
        self.check_outranks(&author, target)?;
        self.check_rotations(&author, target, rotations)?;
        self.remove_member(target);
        Ok(())
    }

    /// The effect of a `BanRotated` event, once the checks every event passes are done.
    fn apply_ban_rotated(&mut self, target: &AccountRef, rotations: &Vec<(ChannelId, u64)>, author: AccountRef) -> Result<(), GuildError> {
        self.require(&author, Permissions::BAN)?;
        if self.members.contains_key(target) {
            self.check_outranks(&author, target)?;
            self.check_rotations(&author, target, rotations)?;
        } else if *target == self.owner {
            return Err(GuildError::OwnerRestricted);
        }
        self.remove_member(target);
        self.banned.insert(*target);
        Ok(())
    }

    /// The effect of a `Unban` event, once the checks every event passes are done.
    fn apply_unban(&mut self, target: &AccountRef, author: AccountRef) -> Result<(), GuildError> {
        self.require(&author, Permissions::BAN)?;
        if !self.banned.remove(target) {
            return Err(GuildError::NotFound("ban"));
        }
        Ok(())
    }
}

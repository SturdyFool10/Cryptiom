//! The key the guild's names are sealed under.

use super::*;

impl GuildState {
    /// Applies the event if it is one of these kinds (after the checks every event passes); says whether it was.
    #[allow(unused_variables)]
    pub(in crate::state) fn apply_keys(&mut self, ev: &GuildEvent, keys: &dyn DeviceKeys, author: AccountRef) -> Result<bool, GuildError> {
        match &ev.body {
            EventBody::NameKey { epoch, wraps } => self.apply_name_key(epoch, wraps, author)?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// The effect of a `NameKey` event, once the checks every event passes are done.
    fn apply_name_key(&mut self, epoch: &u32, wraps: &Vec<NameWrap>, author: AccountRef) -> Result<(), GuildError> {
        if !self.members.contains_key(&author) {
            return Err(GuildError::NotMember);
        }
        if wraps.is_empty() || wraps.len() > MAX_NAME_WRAPS || wraps.iter().any(|w| !self.members.contains_key(&w.account)) {
            return Err(GuildError::Conflict("a name key goes to between one and 48 devices, all of members"));
        }
        if *epoch == self.name_epoch.saturating_add(1) {
            // A new key. The first one, and one that replaces a key after someone was removed, need the right to run the guild or to moderate; one that replaces
            // a key a departed member still holds may be made by anyone, since nobody else can.
            let moderator = self.base_permissions(&author).intersects(Permissions::MANAGE_GUILD | Permissions::KICK | Permissions::BAN | Permissions::ADMINISTRATOR);
            let replaces_stale = self.name_epoch > 0 && self.name_key_stale();
            if !(moderator || replaces_stale) {
                return Err(GuildError::MissingPermission(Permissions::MANAGE_GUILD));
            }
            self.name_epoch = *epoch;
            self.name_holders.clear();
            self.name_wraps.clear();
        } else if *epoch != self.name_epoch || self.name_epoch == 0 {
            return Err(GuildError::Conflict("that is not the current name key or the next one"));
        }
        for w in wraps {
            self.name_holders.insert(w.account);
            let copies = self.name_wraps.entry(w.device).or_default();
            copies.push(w.clone());
            if copies.len() > MAX_NAME_WRAPS_PER_DEVICE {
                copies.remove(0);
            }
        }
        Ok(())
    }
}

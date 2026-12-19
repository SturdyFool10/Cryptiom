//! The rule that a removal must follow a key rotation.

use super::*;

impl GuildState {
    /// A bare `remove`/`ban` is only valid when there are no keys to rotate (the target can view no channel that
    /// has a key schedule). Otherwise the rotated forms are the only way to cut someone's access, so access can
    /// never be cut before the keys have moved on.
    pub(super) fn refuse_unrotated(&self, target: &AccountRef) -> Result<(), GuildError> {
        let has_keys = self.shards.keys().any(|(c, shard)| *shard == 0 && self.channels.contains_key(c) && self.permissions_in(target, c).contains(Permissions::VIEW_CHANNEL));
        if has_keys { Err(GuildError::Conflict("use remove_rotated or ban_rotated: the keys must be rotated before access is cut")) } else { Ok(()) }
    }

    /// A removal must follow a key rotation: for every channel with a key schedule that `target` can view,
    /// the remover committed exactly the listed (current) shard epoch, and nothing listed is stale or invented.
    pub(super) fn check_rotations(&self, author: &AccountRef, target: &AccountRef, rotations: &[(ChannelId, u64)]) -> Result<(), GuildError> {
        const MSG: &str = "a removal must follow a key rotation by the remover for every channel the target could view";
        for (channel, rec) in self.shards.iter().filter(|((_, shard), _)| *shard == 0).map(|((c, _), r)| (c, r)) {
            let listed = rotations.iter().find(|(c, _)| c == channel);
            let viewable = self.channels.contains_key(channel) && self.permissions_in(target, channel).contains(Permissions::VIEW_CHANNEL);
            match listed {
                Some((_, epoch)) if *epoch == rec.shard_epoch && rec.committed_by == *author => {}
                Some(_) => return Err(GuildError::Conflict(MSG)),
                None if viewable => return Err(GuildError::Conflict(MSG)),
                None => {}
            }
        }
        // Nothing listed for a channel that has no key schedule.
        if rotations.iter().any(|(c, _)| !self.shards.contains_key(&(*c, 0))) {
            return Err(GuildError::Conflict(MSG));
        }
        // The key the guild's names are sealed under is replaced too, leaving the target out: a copy of the current one for them would read every name from now on.
        if self.name_epoch > 0 && self.name_holders.contains(target) {
            return Err(GuildError::Conflict("a removal must follow a replacement of the name key that leaves the target out"));
        }
        Ok(())
    }
}

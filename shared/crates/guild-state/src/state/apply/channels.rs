//! Events about channels and their key schedules.

use super::*;

impl GuildState {
    /// Applies the event if it is one of these kinds (after the checks every event passes); says whether it was.
    #[allow(unused_variables)]
    pub(in crate::state) fn apply_channels(&mut self, ev: &GuildEvent, keys: &dyn DeviceKeys, author: AccountRef) -> Result<bool, GuildError> {
        match &ev.body {
            EventBody::ChannelUpsert { channel } => {
                // Managing channels is judged where the channel is (and where it is going): a category can grant it to people
                // who do not hold it server-wide, for the channels inside that category only.
                if let Some(existing) = self.channels.get(&channel.id) {
                    self.require_manage_in(&author, Some(&existing.id))?;
                }
                self.require_manage_under(&author, channel.parent.as_ref())?;
                let held = self.base_permissions(&author);
                if channel.overwrites.iter().any(|o| !held.contains(o.allow)) {
                    return Err(GuildError::CannotGrant);
                }
                // Companions are the state machine's to create; a client cannot forge or edit one.
                if channel.attached_to.is_some() || self.channels.get(&channel.id).is_some_and(|c| c.attached_to.is_some()) {
                    return Err(GuildError::Conflict("an attached text channel is managed through its voice channel"));
                }
                if self.channels.get(&channel.id).is_some_and(|c| c.kind != channel.kind) {
                    return Err(GuildError::Conflict("a channel's kind cannot change"));
                }
                if let Some(parent) = &channel.parent {
                    let p = self.channels.get(parent).ok_or(GuildError::NotFound("parent category"))?;
                    if p.kind != ChannelKind::Category || channel.kind == ChannelKind::Category {
                        return Err(GuildError::Conflict("the parent must be a category, and categories do not nest"));
                    }
                }
                if channel.user_limit != 0 && !channel.kind.is_voice() {
                    return Err(GuildError::Conflict("only voice and stage channels have a user limit"));
                }
                if channel.expire_secs != 0 {
                    use cryptiom_constants::shared::guild_state::channel::{EXPIRE_LIMIT_SECS, EXPIRE_MIN_SECS};
                    if !(EXPIRE_MIN_SECS..EXPIRE_LIMIT_SECS).contains(&channel.expire_secs) {
                        return Err(GuildError::Conflict("messages may live for at least a minute and less than six months"));
                    }
                    if channel.kind == ChannelKind::Category {
                        return Err(GuildError::Conflict("a category has no messages to expire"));
                    }
                }
                if channel.kind == ChannelKind::Category && channel.nsfw {
                    return Err(GuildError::Conflict("a category has no nsfw flag"));
                }
                if let Some(companion) = channel.companion() {
                    self.channels.insert(companion.id, companion);
                }
                self.channels.insert(channel.id, channel.clone());
            }

            EventBody::ChannelDelete { channel_id } => {
                self.require_manage_in(&author, self.channels.contains_key(channel_id).then_some(channel_id))?;
                let ch = self.channels.get(channel_id).ok_or(GuildError::NotFound("channel"))?.clone();
                if ch.attached_to.is_some() {
                    return Err(GuildError::Conflict("delete the voice channel; its attached text channel goes with it"));
                }
                let mut gone = vec![*channel_id];
                if ch.kind.is_voice() {
                    gone.push(crate::model::companion_id(channel_id));
                }
                if ch.kind == ChannelKind::Category {
                    // Children (and companions) stay, un-categorised.
                    self.channels.values_mut().filter(|c| c.parent == Some(*channel_id)).for_each(|c| c.parent = None);
                }
                for id in &gone {
                    self.channels.remove(id);
                }
                self.shards.retain(|(c, _), _| !gone.contains(c));
                self.webhooks.values_mut().filter(|w| gone.contains(&w.webhook.channel_id)).for_each(|w| w.revoked = true);
            }

            EventBody::ChannelsMove { moves } => {
                if moves.is_empty() || moves.len() > crate::event::MAX_CHANNEL_MOVES {
                    return Err(GuildError::Conflict("a move lists between 1 and 500 channels"));
                }
                let mut seen = std::collections::HashSet::new();
                for m in moves {
                    if !seen.insert(m.channel_id) {
                        return Err(GuildError::Conflict("a channel is listed twice in one move"));
                    }
                    let ch = self.channels.get(&m.channel_id).ok_or(GuildError::NotFound("channel"))?;
                    if ch.attached_to.is_some() {
                        return Err(GuildError::Conflict("a voice channel's attached text channel moves with it"));
                    }
                    if let Some(parent) = &m.parent {
                        let p = self.channels.get(parent).ok_or(GuildError::NotFound("parent category"))?;
                        if p.kind != ChannelKind::Category || ch.kind == ChannelKind::Category {
                            return Err(GuildError::Conflict("the parent must be a category, and categories do not nest"));
                        }
                    }
                    // Allowed where it is now, and where it is going.
                    self.require_manage_in(&author, Some(&m.channel_id))?;
                    self.require_manage_under(&author, m.parent.as_ref())?;
                }
                for m in moves {
                    let companion = self.channels.get(&m.channel_id).filter(|c| c.kind.is_voice()).map(|_| crate::model::companion_id(&m.channel_id));
                    for id in std::iter::once(m.channel_id).chain(companion) {
                        if let Some(c) = self.channels.get_mut(&id) {
                            c.parent = m.parent;
                            c.position = m.position;
                        }
                    }
                }
            }

            EventBody::ShardCommit { channel_id, shard_id, shard_epoch, tree_hash, ces_commit, root_key } => {
                if !self.channels.contains_key(channel_id) {
                    return Err(GuildError::NotFound("channel"));
                }
                if !self.permissions_in(&author, channel_id).contains(Permissions::VIEW_CHANNEL) {
                    return Err(GuildError::MissingPermission(Permissions::VIEW_CHANNEL));
                }
                if self.shards.get(&(*channel_id, *shard_id)).is_some_and(|old| *shard_epoch < old.shard_epoch) {
                    return Err(GuildError::Conflict("shard epoch went backwards"));
                }
                self.shards.insert(
                    (*channel_id, *shard_id),
                    ShardRecord { shard_epoch: *shard_epoch, tree_hash: *tree_hash, ces_commit: *ces_commit, root_key: *root_key, committed_by: author },
                );
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
}

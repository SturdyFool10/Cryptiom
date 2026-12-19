//! A channel's key group: making it, joining it, taking people out of it.

use super::*;

impl<T: Transport> GuildServer<T> {
    // ---- channels ---------------------------------------------------------------------------------

    pub(super) fn path(guild: &GuildId, channel: &ChannelId, rest: &str) -> String {
        format!("/v1/guilds/{}/channels/{}/{rest}", hex(guild.as_bytes()), hex(channel.as_bytes()))
    }

    /// Publishes this epoch: the shard's public key in a signed guild event, the sealed epoch record, and the
    /// GroupInfo newcomers use to join without anyone online.
    pub(super) fn publish_epoch(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, state: &GuildState, ch: &ChannelSession) -> Result<()> {
        let epoch = ch.group.epoch();
        let ces = &ch.epochs.get(&epoch).ok_or_else(|| local(format!("this device has no keys for epoch {epoch} of the channel, so it cannot publish it")))?.ces;
        let (_, root_pk) = ch.group.shard_root_keypair(dev).map_err(local)?;
        let group_info = ch.group.group_info(dev).map_err(local)?;
        let tree_hash = cryptiom_crypto_suite::hash::sha256(&group_info);
        // The shard commit carries no ces_commit: the epoch record that follows is what advances the epoch.
        self.submit_event(s, me, state, EventBody::ShardCommit { channel_id: ch.channel, shard_id: 0, shard_epoch: epoch, tree_hash, ces_commit: None, root_key: Some(root_pk.to_bytes()) })?;
        let rec = ChannelEpochRecord::build(&me.device, me.account, ces, ch.channel, epoch, UtcMicros::now(), vec![ShardTarget { shard_id: 0, shard_epoch: epoch, tree_hash, recipients: Recipients::Root(root_pk) }]).map_err(local)?;
        check(self.call("POST", &Self::path(&ch.guild, &ch.channel, "epochs"), Some(&s.token), &rec.encode())?, &[201])?;
        check(self.call("PUT", &Self::path(&ch.guild, &ch.channel, &format!("group-info/{epoch}")), Some(&s.token), &group_info)?, &[201])?;
        Ok(())
    }

    /// Starts a channel's key schedule: a new MLS group with this device as its only member.
    pub fn open_channel(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, state: &GuildState, channel: ChannelId) -> Result<ChannelSession> {
        let group = dev.create_group(channel).map_err(local)?;
        let mut ch = ChannelSession::new(state.guild_id(), channel, group, dev, me)?;
        self.publish_epoch(s, me, dev, state, &ch)?;
        ch.mls_pos = 0;
        Ok(ch)
    }

    /// Joins an existing channel by external commit, citing the admission at `admission_seq`. `state` must be
    /// fresh enough to include that admission.
    #[allow(clippy::too_many_arguments)] // the session, identity, MLS device and peers are all genuinely needed
    pub fn join_channel(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, peers: &PeerKeys, state: &GuildState, channel: ChannelId, admission_seq: u64) -> Result<ChannelSession> {
        let r = check(self.call("GET", &Self::path(&state.guild_id(), &channel, "group-info"), Some(&s.token), &[])?, &[200])?;
        let v = dec(&r.body)?;
        let info = v.get(1).and_then(Value::as_bytes).ok_or_else(|| ClientError::BadReply("group info".into()))?.to_vec();
        let (group, commit) = dev.external_join(&info, &admission_ref(&me.account, admission_seq), &|c| peers.check_cert(c)).map_err(|e| local(format!("could not join the channel: {e}")))?;
        let r = check(self.call("POST", &Self::path(&state.guild_id(), &channel, "mls"), Some(&s.token), &commit)?, &[201])?;
        let seq = dec(&r.body)?.get(0).and_then(Value::as_u64).ok_or_else(|| ClientError::BadReply("seq".into()))?;
        let mut ch = ChannelSession::new(state.guild_id(), channel, group, dev, me)?;
        // Handshake messages up to and including our own commit predate this device's membership.
        ch.mls_pos = seq;
        self.publish_epoch(s, me, dev, state, &ch)?;
        Ok(ch)
    }

    /// Takes every device of `target` out of the channel's MLS group, so they cannot derive any later epoch's
    /// keys (RFC 0001 section 9.5). Posts the commits and publishes the new epoch. Returns whether anything changed.
    #[allow(clippy::too_many_arguments)]
    pub fn remove_from_channel(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, peers: &PeerKeys, state: &GuildState, ch: &mut ChannelSession, target: &AccountRef) -> Result<bool> {
        self.sync_channel(s, me, dev, peers, state, ch)?;
        let in_group = ch.group.members(&|_| true).map_err(local)?;
        let doomed: Vec<DeviceId> = in_group.into_iter().filter(|d| peers.log_of(target).is_some_and(|l| l.devices().any(|e| &e.cert.device_id == d))).collect();
        if doomed.is_empty() {
            // Nothing of theirs to remove here, but the removal still needs this channel's keys to have been
            // rotated by the remover (so the guild event can prove it): a plain key update does that.
            let commit = ch.group.refresh(dev).map_err(local)?;
            let r = check(self.call("POST", &Self::path(&ch.guild, &ch.channel, "mls"), Some(&s.token), &commit)?, &[201])?;
            ch.mls_pos = dec(&r.body)?.get(0).and_then(Value::as_u64).ok_or_else(|| ClientError::BadReply("seq".into()))?;
            ch.new_epoch(dev, me)?;
            self.publish_epoch(s, me, dev, state, ch)?;
            return Ok(false);
        }
        for d in doomed {
            let commit = ch.group.remove(dev, &d, &|_| true).map_err(local)?;
            let r = check(self.call("POST", &Self::path(&ch.guild, &ch.channel, "mls"), Some(&s.token), &commit)?, &[201])?;
            ch.mls_pos = dec(&r.body)?.get(0).and_then(Value::as_u64).ok_or_else(|| ClientError::BadReply("seq".into()))?;
            ch.new_epoch(dev, me)?;
        }
        self.publish_epoch(s, me, dev, state, ch)?;
        Ok(true)
    }

    /// Asks this server to fetch the signed-in account's key log from its realm again now (after a computer was added or
    /// revoked), so the change takes effect here at once.
    pub fn refresh_my_log(&mut self, s: &GuildSession) -> Result<()> {
        check(self.call("POST", "/v1/account/refresh", Some(&s.token), &[])?, &[204]).map(|_| ())
    }

    /// Takes one device (a revoked computer of this account) out of the channel's key group, so it can read nothing sent
    /// after this. Returns whether it was in the group.
    #[allow(clippy::too_many_arguments)]
    pub fn remove_device_from_channel(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, peers: &PeerKeys, state: &GuildState, ch: &mut ChannelSession, device: &DeviceId) -> Result<bool> {
        self.sync_channel(s, me, dev, peers, state, ch)?;
        if !ch.group.members(&|_| true).map_err(local)?.contains(device) {
            return Ok(false);
        }
        let commit = ch.group.remove(dev, device, &|_| true).map_err(local)?;
        let r = check(self.call("POST", &Self::path(&ch.guild, &ch.channel, "mls"), Some(&s.token), &commit)?, &[201])?;
        ch.mls_pos = dec(&r.body)?.get(0).and_then(Value::as_u64).ok_or_else(|| ClientError::BadReply("seq".into()))?;
        ch.new_epoch(dev, me)?;
        self.publish_epoch(s, me, dev, state, ch)?;
        Ok(true)
    }

    /// Moves a channel to a new epoch, published here: a self-update commit, the epoch record and the group info. For a server the guild was just put up on from a member's
    /// copy: it has no handshakes or epoch records, and this gives it the ones everyone carries on from.
    pub fn rekey_channel(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, state: &GuildState, ch: &mut ChannelSession) -> Result<()> {
        let commit = ch.group.refresh(dev).map_err(local)?;
        let r = check(self.call("POST", &Self::path(&ch.guild, &ch.channel, "mls"), Some(&s.token), &commit)?, &[201])?;
        ch.mls_pos = dec(&r.body)?.get(0).and_then(Value::as_u64).ok_or_else(|| ClientError::BadReply("seq".into()))?;
        ch.new_epoch(dev, me)?;
        self.publish_epoch(s, me, dev, state, ch)
    }

    /// Applies commits other members have posted since this device last looked. Returns how many epoch
    /// changes happened. Invalid or inapplicable commits are skipped, the same way by every member.
    pub fn sync_channel(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, peers: &PeerKeys, state: &GuildState, ch: &mut ChannelSession) -> Result<usize> {
        let mut changes = 0;
        loop {
            let r = check(self.call("GET", &format!("{}?after={}&limit=100", Self::path(&ch.guild, &ch.channel, "mls"), ch.mls_pos), Some(&s.token), &[])?, &[200])?;
            let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("not a list".into())) };
            if items.is_empty() {
                return Ok(changes);
            }
            for i in &items {
                let (Some(seq), Some(bytes)) = (i.get(0).and_then(Value::as_u64), i.get(1).and_then(Value::as_bytes)) else { continue };
                match ch.group.process_with_admission(dev, bytes, &|c| peers.check_cert(c), &|aad| admission_ok(state, aad)) {
                    Ok(change) if change.self_removed => {
                        // Out of the group: its later epochs cannot be derived, and nothing more can be sent.
                        ch.removed = Some(std::time::Instant::now());
                        ch.mls_pos = seq;
                        return Ok(changes);
                    }
                    Ok(_) => {
                        ch.new_epoch(dev, me)?;
                        changes += 1;
                    }
                    Err(_) => {}
                }
                ch.mls_pos = seq;
            }
        }
    }
}

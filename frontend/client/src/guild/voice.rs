//! Voice signalling: joining a call, its roster and keys, and what moderators do.

use super::*;

impl<T: Transport> GuildServer<T> {
    // ---- voice (signalling; media goes through the relay) ----------------------------------------------

    pub(super) fn voice_path(guild: &GuildId, channel: &ChannelId, rest: &str) -> String {
        format!("/v1/guilds/{}/voice/{}{rest}", hex(guild.as_bytes()), hex(channel.as_bytes()))
    }

    pub(super) fn roster(v: &Value) -> Result<Vec<Participant>> {
        let Value::Array(items) = v else { return Err(ClientError::BadReply("not a list".into())) };
        items
            .iter()
            .map(|i| {
                let b = |k: u64| i.get(k).and_then(Value::as_bytes).and_then(|b| <[u8; 16]>::try_from(b).ok());
                let flag = |k: u64| matches!(i.get(k), Some(Value::Bool(true)));
                Ok(Participant {
                    account: AccountRef::new(cryptiom_core::IssuerId::from_bytes(b(0).ok_or_else(|| ClientError::BadReply("issuer".into()))?), cryptiom_core::SubjectId::from_bytes(b(1).ok_or_else(|| ClientError::BadReply("subject".into()))?)),
                    device: DeviceId::from_bytes(b(8).ok_or_else(|| ClientError::BadReply("device".into()))?),
                    slot: i.get(7).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).ok_or_else(|| ClientError::BadReply("slot".into()))?,
                    muted: flag(3),
                    deafened: flag(4),
                    speaker: flag(5),
                    server_muted: flag(9),
                    server_deafened: flag(10),
                    priority: flag(11),
                    live: flag(12),
                    camera: flag(15),
                    call_started_local_micros: match (i.get(13).and_then(Value::as_i64), i.get(14).and_then(Value::as_i64)) {
                        (Some(started), Some(server_now)) if started > 0 => started - (server_now - UtcMicros::now().as_unix_micros()),
                        _ => 0,
                    },
                })
            })
            .collect()
    }

    /// Joins a voice or stage channel with a device-signed `call-join` (RFC 0001 section 16.2). Returns who is
    /// in the call, including you.
    pub fn voice_join(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, guild: &GuildId, channel: &ChannelId) -> Result<Vec<Participant>> {
        let cj = cryptiom_voice::CallJoin::sign(&me.device, *guild, *channel, me.account, UtcMicros::now(), dev.key_package().map_err(local)?).map_err(local)?;
        let r = check(self.call("POST", &Self::voice_path(guild, channel, ""), Some(&s.token), &cj.encode())?, &[200])?;
        Self::roster(&dec(&r.body)?)
    }

    pub fn voice_roster(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId) -> Result<Vec<Participant>> {
        let r = check(self.call("GET", &Self::voice_path(guild, channel, ""), Some(&s.token), &[])?, &[200])?;
        Self::roster(&dec(&r.body)?)
    }

    /// Sends sealed call keys to other devices in the call you are in (the server only relays them).
    pub fn voice_post_keys(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId, items: &[(DeviceId, Vec<u8>)]) -> Result<()> {
        let rows = items.iter().map(|(d, b)| Value::Array(vec![Value::Bytes(d.as_bytes().to_vec()), Value::Bytes(b.clone())])).collect();
        let body = cbor::encode(&Value::Array(rows)).map_err(local)?;
        check(self.call("POST", &Self::voice_path(guild, channel, "/keys"), Some(&s.token), &body)?, &[204]).map(|_| ())
    }

    /// Sealed call keys other participants sent to this device after position `after`: `(position, sealed)`.
    pub fn voice_keys(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId, after: u64) -> Result<Vec<(u64, Vec<u8>)>> {
        let r = check(self.call("GET", &format!("{}?after={after}", Self::voice_path(guild, channel, "/keys")), Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("call keys".into())) };
        items
            .iter()
            .map(|i| {
                let Value::Array(f) = i else { return Err(ClientError::BadReply("call keys".into())) };
                let seq = f.first().and_then(Value::as_u64);
                let blob = f.get(1).and_then(Value::as_bytes);
                seq.zip(blob).map(|(n, b)| (n, b.to_vec())).ok_or_else(|| ClientError::BadReply("call keys".into()))
            })
            .collect()
    }

    pub fn voice_leave(&mut self, s: &GuildSession, guild: &GuildId) -> Result<()> {
        check(self.call("DELETE", &format!("/v1/guilds/{}/voice", hex(guild.as_bytes())), Some(&s.token), &[])?, &[200]).map(|_| ())
    }

    /// Says this device is still in its call (every ten seconds; see the server's `voice_heartbeat`).
    pub fn voice_heartbeat(&mut self, s: &GuildSession, guild: &GuildId) -> Result<()> {
        check(self.call("POST", &format!("/v1/guilds/{}/voice/heartbeat", hex(guild.as_bytes())), Some(&s.token), &[])?, &[200]).map(|_| ())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn voice_state(&mut self, s: &GuildSession, guild: &GuildId, muted: bool, deafened: bool, live: bool, priority: bool, camera: bool) -> Result<()> {
        let body = cbor::encode(&Obj::new().put(0, muted).put(1, deafened).put(2, live).put(3, priority).put(4, camera).build()).map_err(local)?;
        check(self.call("POST", &format!("/v1/guilds/{}/voice/state", hex(guild.as_bytes())), Some(&s.token), &body)?, &[200]).map(|_| ())
    }

    /// A moderator's action on someone in a call (see `Client::voice_moderate`): 0 mute, 1 unmute, 2 deafen, 3 undeafen, 4 move to `to`.
    pub fn voice_moderate(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId, target: &AccountRef, action: u64, to: Option<&ChannelId>) -> Result<()> {
        let body = cbor::encode(&Obj::new().put(0, target.issuer.as_bytes()).put(1, target.subject.as_bytes()).put(2, action).put_opt(3, to.map(|c| c.as_bytes().to_vec())).build()).map_err(local)?;
        check(self.call("POST", &Self::voice_path(guild, channel, "/moderate"), Some(&s.token), &body)?, &[200]).map(|_| ())
    }

    /// Where a moderator just sent this account, if they did.
    pub fn voice_moved(&mut self, s: &GuildSession, guild: &GuildId) -> Result<Option<ChannelId>> {
        let r = check(self.call("GET", &format!("/v1/guilds/{}/voice/moved", hex(guild.as_bytes())), Some(&s.token), &[])?, &[200])?;
        Ok(dec(&r.body)?.get(0).and_then(Value::as_bytes).and_then(|b| <[u8; 16]>::try_from(b).ok()).map(ChannelId::from_bytes))
    }

    /// A short-lived ticket and key for the media relay. Call again about every eight minutes.
    pub fn voice_media(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId) -> Result<MediaGrant> {
        let r = check(self.call("POST", &Self::voice_path(guild, channel, "/media"), Some(&s.token), &[])?, &[200])?;
        let v = dec(&r.body)?;
        Ok(MediaGrant {
            relay_address: v.get(0).and_then(Value::as_text).ok_or_else(|| ClientError::BadReply("relay".into()))?.to_owned(),
            slot: v.get(1).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).ok_or_else(|| ClientError::BadReply("slot".into()))?,
            session_key: v.get(2).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| ClientError::BadReply("key".into()))?,
            ticket: v.get(3).and_then(Value::as_bytes).ok_or_else(|| ClientError::BadReply("ticket".into()))?.to_vec(),
            session_until: UtcMicros::from_unix_micros(v.get(4).and_then(Value::as_i64).ok_or_else(|| ClientError::BadReply("until".into()))?),
        })
    }
}

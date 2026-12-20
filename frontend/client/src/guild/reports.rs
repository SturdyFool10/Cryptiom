//! Reports of messages, from the people who make them to those who review them.

use super::*;

impl<T: Transport> GuildServer<T> {
    /// The stored envelope and receipt of the message at `seq` in a channel, as a report quotes it.
    pub fn message_at(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId, seq: u64) -> Result<(Vec<u8>, Receipt)> {
        let path = format!("{}?after={}&limit=1", Self::path(guild, channel, "messages"), seq.saturating_sub(1));
        let r = check(self.call("GET", &path, Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("not a list".into())) };
        let item = items.first().filter(|i| i.get(0).and_then(Value::as_u64) == Some(seq)).ok_or_else(|| local("the server no longer has that message"))?;
        let envelope = item.get(1).and_then(Value::as_bytes).ok_or_else(|| local("that message has been deleted"))?.to_vec();
        let receipt = Receipt::from_value(item.get(2).ok_or_else(|| ClientError::BadReply("receipt".into()))?).map_err(|e| ClientError::BadReply(e.to_string()))?;
        receipt.verify_signature(&self.pinned).map_err(|_| ClientError::WrongServer("a receipt is not signed by this installation"))?;
        if !receipt.matches_envelope(&envelope) {
            return Err(ClientError::BadReply("a receipt does not match its message".into()));
        }
        Ok((envelope, receipt))
    }

    /// Files a sealed report bundle with the guild's moderators. The server cannot read it.
    ///
    /// `about` is the channel and the id of the message it is about, told to the server in the open (the report is sealed): in a channel whose messages expire, that
    /// starts the message's timer over and doubles its life.
    pub fn submit_report(&mut self, s: &GuildSession, guild: &GuildId, sealed: &[u8], about: Option<(&ChannelId, &[u8; 16])>) -> Result<()> {
        let body = cbor::to_bytes(&Obj::new().put(0, 0u64).put(1, [0u8; 32]).put(2, sealed).put_opt(3, about.map(|(c, _)| c.as_bytes().to_vec())).put_opt(4, about.map(|(_, m)| m.to_vec())).build());
        check(self.call("POST", &format!("/v1/guilds/{}/reports", hex(guild.as_bytes())), Some(&s.token), &body)?, &[201]).map(|_| ())
    }

    /// The report bundles waiting for the guild's moderators (only they may list them).
    pub fn list_reports(&mut self, s: &GuildSession, guild: &GuildId) -> Result<Vec<RawReport>> {
        let r = check(self.call("GET", &format!("/v1/guilds/{}/reports", hex(guild.as_bytes())), Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("reports".into())) };
        let bad = || ClientError::BadReply("a report".into());
        items
            .iter()
            .map(|i| {
                let issuer: [u8; 16] = i.get(1).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(bad)?;
                let subject: [u8; 16] = i.get(2).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(bad)?;
                Ok(RawReport {
                    id: i.get(0).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(bad)?,
                    reporter: AccountRef::new(cryptiom_core::IssuerId::from_bytes(issuer), cryptiom_core::SubjectId::from_bytes(subject)),
                    ciphertext: i.get(4).and_then(Value::as_bytes).ok_or_else(bad)?.to_vec(),
                    at: UtcMicros::from_unix_micros(i.get(5).and_then(Value::as_i64).ok_or_else(bad)?),
                })
            })
            .collect()
    }

    /// Removes a report once it has been dealt with.
    pub fn delete_report(&mut self, s: &GuildSession, guild: &GuildId, id: &[u8; 16]) -> Result<()> {
        check(self.call("DELETE", &format!("/v1/guilds/{}/reports/{}", hex(guild.as_bytes()), hex(id)), Some(&s.token), &[])?, &[200]).map(|_| ())
    }
}

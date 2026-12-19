//! Who is online and typing, and member cards and pictures.

use super::*;

impl<T: Transport> GuildServer<T> {
    /// Asks this guild's server to ping this account, through its realm, about what names it (or about everything, per `level`). `token` is
    /// the one the account's realm made for this guild. Renewing is the same call; the server forgets a subscription after two days.
    pub fn ping_subscribe(&mut self, s: &GuildSession, guild: &GuildId, token: [u8; 32], level: cryptiom_pings::Level) -> Result<()> {
        let body = cbor::encode(&Obj::new().put(0, token.as_slice()).put(1, level.code()).build()).map_err(local)?;
        check(self.call("PUT", &format!("/v1/guilds/{}/pings", hex(guild.as_bytes())), Some(&s.token), &body)?, &[204]).map(|_| ())
    }

    /// Stops the pings about this guild.
    pub fn ping_unsubscribe(&mut self, s: &GuildSession, guild: &GuildId) -> Result<()> {
        check(self.call("DELETE", &format!("/v1/guilds/{}/pings", hex(guild.as_bytes())), Some(&s.token), &[])?, &[204]).map(|_| ())
    }

    /// Declares this client's status in a guild (`Invisible` declares nothing, which shows as offline).
    pub fn set_presence(&mut self, s: &GuildSession, guild: &GuildId, status: Option<Presence>) -> Result<()> {
        let body = match status.and_then(Presence::code) {
            Some(c) => cbor::encode(&Value::Array(vec![Value::Uint(c)])).map_err(local)?,
            None => vec![],
        };
        check(self.call("PUT", &format!("/v1/guilds/{}/presence", hex(guild.as_bytes())), Some(&s.token), &body)?, &[204]).map(|_| ())
    }

    /// Who declared themselves online in a guild, and how.
    pub fn presence(&mut self, s: &GuildSession, guild: &GuildId) -> Result<Vec<(AccountRef, Presence)>> {
        let r = check(self.call("GET", &format!("/v1/guilds/{}/presence", hex(guild.as_bytes())), Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("presence".into())) };
        let bad = || ClientError::BadReply("presence".into());
        let mut out = vec![];
        for item in items {
            let Value::Array(f) = item else { return Err(bad()) };
            let id = |i: usize| f.get(i).and_then(Value::as_bytes).and_then(|b| <[u8; 16]>::try_from(b).ok()).ok_or_else(bad);
            let who = AccountRef::new(IssuerId::from_bytes(id(0)?), SubjectId::from_bytes(id(1)?));
            if let Some(p) = f.get(2).and_then(Value::as_u64).and_then(Presence::from_code) {
                out.push((who, p));
            }
        }
        Ok(out)
    }

    /// Says whether this member is typing in a channel. The server takes typing as stopped 30 seconds after the last `true`, so a
    /// client that is still typing repeats it every 25 seconds.
    pub fn set_typing(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId, typing: bool) -> Result<()> {
        let body = cbor::encode(&Value::Array(vec![Value::Bool(typing)])).map_err(local)?;
        check(self.call("POST", &format!("/v1/guilds/{}/channels/{}/typing", hex(guild.as_bytes()), hex(channel.as_bytes())), Some(&s.token), &body)?, &[204]).map(|_| ())
    }

    /// Who else is typing in a channel right now.
    pub fn typing_in(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId) -> Result<Vec<AccountRef>> {
        let r = check(self.call("GET", &format!("/v1/guilds/{}/channels/{}/typing", hex(guild.as_bytes()), hex(channel.as_bytes())), Some(&s.token), &[])?, &[200])?;
        let bad = || ClientError::BadReply("typing".into());
        let Value::Array(items) = dec(&r.body)? else { return Err(bad()) };
        items
            .iter()
            .map(|item| {
                let Value::Array(f) = item else { return Err(bad()) };
                let id = |i: usize| f.get(i).and_then(Value::as_bytes).and_then(|b| <[u8; 16]>::try_from(b).ok()).ok_or_else(bad);
                Ok(AccountRef::new(IssuerId::from_bytes(id(0)?), SubjectId::from_bytes(id(1)?)))
            })
            .collect()
    }

    /// Publishes this member's signed profile card and, when it has one, the avatar picture.
    pub fn set_profile(&mut self, s: &GuildSession, guild: &GuildId, card: &[u8], avatar: Option<&[u8]>) -> Result<()> {
        let body = cbor::encode(&Obj::new().put(0, card).put_opt(1, avatar).build()).map_err(local)?;
        check(self.call("PUT", &format!("/v1/guilds/{}/profile", hex(guild.as_bytes())), Some(&s.token), &body)?, &[204]).map(|_| ())
    }

    /// Every member's published card: `(who, signed card bytes)`. The caller verifies each one.
    pub fn profiles(&mut self, s: &GuildSession, guild: &GuildId) -> Result<Vec<(AccountRef, Vec<u8>)>> {
        let r = check(self.call("GET", &format!("/v1/guilds/{}/profiles", hex(guild.as_bytes())), Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("profiles".into())) };
        let bad = || ClientError::BadReply("profiles".into());
        let mut out = vec![];
        for item in items {
            let Value::Array(f) = item else { return Err(bad()) };
            let id = |i: usize| f.get(i).and_then(Value::as_bytes).and_then(|b| <[u8; 16]>::try_from(b).ok()).ok_or_else(bad);
            let card = f.get(2).and_then(Value::as_bytes).ok_or_else(bad)?.to_vec();
            out.push((AccountRef::new(IssuerId::from_bytes(id(0)?), SubjectId::from_bytes(id(1)?)), card));
        }
        Ok(out)
    }

    /// One member's avatar picture, as the bytes they published.
    pub fn avatar(&mut self, s: &GuildSession, guild: &GuildId, who: &AccountRef) -> Result<Vec<u8>> {
        let path = format!("/v1/guilds/{}/profiles/{}/{}/avatar", hex(guild.as_bytes()), hex(who.issuer.as_bytes()), hex(who.subject.as_bytes()));
        Ok(check(self.call("GET", &path, Some(&s.token), &[])?, &[200])?.body)
    }
}

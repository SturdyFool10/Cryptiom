//! Invites, joining and webhooks.

use super::*;

impl<T: Transport> GuildServer<T> {
    /// The signed invite with this id (no sign-in needed). Check it against the code with [`Invite::check_code`] before trusting any of it.
    pub fn find_invite(&mut self, id: &InviteId) -> Result<Invite> {
        let r = check(self.call("GET", &format!("/v1/invites/{}", hex(&id.0)), None, &[])?, &[200])?;
        Invite::decode(&r.body).map_err(|_| ClientError::BadReply("the invite".into()))
    }

    /// Makes a join link anyone can use (no admin has to be online). `address` is where this server is reachable.
    /// Returns the invite's id and the link (the secret exists only in the link, so the caller keeps it).
    pub fn create_invite(&mut self, s: &GuildSession, me: &DeviceIdentity, state: &GuildState, address: &str, settings: &InviteSettings, preview: Vec<u8>, home: Option<(String, InstallationId)>) -> Result<(InviteId, String)> {
        let expires_at = match settings.expires_in {
            Some(d) => UtcMicros::from_unix_micros(UtcMicros::now().as_unix_micros().saturating_add(d.as_micros() as i64)),
            None => UtcMicros::from_unix_micros(NEVER_EXPIRES),
        };
        let new = NewInvite { guild_id: state.guild_id(), issuer: me.account, roles: settings.role.into_iter().collect(), max_uses: settings.max_uses, expires_at, requires_approval: settings.requires_approval, server_installation: self.installation, address: address.to_owned() };
        let (invite, code) = Invite::create_coded(&me.device, new, InviteExtras { preview: Some(preview), home }).map_err(local)?;
        let (id, link) = (invite.invite_id, invite.short_link(&code));
        self.submit_event(s, me, state, EventBody::InviteCreate { invite: Box::new(invite) })?;
        Ok((id, link))
    }

    pub fn revoke_invite(&mut self, s: &GuildSession, me: &DeviceIdentity, state: &GuildState, id: InviteId) -> Result<()> {
        self.submit_event(s, me, state, EventBody::InviteRevoke { invite_id: id }).map(|_| ())
    }

    /// Makes an incoming webhook for a channel. Returns its id and the URL path a script POSTs plain text to
    /// (append it to the server's address). The token in the path exists only here: the log keeps its hash.
    pub fn create_webhook(&mut self, s: &GuildSession, me: &DeviceIdentity, state: &GuildState, channel: ChannelId, name: &str) -> Result<(WebhookId, String)> {
        let token: [u8; 32] = cryptiom_crypto_suite::random::array().map_err(local)?;
        let id: WebhookId = cryptiom_crypto_suite::random::array().map_err(local)?;
        let webhook = Webhook { id, channel_id: channel, name: name.trim().to_owned(), token_hash: cryptiom_crypto_suite::hash::sha256(&token) };
        self.submit_event(s, me, state, EventBody::WebhookCreate { webhook })?;
        Ok((id, format!("/v1/guilds/{}/webhooks/{}/{}", hex(state.guild_id().as_bytes()), hex(&id), hex(&token))))
    }

    pub fn revoke_webhook(&mut self, s: &GuildSession, me: &DeviceIdentity, state: &GuildState, id: WebhookId) -> Result<()> {
        self.submit_event(s, me, state, EventBody::WebhookRevoke { webhook_id: id }).map(|_| ())
    }

    /// Webhook posts in a channel after `after`. They are plain and unverified: nobody signed them.
    pub fn webhook_posts(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId, after: u64) -> Result<Vec<WebhookPostView>> {
        let path = format!("/v1/guilds/{}/channels/{}/webhook-posts?after={after}", hex(guild.as_bytes()), hex(channel.as_bytes()));
        let r = check(self.call("GET", &path, Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("webhook posts".into())) };
        let bad = || ClientError::BadReply("webhook posts".into());
        items
            .iter()
            .map(|i| {
                Ok(WebhookPostView {
                    seq: i.get(0).and_then(Value::as_u64).ok_or_else(bad)?,
                    webhook: i.get(1).and_then(Value::as_bytes).and_then(|b| <[u8; 16]>::try_from(b).ok()).ok_or_else(bad)?,
                    text: i.get(2).and_then(Value::as_text).ok_or_else(bad)?.to_owned(),
                    at: UtcMicros::from_unix_micros(i.get(3).and_then(Value::as_i64).ok_or_else(bad)?),
                })
            })
            .collect()
    }

    /// Admits this account to the guild with an invite. Returns the admission's sequence number, which the
    /// channel joins cite. The guild must be the one the link names.
    pub fn join_guild(&mut self, s: &GuildSession, me: &DeviceIdentity, link: &ParsedLink, state: &GuildState) -> Result<u64> {
        if link.installation != self.installation || link.guild != state.guild_id() {
            return Err(local("this invite is for a different server or guild"));
        }
        Ok(self.submit_event(s, me, state, EventBody::Admission { invite_id: link.invite_id, secret: link.secret.0 })?.seq)
    }

    /// Asks to be let in with an invite that needs approval. The answers go with the request in the guild's log, where the guild's
    /// server can read them.
    pub fn request_join(&mut self, s: &GuildSession, me: &DeviceIdentity, link: &ParsedLink, state: &GuildState, answers: Vec<String>, wraps: Vec<cryptiom_guild_state::NameWrap>) -> Result<()> {
        if link.installation != self.installation || link.guild != state.guild_id() {
            return Err(local("this invite is for a different server or guild"));
        }
        self.submit_event(s, me, state, EventBody::JoinRequest { invite_id: link.invite_id, account_log_head: Head::new(0, [0; 32]), certs: vec![], answers, wraps }).map(|_| ())
    }
}

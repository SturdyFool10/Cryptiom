//! The guild's signed log: reading it, checking it and adding to it.

use super::*;

impl<T: Transport> GuildServer<T> {
    // ---- guild state ----------------------------------------------------------------------------

    pub fn create_guild(&mut self, s: &GuildSession, me: &DeviceIdentity, meta: Vec<u8>, everyone: Permissions) -> Result<GuildId> {
        let id = GuildId::new_v7();
        let ev = GuildEvent::new(&me.device, me.account, None, UtcMicros::now(), EventBody::GuildCreate { guild_id: id, meta, min_suite: SuiteId::V1, everyone_permissions: everyone.bits() });
        let r = check(self.call("POST", "/v1/guilds", Some(&s.token), &ev.encode())?, &[201])?;
        let got = dec(&r.body)?;
        let returned: [u8; 16] = got.get(0).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| ClientError::BadReply("guild id".into()))?;
        if returned != *id.as_bytes() {
            return Err(ClientError::BadReply("the server created a different guild".into()));
        }
        Ok(id)
    }

    pub(super) fn fetch_log(&mut self, s: &GuildSession, guild: &GuildId) -> Result<Vec<GuildEvent>> {
        let mut events: Vec<GuildEvent> = Vec::new();
        loop {
            let after = events.last().map(|e| format!("&after={}", e.seq)).unwrap_or_default();
            let r = check(self.call("GET", &format!("/v1/guilds/{}/log?limit=500{after}", hex(guild.as_bytes())), Some(&s.token), &[])?, &[200])?;
            let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("not a list".into())) };
            let n = items.len();
            for i in &items {
                events.push(GuildEvent::decode(i.as_bytes().ok_or_else(|| ClientError::BadReply("event".into()))?).map_err(|e| ClientError::BadReply(e.to_string()))?);
            }
            if n < 500 {
                return Ok(events);
            }
        }
    }

    /// The realms this server trusts, with their keys.
    pub fn realms(&mut self, s: &GuildSession) -> Result<Vec<(cryptiom_core::IssuerId, VerifyingKey)>> {
        if let Some(r) = &self.realm_cache {
            return Ok(r.clone());
        }
        let r = check(self.call("GET", "/v1/realms", Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("not a list".into())) };
        let list = items
            .iter()
            .map(|i| {
                let issuer: [u8; 16] = i.get(0).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| ClientError::BadReply("realm issuer".into()))?;
                let key: [u8; 32] = i.get(1).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| ClientError::BadReply("realm key".into()))?;
                Ok((cryptiom_core::IssuerId::from_bytes(issuer), VerifyingKey::from_bytes(&key).map_err(|_| ClientError::BadReply("realm key".into()))?))
            })
            .collect::<Result<Vec<_>>>()?;
        self.realm_cache = Some(list.clone());
        Ok(list)
    }

    /// An account's key log from another realm, fetched through this server and checked here: the realm's signed
    /// binding must verify under that realm's pinned key, and the log must replay and match the binding.
    pub(super) fn foreign_log(&mut self, s: &GuildSession, account: &AccountRef, peers: &mut PeerKeys) -> Result<cryptiom_account_keys::AccountKeyLog> {
        let key = match peers.realm_key(&account.issuer) {
            Some(k) => k,
            None => {
                let k = self.realms(s)?.into_iter().find(|(i, _)| *i == account.issuer).map(|(_, k)| k).ok_or(ClientError::WrongServer("this server does not trust that account's realm"))?;
                peers.pin_realm(account.issuer, k)?;
                k
            }
        };
        let r = check(self.call("GET", &format!("/v1/accounts/{}/{}/log", hex(account.issuer.as_bytes()), hex(account.subject.as_bytes())), Some(&s.token), &[])?, &[200])?;
        let v = dec(&r.body)?;
        let binding = cryptiom_account_keys::AccountBinding::decode(v.get(0).and_then(Value::as_bytes).ok_or_else(|| ClientError::BadReply("binding".into()))?).map_err(|e| ClientError::BadReply(e.to_string()))?;
        binding.verify(&key).map_err(|_| ClientError::WrongServer("an account binding is not signed by its realm"))?;
        let Some(Value::Array(items)) = v.get(1) else { return Err(ClientError::BadReply("log".into())) };
        let events = items.iter().map(|i| cryptiom_account_keys::LogEvent::decode(i.as_bytes().unwrap_or_default()).map_err(|e| ClientError::BadReply(e.to_string()))).collect::<Result<Vec<_>>>()?;
        let log = cryptiom_account_keys::AccountKeyLog::from_events(events).map_err(|e| ClientError::BadReply(format!("an account log does not verify: {e}")))?;
        if binding.account != *account || binding.genesis_hash != log.genesis_hash() {
            return Err(ClientError::WrongServer("a binding is for a different log"));
        }
        Ok(log)
    }

    /// Learns the keys of `accounts`: people of the home realm from the home Identity Server, people of any other
    /// realm through this guild. Accounts that cannot be resolved are skipped (and their messages stay unverifiable).
    pub fn learn<I: Transport>(&mut self, s: &GuildSession, identity: &mut IdentityServer<I>, peers: &mut PeerKeys, accounts: Vec<AccountRef>) -> Result<()> {
        peers.pin_realm(identity.issuer, identity.realm_key)?;
        let mut home = Vec::new();
        for a in accounts {
            if a.issuer == identity.issuer {
                home.push(a);
            } else if peers.needs_refresh(&a) {
                match self.foreign_log(s, &a, peers) {
                    Ok(log) => {
                        let _ = peers.insert_log(a, log);
                    }
                    // A realm that is down, or an account it no longer has, must not make the whole guild unreadable.
                    Err(ClientError::Server { .. } | ClientError::Network(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        peers.refresh(identity, home)?;
        Ok(())
    }

    /// Fetches the guild's event log, learns every author's and member's keys from their account logs, and replays
    /// the log, verifying every signature and rule on this device. The server's say-so is not trusted.
    pub fn state<I: Transport>(&mut self, s: &GuildSession, guild: &GuildId, identity: &mut IdentityServer<I>, peers: &mut PeerKeys) -> Result<GuildState> {
        self.state_with_log(s, guild, identity, peers).map(|(state, _)| state)
    }

    /// Like [`state`](Self::state), also returning the log the server gave, so the caller can compare it with
    /// what it saw before (see [`compare_logs`]).
    pub fn state_with_log<I: Transport>(&mut self, s: &GuildSession, guild: &GuildId, identity: &mut IdentityServer<I>, peers: &mut PeerKeys) -> Result<(GuildState, Vec<GuildEvent>)> {
        let events = self.fetch_log(s, guild)?;
        // An event signed by a device the cached key log does not list means that person added a computer since the log
        // was fetched: fetch it again now rather than after the cache's lifetime.
        for e in &events {
            if peers.knows(&e.author) && peers.device_key_for(&e.author, &e.device).is_none() {
                peers.mark_stale(&e.author);
            }
        }
        let mut authors: Vec<AccountRef> = events.iter().map(|e| e.author).collect();
        authors.sort();
        authors.dedup();
        self.learn(s, identity, peers, authors)?;
        let state = GuildState::from_log(events.iter(), &*peers).map_err(|e| ClientError::BadReply(format!("the guild log does not verify: {e}")))?;
        // Members' certificates are needed to check MLS credentials, even for people who never authored an event.
        self.learn(s, identity, peers, state.members().copied().collect())?;
        Ok((state, events))
    }

    /// Sends an event that was already signed (by this device, earlier) back to the server unchanged, to restore a
    /// log that the server lost.
    pub fn resubmit_event(&mut self, s: &GuildSession, guild: &GuildId, ev: &GuildEvent) -> Result<()> {
        check(self.call("POST", &format!("/v1/guilds/{}/events", hex(guild.as_bytes())), Some(&s.token), &ev.encode())?, &[200]).map(|_| ())
    }

    /// Signs and submits an event on top of `state`'s head. Returns the new head.
    pub fn submit_event(&mut self, s: &GuildSession, me: &DeviceIdentity, state: &GuildState, body: EventBody) -> Result<Head> {
        let ev = GuildEvent::new(&me.device, me.account, Some(state.head()), UtcMicros::now(), body);
        let r = check(self.call("POST", &format!("/v1/guilds/{}/events", hex(state.guild_id().as_bytes())), Some(&s.token), &ev.encode())?, &[200])?;
        let v = dec(&r.body)?;
        Ok(Head::new(v.get(0).and_then(Value::as_u64).ok_or_else(|| ClientError::BadReply("head".into()))?, v.get(1).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| ClientError::BadReply("head".into()))?))
    }

    /// The Installation Key this server was pinned by (what its receipts are signed with).
    pub fn installation_key(&self) -> &VerifyingKey {
        &self.pinned
    }
}

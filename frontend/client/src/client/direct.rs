//! Direct messages, and knowing who you are talking to: safety numbers, and the mentions and exclusions that go with a message.

use super::*;

impl Client {
    // ---- direct messages ----------------------------------------------------------------------------

    pub fn dms(&self) -> &[DmEntry] {
        &self.dms
    }

    pub(super) fn peer_hex(a: &AccountRef) -> String {
        hex(&[
            a.issuer.as_bytes().as_slice(),
            a.subject.as_bytes().as_slice(),
        ]
        .concat())
    }

    pub(super) fn peer_from_hex(s: &str) -> Result<AccountRef> {
        let raw: [u8; 32] = unhex(s)?;
        Ok(AccountRef::from_bytes(&raw))
    }

    /// Starts (or finds) a conversation with someone of this realm by username. Returns the peer id.
    pub fn start_dm(&mut self, handle: &str) -> Result<String> {
        let handle = handle.trim().trim_start_matches('@');
        if handle.is_empty() {
            return Err(local("type a username"));
        }
        let access = self.fresh_access()?;
        let peer = self.ident.lookup(&access, handle)?;
        let id = Self::peer_hex(&peer);
        if !self.dms.iter().any(|d| d.peer == id) {
            self.dms.push(DmEntry {
                peer: id.clone(),
                name: handle.to_owned(),
                accepted: true,
                history: vec![],
            });
        } else if let Some(d) = self.dms.iter_mut().find(|d| d.peer == id) {
            d.name = handle.to_owned();
        }
        self.save()?;
        Ok(id)
    }

    /// Opens a conversation with a known person (from a member list), whatever realm they are on.
    pub fn start_dm_with(&mut self, peer: &str) -> Result<String> {
        let peer_ref = Self::peer_from_hex(peer)?;
        if peer_ref == self.me.account {
            return Err(local("that is you"));
        }
        let id = Self::peer_hex(&peer_ref);
        let name = self.display_name(&id);
        match self.dms.iter_mut().find(|d| d.peer == id) {
            Some(d) if d.name.is_empty() => d.name = name,
            Some(_) => {}
            None => self.dms.push(DmEntry {
                peer: id.clone(),
                name,
                accepted: true,
                history: vec![],
            }),
        }
        self.save()?;
        Ok(id)
    }

    /// Sends a direct message, end-to-end encrypted to each of the recipient's devices.
    pub fn dm_send(&mut self, peer: &str, text: &str) -> Result<()> {
        // To someone who moved, the account they have now.
        let peer = self.canonical(peer);
        let peer = peer.as_str();
        let text = text.trim();
        if text.is_empty() {
            return Ok(());
        }
        let peer_ref = Self::peer_from_hex(peer)?;
        let access = self.fresh_access()?;
        self.ensure_peer_keys(&peer_ref)?;
        let log = self.peers_log(&peer_ref)?;
        let at = UtcMicros::now();
        let payload = seal_payload(&self.me, &peer_ref, &log, at, text)?;
        let env = DmEnvelope::sign(&self.me.device, self.me.account, peer_ref, at, payload)
            .map_err(local)?;
        // Writing to someone means their replies are welcome: accept them so they land in the inbox.
        let first = self
            .dms
            .iter()
            .find(|d| d.peer == peer)
            .is_none_or(|d| d.history.iter().all(|m| !m.mine_hint(&self.my_sender_id())));
        self.ident.dm_send(&access, &env.encode()).map_err(|e| match e {
            ClientError::Server { code: ErrorCode::Forbidden, message, .. } if message.contains("blocked you") => local("You can't message this person: they have blocked you."),
            ClientError::Server { code: ErrorCode::NotFound, message, .. } if message.contains("unknown realm") => local("Your account's server does not exchange messages with that person's server. Ask whoever runs it to connect the two."),
            other => other,
        })?;
        if first {
            let _ = self.ident.dm_accept(&access, &peer_ref);
        }
        let me = self.my_sender_id();
        let at_index = match self.dms.iter().position(|d| d.peer == peer) {
            Some(i) => i,
            None => {
                self.dms.push(DmEntry {
                    peer: peer.to_owned(),
                    name: String::new(),
                    accepted: true,
                    history: vec![],
                });
                self.dms.len() - 1
            }
        };
        let entry = self
            .dms
            .get_mut(at_index)
            .ok_or_else(|| local("could not find the conversation that was just created"))?;
        entry.accepted = true;
        entry.history.push(StoredMessage {
            seq: 0,
            id: hex(&env.client_msg_id),
            sender: me,
            name: self.me.handle.clone(),
            text: text.to_owned(),
            at: at.as_unix_micros(),
            readable: true,
            ..Default::default()
        });
        self.save()
    }

    /// Makes sure we hold the certified keys of someone: from our own realm's server for people there, and for
    /// people of other realms through a server we share with them (that server fetches their log from their own
    /// realm, and we check the realm's signature ourselves).
    pub(super) fn ensure_peer_keys(&mut self, who: &AccountRef) -> Result<()> {
        if who.issuer == self.me.account.issuer {
            self.peers.refresh(&mut self.ident, [*who])?;
            return Ok(());
        }
        if !self.peers.needs_refresh(who) {
            return Ok(());
        }
        let id = Self::peer_hex(who);
        let mut order: Vec<usize> = (0..self.guilds.len()).collect();
        order.sort_by_key(|&gi| {
            !self
                .guilds
                .get(gi)
                .is_some_and(|g| g.admin.members.iter().any(|m| m.account == id))
        });
        for gi in order {
            let who = *who;
            let _ = self.with_conn(gi, |conn, session, c| {
                conn.learn(session, &mut c.ident, &mut c.peers, vec![who])
            });
            if self.peers.knows(&who) {
                return Ok(());
            }
        }
        Err(local(
            "People on other servers can be messaged only through a server you are in that knows their server, so their keys can be checked.",
        ))
    }

    /// The safety number you share with `peer`, from the two accounts' key logs, and whether you have confirmed it.
    /// The number depends only on each account's first log event, so it does not change when keys are rotated;
    /// if it ever changes, you are talking to a different account than the one you verified.
    pub fn safety_number(&mut self, peer: &str) -> Result<SafetyView> {
        let who = Self::peer_from_hex(peer)?;
        self.ensure_peer_keys(&who)?;
        self.peers.refresh(&mut self.ident, [self.me.account])?;
        self.safety_view(peer)
    }

    /// The same from what is already known, without asking any server.
    pub fn safety_view(&self, peer: &str) -> Result<SafetyView> {
        let who = Self::peer_from_hex(peer)?;
        let (Some(mine), Some(theirs)) =
            (self.peers.log_of(&self.me.account), self.peers.log_of(&who))
        else {
            return Err(local(
                "could not find both accounts' key logs, so there is no safety number to show yet",
            ));
        };
        let number =
            cryptiom_account_keys::safety_number(&mine.genesis_hash(), &theirs.genesis_hash())
                .map_err(|e| local(format!("computing the safety number: {e}")))?;
        let status = match self.profile.verified.iter().find(|(p, _)| p == peer) {
            None => SafetyStatus::Unverified,
            Some((_, n)) if *n == number => SafetyStatus::Verified,
            Some(_) => SafetyStatus::Changed,
        };
        Ok(SafetyView { number, status })
    }

    /// Records that you compared the safety number with `peer` and it matched (or forgets that).
    pub fn set_verified(&mut self, peer: &str, verified: bool) -> Result<()> {
        let view = self.safety_number(peer)?;
        self.profile.verified.retain(|(p, _)| p != peer);
        if verified {
            self.profile.verified.push((peer.to_owned(), view.number));
        }
        self.save()
    }

    /// Whether a person's saved verification is intact, using only what is already known: `None` when never verified.
    pub fn verification(&self, peer: &str) -> Option<SafetyStatus> {
        self.profile
            .verified
            .iter()
            .any(|(p, _)| p == peer)
            .then(|| {
                self.safety_view(peer)
                    .map_or(SafetyStatus::Verified, |v| v.status)
            })
    }

    pub(super) fn peers_log(&self, who: &AccountRef) -> Result<cryptiom_account_keys::AccountKeyLog> {
        self.peers
            .log_of(who)
            .ok_or_else(|| local("could not find that person's keys"))
    }

    /// Whom `text` names, for the mentions declared in the message's header: members by name, roles by name, `@everyone` and `@online`.
    /// The last three need the permission to mention everyone; without it they are only text. `@online` is left to the server, which knows
    /// who is online when it accepts the message.
    pub(super) fn prepare_mentions(&self, gi: usize, state: &GuildState, channel: &ChannelId, text: &str) -> Result<cryptiom_messaging::Mentions> {
        use cryptiom_client_model::members::{Target, accounts_named, find_mentions};
        let Some(g) = self.guilds.get(gi) else { return Ok(Default::default()) };
        let special = state.permissions_in(&self.me.account, channel).contains(Permissions::MENTION_EVERYONE);
        let roster: Vec<(String, String)> = g.admin.members.iter().map(|m| (m.name.clone(), m.account.clone())).collect();
        let roles: Vec<(String, String)> = g.admin.roles.iter().filter(|r| r.name != "@everyone").map(|r| (r.name.clone(), r.id.clone())).collect();
        let me = self.my_sender_id();
        let mut out = cryptiom_messaging::Mentions::default();
        let mut accounts: Vec<String> = Vec::new();
        // Mentions as they are stored (`<@account>`): exact, whatever the person is called. Only people who are in the guild count.
        for token in cryptiom_client_model::members::find_tokens(text) {
            match token.target {
                Target::Account(a) => {
                    // A mention of someone who has since moved to another identity server still reaches them.
                    let now = cryptiom_client_model::members::current_account(&g.admin.moved, &a).to_owned();
                    if roster.iter().any(|(_, m)| *m == now) {
                        accounts.push(now);
                    }
                }
                Target::Role(id) if special => {
                    if let Ok(role) = unhex::<16>(&id)
                        && !out.roles.contains(&role)
                    {
                        out.roles.push(role);
                    }
                }
                _ => {}
            }
        }
        // Mentions typed as a name that were not turned into the stored form (a message from a client that does not): by name, and only when
        // the name is one person's.
        for found in find_mentions(text, &roster, &roles, special) {
            match found.target {
                Target::Account(_) => {
                    let named = accounts_named(&roster, &found.label);
                    if named.len() == 1 {
                        accounts.extend(named);
                    }
                }
                Target::Role(id) => {
                    if let Ok(role) = unhex::<16>(&id)
                        && !out.roles.contains(&role)
                    {
                        out.roles.push(role);
                    }
                }
                Target::Everyone => out.everyone = true,
                Target::Online => out.online = true,
            }
        }
        // A reply that pings its author names them too.
        if let Some(author) = self.pings.reply_target {
            accounts.push(Self::peer_hex(&author));
        }
        accounts.retain(|a| *a != me);
        accounts.sort();
        accounts.dedup();
        out.accounts = accounts.iter().filter_map(|a| Self::peer_from_hex(a).ok()).collect();
        if !out.within_limits() {
            return Err(local(format!("a message can name at most {} people and {} roles; use a role or @everyone for more", cryptiom_messaging::MAX_MENTIONED_ACCOUNTS, cryptiom_messaging::MAX_MENTIONED_ROLES)));
        }
        Ok(out)
    }

    /// The members this device's messages are to be kept from (ignored or blocked by you), after making sure the key logs of
    /// everyone else are known, because a restricted message is wrapped for each of their devices.
    pub(super) fn prepare_exclusions(&mut self, state: &GuildState) -> Vec<AccountRef> {
        let hidden: Vec<AccountRef> = self
            .profile
            .ignored
            .iter()
            .chain(self.profile.blocked.iter())
            .filter_map(|h| Self::peer_from_hex(h).ok())
            .filter(|a| state.is_member(a))
            .collect();
        if hidden.is_empty() {
            return hidden;
        }
        let unknown: Vec<AccountRef> = state
            .members()
            .filter(|a| {
                **a != self.me.account && !self.peers.knows(a) && a.issuer == self.me.account.issuer
            })
            .copied()
            .collect();
        if !unknown.is_empty() {
            let _ = self.peers.refresh(&mut self.ident, unknown);
        }
        hidden
    }

    pub fn dm_accept(&mut self, peer: &str) -> Result<()> {
        let peer_ref = Self::peer_from_hex(peer)?;
        let access = self.fresh_access()?;
        self.ident.dm_accept(&access, &peer_ref)?;
        if let Some(d) = self.dms.iter_mut().find(|d| d.peer == peer) {
            d.accepted = true;
        }
        self.save()
    }

    pub fn dm_decline(&mut self, peer: &str) -> Result<()> {
        let peer_ref = Self::peer_from_hex(peer)?;
        let access = self.fresh_access()?;
        self.ident.dm_decline(&access, &peer_ref)?;
        self.dms.retain(|d| d.peer != peer);
        self.save()
    }

    /// Fetches new direct messages (and requests). Returns whether anything changed.
    pub fn poll_dms(&mut self) -> Result<bool> {
        let access = self.fresh_access()?;
        let mut changed = false;
        let inbox = self.ident.dm_inbox(&access, self.dm_cursor, 0)?;
        let requests = self.ident.dm_requests(&access, 0, 0)?;
        let top = inbox.iter().map(|i| i.seq).max();
        for (accepted, items) in [(true, inbox), (false, requests)] {
            for item in items {
                changed |= self.take_dm(accepted, &item).unwrap_or_else(|e| {
                    tracing::debug!(error = %e, "skipped a message that did not verify");
                    false
                });
            }
        }
        if let Some(top) = top {
            // Stored on this device: the server no longer needs to hold them.
            self.dm_cursor = top;
            self.ident.dm_purge(&access, top)?;
            changed = true;
        }
        if changed {
            self.save()?;
        }
        Ok(changed)
    }

    pub(super) fn take_dm(&mut self, accepted: bool, item: &crate::identity::DmItem) -> Result<bool> {
        let env =
            DmEnvelope::decode(&item.envelope).map_err(|e| ClientError::BadReply(e.to_string()))?;
        if env.sender != item.sender || env.recipient != self.me.account {
            return Err(ClientError::BadReply(
                "an envelope does not match its delivery".into(),
            ));
        }
        if let Err(e) = self.ensure_peer_keys(&env.sender) {
            if env.sender.issuer != self.me.account.issuer {
                self.notices.push("Someone on another server wrote to you, but their keys could not be checked (none of your servers knows theirs), so the message was discarded.".into());
            }
            return Err(e);
        }
        let key = <PeerKeys as cryptiom_guild_state::DeviceKeys>::device_key(
            &self.peers,
            &env.sender,
            &env.sender_device,
        )
        .ok_or_else(|| ClientError::BadReply("unknown sender device".into()))?;
        env.verify(&key)
            .map_err(|_| ClientError::BadReply("a message's signature is wrong".into()))?;
        let id = hex(&env.client_msg_id);
        let peer = Self::peer_hex(&env.sender);
        let known = self.dms.iter().find(|d| d.peer == peer);
        if known.is_some_and(|d| d.history.iter().any(|m| m.id == id)) {
            // Already stored; but an accepted sender's older requests arrive again in the inbox.
            if accepted
                && let Some(d) = self.dms.iter_mut().find(|d| d.peer == peer)
                && !d.accepted
            {
                d.accepted = true;
                return Ok(true);
            }
            return Ok(false);
        }
        let (text, name) = open_payload(&self.me, &env.sender, env.sent_at, &env.payload)?;
        // What two computers say to each other about a move is not a message to show.
        if let Some(done) = self.take_move_notice(&env.sender, &text) {
            return Ok(done);
        }
        let mine = env.sender == self.me.account;
        let msg = StoredMessage {
            seq: item.seq,
            id,
            sender: peer.clone(),
            name: if mine {
                self.me.handle.clone()
            } else {
                name.clone()
            },
            text,
            at: item.received_at.as_unix_micros(),
            readable: true,
            ..Default::default()
        };
        let at_index = match self.dms.iter().position(|d| d.peer == peer) {
            Some(i) => i,
            None => {
                self.dms.push(DmEntry {
                    peer: peer.clone(),
                    name: name.clone(),
                    accepted,
                    history: vec![],
                });
                self.dms.len() - 1
            }
        };
        let entry = self
            .dms
            .get_mut(at_index)
            .ok_or_else(|| local("could not find the conversation that was just created"))?;
        if accepted {
            entry.accepted = true;
        }
        if entry.name.is_empty() && !name.is_empty() {
            entry.name = name;
        }
        entry.history.push(msg);
        entry.history.sort_by_key(|m| m.at);
        Ok(true)
    }
}

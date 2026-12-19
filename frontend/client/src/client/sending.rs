//! Sending a message and changing one already sent: replies, edits, reactions and deletes.

use super::*;

impl Client {
    // ---- messages ---------------------------------------------------------------------------------

    /// Sends a message the way the person chose, as a reply that pings the author of the message it answers (as Discord does by default).
    pub fn send_as(&mut self, guild: &GuildId, channel: &ChannelId, text: &str, reply_to: Option<&str>, mode: &SendMode) -> Result<()> {
        self.send_as_replying(guild, channel, text, reply_to, true, mode)
    }

    /// Like [`send_as`](Self::send_as), but says whether a reply pings the author of the message it answers. Turned off, the reply still
    /// points at the message; it just does not tell its author.
    pub fn send_as_replying(&mut self, guild: &GuildId, channel: &ChannelId, text: &str, reply_to: Option<&str>, ping: bool, mode: &SendMode) -> Result<()> {
        self.pings.reply_target = if ping {
            reply_to.filter(|r| !r.is_empty()).and_then(|id| self.history(guild, channel).iter().find(|m| m.id == id)).and_then(|m| Self::peer_from_hex(&m.sender).ok())
        } else {
            None
        };
        let sent = self.send_as_unpinged(guild, channel, text, reply_to, mode);
        self.pings.reply_target = None;
        sent
    }

    /// Sends a message the way the person chose: to everyone in the channel, to particular people and roles only, or unencrypted.
    pub(super) fn send_as_unpinged(
        &mut self,
        guild: &GuildId,
        channel: &ChannelId,
        text: &str,
        reply_to: Option<&str>,
        mode: &SendMode,
    ) -> Result<()> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(());
        }
        let reply: Option<[u8; 16]> = reply_to.filter(|r| !r.is_empty()).map(unhex).transpose()?;
        let handle = self.me.handle.clone();
        match mode {
            SendMode::Everyone => match reply_to.filter(|r| !r.is_empty()) {
                Some(r) => self.send_reply(guild, channel, text, r),
                None => self.send(guild, channel, text),
            },
            SendMode::Unencrypted => {
                if text.chars().count() > crate::guild::MAX_PLAIN_TEXT {
                    return Err(local(format!(
                        "an unencrypted message is at most {} characters",
                        crate::guild::MAX_PLAIN_TEXT
                    )));
                }
                self.send_out(
                    guild,
                    channel,
                    |t| Outgoing::Plain {
                        text: t,
                        name: &handle,
                        reply_to: reply,
                    },
                    text,
                )
            }
            SendMode::Only { accounts, roles } => {
                let gi = self.index(guild)?;
                let ci = live_mut!(self, gi)
                    .channels
                    .iter()
                    .position(|c| &c.id == channel)
                    .ok_or_else(|| local("unknown channel"))?;
                self.with_retry(gi, |c| {
                    c.with_conn(gi, |conn, session, c| {
                        let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                        let left_out = c.only_exclusions(&state, accounts, roles)?;
                        let mentions = c.prepare_mentions(gi, &state, channel, text)?;
                        let session_ch = &mut live_channel_mut!(c, gi, ci).session;
                        session_ch.exclude = left_out;
                        session_ch.mentions = mentions;
                        session_ch.thread = c.next_thread.take();
                        conn.send(
                            session,
                            &c.me,
                            &c.dev,
                            &c.peers,
                            &state,
                            &mut live_channel_mut!(c, gi, ci).session,
                            Outgoing::Text {
                                text,
                                name: &handle,
                                reply_to: reply,
                            },
                        )
                        .map(|_| ())
                    })
                })?;
                self.poll_one(gi).map(|_| ())?;
                self.save()
            }
        }
    }

    /// Everyone in the guild except the chosen people, everyone holding a chosen role, and you: the members a message for
    /// "only these" is kept from. People you ignore or block are never let back in by choosing them.
    pub(super) fn only_exclusions(
        &mut self,
        state: &GuildState,
        accounts: &[String],
        roles: &[String],
    ) -> Result<Vec<AccountRef>> {
        let mut allowed: Vec<AccountRef> = accounts
            .iter()
            .filter_map(|h| Self::peer_from_hex(h).ok())
            .collect();
        let role_ids: Vec<[u8; 16]> = roles.iter().filter_map(|r| unhex(r).ok()).collect();
        if !role_ids.is_empty() {
            for a in state.members() {
                if state
                    .member_roles(a)
                    .is_some_and(|have| role_ids.iter().any(|r| have.contains(r)))
                {
                    allowed.push(*a);
                }
            }
        }
        let hidden: Vec<AccountRef> = self
            .profile
            .ignored
            .iter()
            .chain(self.profile.blocked.iter())
            .filter_map(|h| Self::peer_from_hex(h).ok())
            .collect();
        allowed.retain(|a| *a != self.me.account && state.is_member(a) && !hidden.contains(a));
        if allowed.is_empty() {
            return Err(local(
                "choose at least one person or role who can read this message (people you ignore or block are never included)",
            ));
        }
        let unknown: Vec<AccountRef> = allowed
            .iter()
            .filter(|a| !self.peers.knows(a) && a.issuer == self.me.account.issuer)
            .copied()
            .collect();
        if !unknown.is_empty() {
            let _ = self.peers.refresh(&mut self.ident, unknown);
        }
        Ok(state
            .members()
            .filter(|a| **a != self.me.account && !allowed.contains(a))
            .copied()
            .collect())
    }

    pub fn send(&mut self, guild: &GuildId, channel: &ChannelId, text: &str) -> Result<()> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(());
        }
        let gi = self.index(guild)?;
        let ci = live_mut!(self, gi)
            .channels
            .iter()
            .position(|c| &c.id == channel)
            .ok_or_else(|| local("unknown channel"))?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let name = c.me.handle.clone();
                let hidden = c.prepare_exclusions(&state);
                let mentions = c.prepare_mentions(gi, &state, channel, text)?;
                let session_ch = &mut live_channel_mut!(c, gi, ci).session;
                session_ch.exclude = hidden;
                session_ch.mentions = mentions;
                session_ch.thread = c.next_thread.take();
                conn.send_text(
                    session,
                    &c.me,
                    &c.dev,
                    &c.peers,
                    &state,
                    &mut live_channel_mut!(c, gi, ci).session,
                    text,
                    &name,
                )
                .map(|_| ())
            })
        })?;
        self.poll_one(gi).map(|_| ())?;
        self.save()
    }

    /// Sends a message that replies to an earlier one (`reply_to` is that message's id).
    pub fn send_reply(
        &mut self,
        guild: &GuildId,
        channel: &ChannelId,
        text: &str,
        reply_to: &str,
    ) -> Result<()> {
        let id: [u8; 16] = unhex(reply_to)?;
        let handle = self.me.handle.clone();
        self.send_out(
            guild,
            channel,
            |t| Outgoing::Text {
                text: t,
                name: &handle,
                reply_to: Some(id),
            },
            text,
        )
    }

    /// Edits one of your own messages.
    pub fn edit(
        &mut self,
        guild: &GuildId,
        channel: &ChannelId,
        message: &str,
        text: &str,
    ) -> Result<()> {
        let id: [u8; 16] = unhex(message)?;
        self.send_out(
            guild,
            channel,
            |t| Outgoing::Edit {
                target: id,
                text: t,
            },
            text,
        )
    }

    /// Adds or removes your reaction on a message.
    pub fn react(
        &mut self,
        guild: &GuildId,
        channel: &ChannelId,
        message: &str,
        emoji: &str,
        add: bool,
    ) -> Result<()> {
        let id: [u8; 16] = unhex(message)?;
        self.send_out(
            guild,
            channel,
            |e| Outgoing::Reaction {
                target: id,
                emoji: e,
                add,
            },
            emoji,
        )
    }

    /// Deletes a message (yours, or anyone's if you can manage messages).
    pub fn delete(&mut self, guild: &GuildId, channel: &ChannelId, message: &str) -> Result<()> {
        let id: [u8; 16] = unhex(message)?;
        self.send_out(guild, channel, |_| Outgoing::Delete { target: id }, "")
    }

    pub(super) fn send_out<'a>(
        &mut self,
        guild: &GuildId,
        channel: &ChannelId,
        make: impl Fn(&'a str) -> Outgoing<'a>,
        arg: &'a str,
    ) -> Result<()> {
        let gi = self.index(guild)?;
        let ci = live_mut!(self, gi)
            .channels
            .iter()
            .position(|c| &c.id == channel)
            .ok_or_else(|| local("unknown channel"))?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let hidden = c.prepare_exclusions(&state);
                let mentions = c.prepare_mentions(gi, &state, channel, arg)?;
                let session_ch = &mut live_channel_mut!(c, gi, ci).session;
                session_ch.exclude = hidden;
                session_ch.mentions = mentions;
                session_ch.thread = c.next_thread.take();
                conn.send(
                    session,
                    &c.me,
                    &c.dev,
                    &c.peers,
                    &state,
                    &mut live_channel_mut!(c, gi, ci).session,
                    make(arg),
                )
                .map(|_| ())
            })
        })?;
        self.poll_one(gi).map(|_| ())?;
        self.save()
    }
}

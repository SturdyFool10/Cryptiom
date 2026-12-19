//! Threads and polls.

use super::*;

impl Client {
    /// What a thread says about itself (its name, whether it is private, its members, whether it is put away), if the channel has told this device.
    pub(super) fn thread_row(&self, guild: &GuildId, channel: &ChannelId, thread: &str) -> Option<(String, StoredSystem)> {
        self.history(guild, channel).iter().find_map(|h| h.system.as_ref().filter(|s| s.kind == "thread" && s.subject == thread).map(|s| (h.sender.clone(), s.clone())))
    }

    /// Writes in a thread. `thread` is the id of the message a public thread hangs from, or of a private thread. The first reply under a
    /// message starts its thread. In a private thread the message is sealed so that only its members can read it.
    pub fn send_in_thread(&mut self, guild: &GuildId, channel: &ChannelId, thread: &str, text: &str) -> Result<()> {
        let held = self.my_permissions_in(guild, channel)?;
        if !held.contains(Permissions::SEND_IN_THREADS) {
            return Err(local("you may not write in threads here"));
        }
        let thread_id: [u8; 16] = unhex(thread)?;
        let me = self.my_sender_id();
        match self.thread_row(guild, channel, thread) {
            Some((owner, s)) => {
                if s.archived && owner != me && !held.contains(Permissions::MANAGE_THREADS) {
                    return Err(local("this thread is put away; its owner can open it again"));
                }
                if s.private {
                    if owner != me && !s.members.contains(&me) {
                        return Err(local("you are not in this thread"));
                    }
                    let members: Vec<String> = s.members.iter().chain(std::iter::once(&owner)).cloned().collect();
                    return self.send_sealed_to(guild, channel, &members, Some(thread_id), text);
                }
            }
            None => {
                let started = self.history(guild, channel).iter().any(|m| m.thread == thread);
                if !started && !held.contains(Permissions::CREATE_PUBLIC_THREADS) {
                    return Err(local("you may not start threads here"));
                }
            }
        }
        self.next_thread = Some(thread_id);
        let sent = self.send(guild, channel, text);
        self.next_thread = None;
        sent
    }

    /// Sends a message only `members` can read (everyone else is left out of its keys).
    pub(super) fn send_sealed_to(&mut self, guild: &GuildId, channel: &ChannelId, members: &[String], thread: Option<[u8; 16]>, text: &str) -> Result<()> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(());
        }
        let handle = self.me.handle.clone();
        let accounts: Vec<AccountRef> = members.iter().filter_map(|m| Self::peer_from_hex(m).ok()).collect();
        let gi = self.index(guild)?;
        let ci = live_mut!(self, gi).channels.iter().position(|c| &c.id == channel).ok_or_else(|| local("unknown channel"))?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let hex_accounts: Vec<String> = accounts.iter().map(Self::peer_hex).collect();
                let left_out = c.only_exclusions(&state, &hex_accounts, &[])?;
                let session_ch = &mut live_channel_mut!(c, gi, ci).session;
                session_ch.exclude = left_out;
                session_ch.thread = thread;
                conn.send(session, &c.me, &c.dev, &c.peers, &state, &mut live_channel_mut!(c, gi, ci).session, Outgoing::Text { text, name: &handle, reply_to: None }).map(|_| ())
            })
        })?;
        self.poll_one(gi).map(|_| ())?;
        self.save()
    }

    /// Sends a note about a thread (its name, members, whether it is put away): to the whole channel, or, for a private thread, only to
    /// its members.
    #[allow(clippy::too_many_arguments)] // everything a thread note says
    pub(super) fn send_thread_note(&mut self, guild: &GuildId, channel: &ChannelId, id: &[u8; 16], name: &str, private: bool, archived: bool, members: &[String]) -> Result<()> {
        let flags = u64::from(private) | (u64::from(archived) << 1);
        let body = Obj::new().put(0, "thread").put(1, id.as_slice()).put(2, name).put(3, flags).put(4, Value::Array(members.iter().map(|m| Value::Text(m.clone())).collect())).build();
        if !private {
            return self.send_out(guild, channel, |_| Outgoing::System { body: &body }, "");
        }
        let gi = self.index(guild)?;
        let ci = live_mut!(self, gi).channels.iter().position(|c| &c.id == channel).ok_or_else(|| local("unknown channel"))?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let left_out = c.only_exclusions(&state, members, &[])?;
                live_channel_mut!(c, gi, ci).session.exclude = left_out;
                conn.send(session, &c.me, &c.dev, &c.peers, &state, &mut live_channel_mut!(c, gi, ci).session, Outgoing::System { body: &body }).map(|_| ())
            })
        })?;
        self.poll_one(gi).map(|_| ())?;
        self.save()
    }

    /// Starts a thread with a name. A public one hangs from the message `root`; a private one stands alone and only `members` (and you) can
    /// read it, because what is said in it is sealed to them. Returns the thread's id.
    pub fn create_thread(&mut self, guild: &GuildId, channel: &ChannelId, name: &str, private: bool, members: &[String], root: Option<&str>) -> Result<String> {
        let held = self.my_permissions_in(guild, channel)?;
        let need = if private { Permissions::CREATE_PRIVATE_THREADS } else { Permissions::CREATE_PUBLIC_THREADS };
        if !held.contains(need) {
            return Err(local(if private { "you may not start private threads here" } else { "you may not start threads here" }));
        }
        let name: String = name.trim().chars().take(100).collect();
        if name.is_empty() {
            return Err(local("a thread needs a name"));
        }
        let id: [u8; 16] = match (private, root.filter(|r| !r.is_empty())) {
            (false, Some(r)) => unhex(r)?,
            _ => cryptiom_crypto_suite::random::array().map_err(local)?,
        };
        let me = self.my_sender_id();
        let mut all: Vec<String> = members.iter().filter(|m| **m != me).cloned().collect();
        all.sort();
        all.dedup();
        if private {
            all.push(me);
        }
        self.send_thread_note(guild, channel, &id, &name, private, false, if private { &all } else { &[] })?;
        Ok(hex(&id))
    }

    /// Renames a thread, puts it away or opens it again, or (for a private thread) changes who is in it. Only its owner, or someone who
    /// manages threads, may. Someone added to a private thread reads what is said after that, not what came before.
    pub fn update_thread(&mut self, guild: &GuildId, channel: &ChannelId, thread: &str, name: Option<&str>, archived: Option<bool>, members: Option<&[String]>) -> Result<()> {
        let held = self.my_permissions_in(guild, channel)?;
        let me = self.my_sender_id();
        let (owner, current) = self.thread_row(guild, channel, thread).ok_or_else(|| local("that thread has not been named yet: name it first"))?;
        if owner != me && !held.contains(Permissions::MANAGE_THREADS) {
            return Err(local("only the thread's owner, or someone who manages threads, may change it"));
        }
        let name: String = name.map_or(current.text.clone(), |n| n.trim().chars().take(100).collect());
        if name.is_empty() {
            return Err(local("a thread needs a name"));
        }
        let mut people = members.map_or(current.members.clone(), <[String]>::to_vec);
        if current.private && !people.contains(&owner) {
            people.push(owner);
        }
        people.sort();
        people.dedup();
        let id: [u8; 16] = unhex(thread)?;
        self.send_thread_note(guild, channel, &id, &name, current.private, archived.unwrap_or(current.archived), if current.private { &people } else { &[] })
    }

    /// Asks the channel a question with 2 to 10 options. `ends_in` closes the voting after that long.
    #[allow(clippy::too_many_arguments)] // a question, its options, how it is counted, when it ends, and where it goes
    pub fn send_poll(&mut self, guild: &GuildId, channel: &ChannelId, question: &str, options: &[String], multi: bool, ends_in: Option<std::time::Duration>, thread: Option<&str>) -> Result<()> {
        let question = question.trim();
        let options: Vec<String> = options.iter().map(|o| o.trim().to_owned()).filter(|o| !o.is_empty()).collect();
        if question.is_empty() || question.chars().count() > crate::guild::MAX_POLL_QUESTION {
            return Err(local(format!("a poll's question is 1 to {} characters", crate::guild::MAX_POLL_QUESTION)));
        }
        if !(2..=crate::guild::MAX_POLL_OPTIONS).contains(&options.len()) || options.iter().any(|o| o.chars().count() > crate::guild::MAX_POLL_OPTION) {
            return Err(local(format!("a poll has 2 to {} options of at most {} characters", crate::guild::MAX_POLL_OPTIONS, crate::guild::MAX_POLL_OPTION)));
        }
        if !self.my_permissions_in(guild, channel)?.contains(Permissions::CREATE_POLLS) {
            return Err(local("you may not create polls here"));
        }
        let ends_at = ends_in.map_or(0, |d| UtcMicros::now().as_unix_micros().saturating_add(i64::try_from(d.as_micros()).unwrap_or(i64::MAX)));
        let handle = self.me.handle.clone();
        self.next_thread = thread.filter(|t| !t.is_empty()).map(unhex).transpose()?;
        let sent = self.send_out(guild, channel, |q| Outgoing::Poll { question: q, name: &handle, options: &options, multi, ends_at }, question);
        self.next_thread = None;
        sent
    }

    /// Votes on a poll (your earlier vote on it is replaced; no choices takes your vote back).
    pub fn vote(&mut self, guild: &GuildId, channel: &ChannelId, poll: &str, choices: &[u32]) -> Result<()> {
        let found = self.history(guild, channel).iter().find(|m| m.id == poll).and_then(|m| m.poll.clone()).ok_or_else(|| local("that poll is not here"))?;
        if found.ends_at != 0 && UtcMicros::now().as_unix_micros() > found.ends_at {
            return Err(local("voting on this poll has closed"));
        }
        if choices.iter().any(|c| (*c as usize) >= found.options.len()) || (!found.multi && choices.len() > 1) {
            return Err(local("that is not a choice in this poll"));
        }
        let target: [u8; 16] = unhex(poll)?;
        self.send_out(guild, channel, |_| Outgoing::Vote { target, choices }, "")
    }

    /// Whether you may rename, put away and change the members of anyone's threads in a channel.
    pub fn may_manage_threads(&self, guild: &GuildId, channel: &ChannelId) -> bool {
        self.my_permissions_in(guild, channel).is_ok_and(|p| p.contains(Permissions::MANAGE_THREADS))
    }

    /// What you may do in a channel, by the guild's rules as of the last time they were fetched.
    pub fn my_permissions_in(&self, guild: &GuildId, channel: &ChannelId) -> Result<Permissions> {
        let g = self.guilds.iter().find(|g| g.id == *guild).ok_or_else(|| local("unknown guild"))?;
        let bits = g.admin.channel_permissions.iter().find(|(c, _)| c == channel).map_or(g.admin.my_permissions, |(_, p)| *p);
        Ok(Permissions::from_bits_truncate(bits))
    }
}

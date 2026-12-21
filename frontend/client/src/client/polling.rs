//! Keeping up: looking at each guild, the messages that come, presence, and what happens when this device is removed.

use super::*;

impl Client {
    /// Checks every guild for new channels and messages. Returns what is new.
    pub fn poll(&mut self) -> Result<Vec<Update>> {
        // Cheap when nothing is due (no network): a computer that is used keeps its certificate in date.
        if let Err(e) = self.renew_device_cert() {
            tracing::debug!(error = %e, "could not renew this computer's certificate yet");
        }
        let mut out = Vec::new();
        // Each guild on its own: one whose server is gone never stops the others being looked at. An error is returned only when every guild looked at failed.
        let (mut looked, mut failed, mut first_error) = (0usize, 0usize, None);
        for gi in self.poll_indices() {
            looked += 1;
            match self.poll_one(gi) {
                Ok(updates) => {
                    self.note_guild_ok(gi);
                    out.extend(updates);
                }
                Err(e) => {
                    failed += 1;
                    self.note_guild_failure(gi, &e);
                    first_error.get_or_insert(e);
                }
            }
        }
        // Guilds that could not be reached are looked for where they went: notes left at the identity server, and standby servers.
        self.follow_notes();
        self.tend_standby();
        if looked > 0 && failed == looked && let Some(e) = first_error {
            return Err(e);
        }
        if self.last_beat.is_none_or(|t| t.elapsed() >= BEAT) {
            self.beat();
        }
        self.follow_push();
        // Accepted applications become guilds in the list; the next snapshot shows them.
        self.check_applications()?;
        if !out.is_empty() {
            self.save()?;
        }
        Ok(out)
    }

    /// Chooses what to declare to every guild (the client's own choice; the server infers nothing). Sent now.
    pub fn set_status(&mut self, status: Presence) {
        self.status = status;
        self.note_visibility();
        self.beat();
    }

    /// Says whether you are typing in a channel (see `GuildServer::set_typing`). Best effort: typing never blocks anything.
    pub fn set_typing(&mut self, guild: &GuildId, channel: &ChannelId, typing: bool) -> Result<()> {
        let gi = self.index(guild)?;
        self.with_conn(gi, |conn, session, _| conn.set_typing(session, guild, channel, typing))
    }

    /// The names of the other people typing in a channel right now, not counting anyone you have ignored or blocked.
    pub fn typers(&mut self, guild: &GuildId, channel: &ChannelId) -> Result<Vec<String>> {
        let gi = self.index(guild)?;
        let who = self.with_conn(gi, |conn, session, _| conn.typing_in(session, guild, channel))?;
        self.learn_names(&who);
        let mut names: Vec<String> = who
            .iter()
            .map(Self::peer_hex)
            .filter(|a| !self.is_hidden(a))
            .map(|a| self.display_name(&a))
            .collect();
        names.sort_by_key(|n| n.to_lowercase());
        Ok(names)
    }

    /// True once after a refresh changed who is online or how.
    pub fn take_presence_changed(&mut self) -> bool {
        std::mem::take(&mut self.presence_changed)
    }

    pub fn status(&self) -> Presence {
        self.status
    }

    /// Tells every guild we are going offline. Call when the app closes; if it is not called the declaration just expires.
    pub fn go_offline(&mut self) {
        let ids: Vec<GuildId> = self.guilds.iter().map(|g| g.id).collect();
        for (gi, guild) in ids.into_iter().enumerate() {
            let _ = self.with_conn(gi, |conn, session, _| {
                conn.set_presence(session, &guild, None)
            });
        }
    }

    /// Sends our status to every guild and learns who else is online. Best effort: a guild that does not answer
    /// keeps its last known list until the next beat.
    pub(super) fn beat(&mut self) {
        self.last_beat = Some(Instant::now());
        let status = self.status;
        // Presence and cards are shared with the guilds on screen only: declaring them to every guild is thousands of calls every 15 seconds.
        for gi in self.watched_indices() {
            let Some(guild) = self.guilds.get(gi).map(|g| g.id) else { continue };
            let seen = self.with_conn(gi, |conn, session, _| {
                conn.set_presence(
                    session,
                    &guild,
                    Some(status).filter(|s| *s != Presence::Invisible),
                )?;
                conn.presence(session, &guild)
            });
            if let Ok(list) = seen {
                let map: std::collections::BTreeMap<String, Presence> =
                    list.iter().map(|(a, p)| (Self::peer_hex(a), *p)).collect();
                let Some(g) = self.guilds.get_mut(gi) else {
                    continue;
                };
                for m in &mut g.admin.members {
                    m.status = map.get(&m.account).copied();
                }
                self.presence_changed |= g.presence != map;
                g.presence = map;
            }
            self.exchange_cards(gi, guild);
        }
    }

    pub(super) fn poll_one(&mut self, gi: usize) -> Result<Vec<Update>> {
        // A guild that said it moved is followed before anything else is asked of its old server, which takes nothing new.
        if live_mut!(self, gi).moved.is_some() {
            match self.follow_guild_move(gi) {
                Ok(_) => {}
                Err(e) => {
                    tracing::debug!(error = %e, "could not follow a guild that moved yet");
                    return Ok(vec![]);
                }
            }
        }
        let polled = self.poll_guild(gi);
        // The poll may have found that the guild moved: follow now rather than at the next look.
        if live_mut!(self, gi).moved.is_some() && self.follow_guild_move(gi).is_ok() {
            return self.poll_guild(gi);
        }
        // Cards are kept up between beats (see `tend_cards`).
        if polled.is_ok() {
            self.tend_cards(gi);
        }
        match polled {
            // The server says, in so many words, that this account is not in the guild (it was removed, or banned): that, and only that, ends what this device holds from
            // it, because it destroys the keys and the history for good. Every other refusal (a channel one may not read, a call one may not join, a server that could
            // not answer just now, rate limiting) is an error to report and try again, never a removal. The server's word is checked against the log it keeps,
            // which this device verifies for itself, before anything is destroyed.
            Err(e @ ClientError::Server {
                code: ErrorCode::NotAMember | ErrorCode::Banned,
                ..
            }) => match self.membership_gone(gi) {
                Some(banned) => {
                    tracing::warn!(error = %e, banned, "this account is no longer in the guild: removing it from this device");
                    self.purge_guild(gi, banned)?;
                    Ok(vec![])
                }
                None => {
                    tracing::warn!(error = %e, "the server said this account is not in the guild, but its log says it is: the guild was kept");
                    Err(e)
                }
            },
            other => other,
        }
    }

    /// Whether the guild's log, fetched now and verified here, says this account is no longer in the guild: `Some(true)` if it is banned, `Some(false)` if it is simply
    /// not a member, `None` if it is a member (or the log could not be had: no network, a server that could not answer). Not being able to ask is never "gone".
    pub(super) fn membership_gone(&mut self, gi: usize) -> Option<bool> {
        let guild = self.guilds.get(gi)?.id;
        let answer = self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let (state, _) = conn.state_with_log(session, &guild, &mut c.ident, &mut c.peers)?;
                Ok((state.is_member(&c.me.account), state.is_banned(&c.me.account)))
            })
        });
        match answer {
            Ok((false, banned)) => Some(banned),
            _ => None,
        }
    }

    /// This device lost access to a guild. Everything that came from that access is destroyed now: the call, the
    /// key groups and epoch secrets of every channel, the message history, the cached keys of other people, and
    /// the saved profile is rewritten without any of it. The person is told.
    pub(super) fn purge_guild(&mut self, gi: usize, banned: bool) -> Result<()> {
        let g = self.guilds.remove(gi);
        if self.call.as_ref().is_some_and(|c| c.guild == g.id)
            && let Some(c) = self.call.take()
        {
            c.handle.stop();
        }
        for ch in &g.channels {
            let _ = self.dev.forget_group(ch.id);
        }
        let name = if g.name.is_empty() { "that server" } else { &g.name };
        self.notices.push(if banned {
            format!("You were banned from {name}. Its messages and keys were removed from this device.")
        } else {
            format!("You are no longer in {name}. Its messages and keys were removed from this device.")
        });
        // Secret types zeroize as they drop; the history and the rest go with the guild entry.
        drop(g);
        self.peers = PeerKeys::with_pins(self.peers.pins());
        let still_known: std::collections::HashSet<String> = self
            .guilds
            .iter()
            .flat_map(|g| {
                g.channels
                    .iter()
                    .flat_map(|c| c.history.iter().map(|m| m.sender.clone()))
            })
            .chain(self.dms.iter().map(|d| d.peer.clone()))
            .collect();
        self.names.retain(|k, _| still_known.contains(k));
        self.save()
    }

    /// Compares the server's log with the one seen before. A server restored from an older backup shows a shorter
    /// log: events this device signed are sent back to it, and the rest are reported. A log that disagrees with the
    /// earlier one is reported as a danger, and the earlier one is kept so the disagreement stays visible.
    pub(super) fn check_history(
        &mut self,
        gi: usize,
        log: &[guild_state::GuildEvent],
        conn: &mut GuildServer<PinnedTls>,
        session: &GuildSession,
    ) -> Result<()> {
        use crate::guild::{LogCheck, compare_logs};
        let guild = live_mut!(self, gi).id;
        let before = live_mut!(self, gi).warning.clone();
        match compare_logs(&live_mut!(self, gi).known_log, log) {
            LogCheck::Consistent => {
                if log.len() > live_mut!(self, gi).known_log.len() {
                    live_mut!(self, gi).known_log = log.to_vec();
                    let _ = self.save();
                }
                live_mut!(self, gi).warning = None;
                if before.is_some() {
                    self.notices.push(format!(
                        "{} has its full history again.",
                        live_mut!(self, gi).name
                    ));
                }
            }
            LogCheck::Behind { missing } => {
                let known = live_mut!(self, gi).known_log.clone();
                let (mut next, mut sent) = (log.len(), 0);
                while let Some(ev) = known.get(next) {
                    if ev.author != self.me.account
                        || ev.device != self.me.device_id()
                        || conn.resubmit_event(session, &guild, ev).is_err()
                    {
                        break;
                    }
                    next += 1;
                    sent += 1;
                }
                let left = known.len() - next;
                live_mut!(self, gi).warning = (left > 0).then(|| format!("This server lost {left} recent change{} to this community, probably because it was restored from an older backup. {sent} {} sent back from this device; the rest need the people who made them to open the app. Until then, be careful with recent role, ban and invite changes.", if left == 1 { "" } else { "s" }, if sent == 1 { "was" } else { "were" }));
                if sent > 0 {
                    self.notices.push(format!(
                        "{} lost {missing} change{} after a restore; {sent} from you {} restored.",
                        live_mut!(self, gi).name,
                        if missing == 1 { "" } else { "s" },
                        if sent == 1 { "was" } else { "were" }
                    ));
                }
            }
            LogCheck::Fork { at } => {
                live_mut!(self, gi).warning = Some(format!(
                    "DANGER: this server's history differs from what you saw before, starting at event {at}. It may have been restored and then changed, or it may be lying. Do not trust new changes here until the owner confirms."
                ));
            }
        }
        if live_mut!(self, gi).warning != before
            && let Some(w) = live_mut!(self, gi).warning.clone()
        {
            self.notices.push(w);
        }
        Ok(())
    }

    pub(super) fn poll_guild(&mut self, gi: usize) -> Result<Vec<Update>> {
        let guild = live_mut!(self, gi).id;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
            let (state, log) = conn.state_with_log(session, &guild, &mut c.ident, &mut c.peers)?;
            // Said to have moved to another server: nothing more is asked of this one, and the next step follows it.
            let moved = state.moved_to().filter(|m| m.installation != conn.key().to_bytes()).cloned();
            live_mut!(c, gi).moved = moved.clone();
            if moved.is_some() {
                return Ok(Vec::new());
            }
            c.check_history(gi, &log, conn, session)?;
            // People this account talks to who moved are found in the guilds they share too.
            c.learn_moves_from(&state);
            // Not a member any more (removed or banned): the guild log is readable, so this is seen at once, before
            // any other request is refused.
            if !state.is_member(&c.me.account) {
                let (code, message) = if state.is_banned(&c.me.account) { (ErrorCode::Banned, "banned from this guild") } else { (ErrorCode::NotAMember, "no longer a member of this guild") };
                return Err(ClientError::Server { status: 403, code, message: message.into() });
            }
            // The key that names are sealed under: take the copies made for this device, and do what falls to it (make, replace or share the key). A failure here
            // is not the poll's: names stay as they were, and the next look tries again.
            let state = match c.tend_names(gi, conn, session, state.clone()) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "could not tend the key this guild's names are sealed under yet");
                    state
                }
            };
            c.refresh_admin(gi, &state)?;
            // A channel whose keys were rotated away from this device while it is still a member (an interrupted
            // removal of someone else, or a rotation aimed at a different device) is joined again.
            for ci in 0..live_mut!(c, gi).channels.len() {
                // Wait out a removal that may still be in progress before rejoining.
                if !live_channel_mut!(c, gi, ci).session.is_removed() || live_channel_mut!(c, gi, ci).session.removed_for() < c.rejoin_grace {
                    continue;
                }
                let Some(seq) = admission_of(&state, &c.me.account) else { continue };
                let id = live_channel_mut!(c, gi, ci).id;
                if let Ok(mut fresh) = conn.join_channel(session, &c.me, &c.dev, &c.peers, &state, id, seq) {
                    fresh.continue_from(&live_channel_mut!(c, gi, ci).session);
                    live_channel_mut!(c, gi, ci).session = fresh;
                }
            }
            // Channels created since we last looked.
            let known: Vec<ChannelId> = live_mut!(c, gi).channels.iter().map(|ch| ch.id).collect();
            let my_admission = admission_of(&state, &c.me.account);
            let mut state = state;
            let new: Vec<(ChannelId, String, bool)> = state.channels().filter(|ch| (ch.kind.carries_messages() || ch.kind.is_voice()) && !known.contains(&ch.id)).map(|ch| (ch.id, c.name_ring(gi).name(&ch.meta, Kind::Channel), ch.kind.is_voice())).collect();
            for (id, name, voice) in new {
                let Some(seq) = my_admission else { continue };
                match conn.join_channel(session, &c.me, &c.dev, &c.peers, &state, id, seq) {
                    Ok(s) => {
                        live_mut!(c, gi).channels.push(LiveChannel { id, name, voice, roster: vec![], session: s, history: vec![], deferred: Vec::new(), keyed: None });
                        state = conn.state(session, &guild, &mut c.ident, &mut c.peers)?;
                    }
                    // Say why rather than leaving a channel silently missing; the next poll tries again.
                    Err(e) => tracing::warn!(error = %e, channel = %name, "could not join a channel yet"),
                }
            }
            // Names show as the key allows: one that was locked a moment ago reads now, and one that was renamed is the new one.
            let ring = c.name_ring(gi);
            live_mut!(c, gi).name = ring.name(state.meta(), Kind::Guild);
            for ci in 0..live_mut!(c, gi).channels.len() {
                let id = live_channel_mut!(c, gi, ci).id;
                let Some(now) = state.channel(&id).map(|ch| ring.name(&ch.meta, Kind::Channel)) else { continue };
                if live_channel_mut!(c, gi, ci).name != now {
                    live_channel_mut!(c, gi, ci).name = now;
                    c.presence_changed = true;
                }
            }
            let mut updates = Vec::new();
            for ci in 0..live_mut!(c, gi).channels.len() {
                if live_channel_mut!(c, gi, ci).voice {
                    c.voice_upkeep(gi, ci, &state, conn, session)?;
                    continue;
                }
                if live_channel_mut!(c, gi, ci).session.is_removed() {
                    continue;
                }
                let chan = &mut live_channel_mut!(c, gi, ci);
                let msgs = conn.read(session, &c.dev, &c.me, &c.peers, &state, &mut chan.session)?;
                // A computer whose certificate was revoked (lost, or replaced by a recovery), or whose account has left the guild, must not stay in the key group:
                // it still holds the keys, and its leaf stops anyone new from joining by external commit. Whoever notices
                // takes it out; if two do at once, the second simply finds it gone.
                let stale: Vec<shared_core::DeviceId> = live_channel!(c, gi, ci).session.keyed_certs().unwrap_or_default().iter().filter(|cert| !state.is_member(&cert.account) || c.peers.log_of(&cert.account).is_some_and(|l| l.revoked_at(&cert.device_id).is_some())).map(|cert| cert.device_id).collect();
                for device in stale {
                    if let Err(e) = conn.remove_device_from_channel(session, &c.me, &c.dev, &c.peers, &state, &mut live_channel_mut!(c, gi, ci).session, &device) {
                        tracing::debug!(error = %e, "could not remove a revoked computer from a channel's keys yet");
                    }
                }
                // After the read, which applies any new key-group commits, so this is the group as it is now.
                let report = c.keyed_report(&state, live_channel!(c, gi, ci));
                let chan = &mut live_channel_mut!(c, gi, ci);
                chan.keyed = report;
                let mut fresh: Vec<StoredMessage> = Vec::new();
                // Webhook posts are plain and separately numbered; a server without them just has nothing to give.
                let seen = chan.history.iter().filter(|h| h.webhook).map(|h| h.seq).max().unwrap_or(0);
                if let Ok(posts) = conn.webhook_posts(session, &guild, &chan.id, seen) {
                    for p in posts {
                        let name = state.webhook(&p.webhook).map(|w| w.webhook.name.clone()).unwrap_or_default();
                        let row = StoredMessage { seq: p.seq, id: format!("webhook-{}-{}", hex(&p.webhook), p.seq), sender: format!("webhook:{}", hex(&p.webhook)), name, text: p.text, at: p.at.as_unix_micros(), readable: true, webhook: true, ..Default::default() };
                        chan.history.push(row.clone());
                        fresh.push(row);
                    }
                }
                let mut changed = apply_messages(chan, &state, msgs, &mut fresh);
                // Messages that expired on the server come off this device's history, whether or not anything new was said; what was said about one that arrived in this very
                // look (it expired before it was read) is applied now that it is there.
                if state.channel(&chan.id).is_some_and(|c| c.expire_secs != 0) {
                    changed |= forget_expired(conn, session, chan);
                }
                if fresh.is_empty() && !changed {
                    continue;
                }
                let stored = fresh;
                updates.push(Update { guild, channel: chan.id, messages: stored });
            }
            Ok(updates)
            })
        })
    }
}


/// Puts messages (oldest first) into a channel's history as the rules for each kind say: a text, poll or thread note becomes a row (also pushed to `fresh`), and an edit,
/// reaction, vote or delete changes the row it is about, or waits (see [`StoredMod`]) when that row has not been loaded. Whether anything besides a new row changed.
pub(super) fn apply_messages(chan: &mut LiveChannel, state: &GuildState, msgs: Vec<crate::guild::Message>, fresh: &mut Vec<StoredMessage>) -> bool {
    let mut changed = false;
    let channel_id = chan.id;
    for m in msgs {
        let sender = hex(&[m.sender.issuer.as_bytes().as_slice(), m.sender.subject.as_bytes().as_slice()].concat());
        match m.kind {
            MessageKind::Text if m.thread.as_deref().is_some_and(|t| !thread_allows(&chan.history, t, &sender, state.permissions_in(&m.sender, &channel_id))) => {
                // From someone who may not write in that thread: not shown (it is not stored either).
            }
            MessageKind::Poll { options, multi, ends_at } => {
                if state.permissions_in(&m.sender, &channel_id).contains(Permissions::CREATE_POLLS) {
                    let row = StoredMessage { seq: m.channel_seq, id: m.id, sender, name: m.name, text: m.text, at: m.accepted_at.as_unix_micros(), readable: true, sealing: m.sealing.to_u8(), thread: m.thread.unwrap_or_default(), poll: Some(Box::new(StoredPoll { options, multi, ends_at })), ..Default::default() };
                    chan.history.push(row.clone());
                    fresh.push(row);
                }
            }
            MessageKind::System { body } => {
                let kind = body.get(0).and_then(Value::as_text).unwrap_or_default().to_owned();
                let subject: Option<[u8; 16]> = body.get(1).and_then(Value::as_bytes).and_then(|b| b.try_into().ok());
                let text = body.get(2).and_then(Value::as_text).unwrap_or_default().chars().take(400).collect::<String>();
                if kind == "thread"
                    && let Some(id) = subject
                {
                    let held = state.permissions_in(&m.sender, &channel_id);
                    let thread = hex(&id);
                    let flags = body.get(3).and_then(Value::as_u64).unwrap_or(0);
                    let members: Vec<String> = match body.get(4) {
                        Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_text().map(str::to_owned)).take(100).collect(),
                        _ => Vec::new(),
                    };
                    let existing = chan.history.iter().position(|h| h.system.as_ref().is_some_and(|s| s.kind == "thread" && s.subject == thread));
                    let name: String = text.chars().take(100).collect();
                    match existing {
                        // Only the one who made a thread, or someone who manages threads, changes it. Whether it is private never changes.
                        Some(i) => {
                            let owner = chan.history.get(i).is_some_and(|h| h.sender == sender);
                            if (owner || held.contains(Permissions::MANAGE_THREADS))
                                && let Some(row) = chan.history.get_mut(i)
                                && let Some(s) = row.system.as_mut()
                            {
                                s.text = name;
                                s.archived = flags & 2 != 0;
                                if s.private {
                                    s.members = members;
                                }
                            }
                        }
                        None => {
                            let private = flags & 1 != 0;
                            // A thread that hangs from a message is its writer's to name, unless someone manages threads.
                            let root_ok = chan.history.iter().find(|h| h.id == thread).is_none_or(|root| root.sender == sender || held.contains(Permissions::MANAGE_THREADS));
                            if root_ok && held.contains(if private { Permissions::CREATE_PRIVATE_THREADS } else { Permissions::CREATE_PUBLIC_THREADS }) && !name.trim().is_empty() {
                                chan.history.push(StoredMessage { seq: m.channel_seq, id: m.id, sender, at: m.accepted_at.as_unix_micros(), readable: true, system: Some(Box::new(StoredSystem { kind, subject: thread, text: name, members: if private { members } else { Vec::new() }, private, archived: flags & 2 != 0 })), ..Default::default() });
                            }
                        }
                    }
                } else if kind == "event_place"
                    && let Some(id) = subject
                    && let Some((_, creator)) = state.events().into_iter().find(|(e, _)| e.id == id)
                    && (*creator == m.sender || state.permissions_in(&m.sender, &channel_id).contains(Permissions::MANAGE_EVENTS))
                {
                    let subject = hex(&id);
                    match chan.history.iter_mut().find(|h| h.system.as_ref().is_some_and(|s| s.kind == "event_place" && s.subject == subject)) {
                        Some(row) => row.system = Some(Box::new(StoredSystem { kind, subject, text, ..Default::default() })),
                        None => chan.history.push(StoredMessage { seq: m.channel_seq, id: m.id, sender, at: m.accepted_at.as_unix_micros(), readable: true, system: Some(Box::new(StoredSystem { kind, subject, text, ..Default::default() })), ..Default::default() }),
                    }
                }
                changed = true;
            }
            MessageKind::Vote { target, choices } => {
                let change = StoredMod { kind: ModKind::Vote, target, sender, choices, at: m.accepted_at.as_unix_micros(), ..Default::default() };
                changed = true;
                if !apply_mod(&mut chan.history, &change) {
                    defer(chan, change);
                }
            }
            MessageKind::Text => {
                let row = StoredMessage { seq: m.channel_seq, id: m.id, sender, name: m.name, text: if m.readable { m.text } else { String::new() }, at: m.accepted_at.as_unix_micros(), readable: m.readable, sealing: m.sealing.to_u8(), mentions_you: m.mentions_you, mentions: m.mentions, msg_key: m.msg_key.map(|k| k.to_vec()).unwrap_or_default(), inner_key: m.inner_key.map(|k| k.to_vec()).unwrap_or_default(), reply_to: m.reply_to.unwrap_or_default(), thread: m.thread.unwrap_or_default(), files: m.files.iter().map(|f| StoredFile { id: hex(&f.id), name: f.file_name.clone(), media_type: f.media_type.clone(), size: f.plaintext_size, reference: cbor::encode(&f.to_value()).unwrap_or_default(), spoiler: f.spoiler }).collect(), ..Default::default() };
                chan.history.push(row.clone());
                fresh.push(row);
            }
            MessageKind::Edit { target } => {
                let change = StoredMod { kind: ModKind::Edit, target, sender, text: m.text, ..Default::default() };
                changed = true;
                if !apply_mod(&mut chan.history, &change) {
                    defer(chan, change);
                }
            }
            MessageKind::Reaction { target, emoji, add } => {
                let change = StoredMod { kind: ModKind::Reaction, target, sender, emoji, add, ..Default::default() };
                changed = true;
                if !apply_mod(&mut chan.history, &change) {
                    defer(chan, change);
                }
            }
            MessageKind::Delete { target } => {
                // A tombstone comes from the server itself (which checked permission); an explicit delete is honoured for the author or for someone who can manage messages.
                let by_unknown = m.sender.issuer.as_bytes() == &[0; 16];
                let overrides = by_unknown || state.permissions_in(&m.sender, &channel_id).contains(Permissions::MANAGE_MESSAGES);
                let change = StoredMod { kind: ModKind::Delete, target, sender, overrides, ..Default::default() };
                changed = true;
                if !apply_mod(&mut chan.history, &change) {
                    defer(chan, change);
                }
            }
        }
    }
    changed
}

/// How many changes to messages that are not loaded are kept for a channel (the oldest are let go of past this).
const MAX_DEFERRED: usize = 5000;

/// Waits with a change until the message it is about is loaded.
fn defer(chan: &mut LiveChannel, change: StoredMod) {
    chan.deferred.push(change);
    if chan.deferred.len() > MAX_DEFERRED {
        chan.deferred.remove(0);
    }
}

/// Makes a change to the message it is about. False when that message is not in `history` (it may be loaded later); true when it is, whether or not the rules let the
/// change through (an edit by someone who did not write the message is simply not made).
fn apply_mod(history: &mut [StoredMessage], change: &StoredMod) -> bool {
    let sender = change.sender.clone();
    match change.kind {
        ModKind::Edit => {
            let Some(row) = history.iter_mut().find(|h| h.id == change.target) else { return false };
            // Only the author can edit their own message.
            if row.sender == sender && !row.deleted {
                row.text = change.text.clone();
                row.edited = true;
            }
        }
        ModKind::Reaction => {
            let Some(row) = history.iter_mut().find(|h| h.id == change.target) else { return false };
            match row.reactions.iter_mut().find(|r| r.emoji == change.emoji) {
                Some(r) => {
                    if change.add && !r.by.contains(&sender) {
                        r.by.push(sender);
                    } else if !change.add {
                        r.by.retain(|b| b != &sender);
                    }
                }
                None if change.add => row.reactions.push(StoredReaction { emoji: change.emoji.clone(), by: vec![sender] }),
                None => {}
            }
            // A reaction nobody holds any more is dropped.
            row.reactions.retain(|r| !r.by.is_empty());
        }
        ModKind::Vote => {
            let Some(row) = history.iter_mut().find(|h| h.id == change.target) else { return false };
            if let Some(p) = row.poll.clone()
                && (p.ends_at == 0 || change.at <= p.ends_at)
                && change.choices.iter().all(|c| (*c as usize) < p.options.len())
                && (p.multi || change.choices.len() <= 1)
            {
                row.votes.retain(|v| v.by != sender);
                let mut seen = Vec::new();
                for c in &change.choices {
                    if !seen.contains(c) {
                        seen.push(*c);
                    }
                }
                if !seen.is_empty() {
                    row.votes.push(StoredVote { by: sender, choices: seen });
                }
            }
        }
        ModKind::Delete => {
            let Some(row) = history.iter_mut().find(|h| h.id == change.target) else { return false };
            if change.overrides || row.sender == sender {
                row.deleted = true;
                row.text.clear();
                row.reactions.clear();
                // The files go with the message, including the ciphertext kept on this computer.
                for f in row.files.drain(..) {
                    let _ = std::fs::remove_file(crate::filecache::cache_dir().join(&f.id));
                }
            }
        }
    }
    true
}

impl Client {
    /// Loads the next chunk of older messages of a channel (the ones before what is shown), puts them in front of its history and applies the changes that were waiting for
    /// them. False when there was nothing older. Nothing here is "new": it makes no unread count and no notification.
    pub fn load_older(&mut self, guild: &GuildId, channel: &ChannelId) -> Result<bool> {
        let gi = self.index(guild)?;
        let guild = *guild;
        let channel = *channel;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let Some(ci) = live_mut!(c, gi).channels.iter().position(|ch| ch.id == channel) else { return Ok(false) };
                if live_channel!(c, gi, ci).session.older_before == 0 {
                    return Ok(false);
                }
                let state = conn.state(session, &guild, &mut c.ident, &mut c.peers)?;
                let before = live_channel!(c, gi, ci).session.older_before;
                let msgs = conn.read_older(session, &c.dev, &c.me, &c.peers, &state, &mut live_channel_mut!(c, gi, ci).session)?;
                let chan = &mut live_channel_mut!(c, gi, ci);
                // They go where they belong: in front of everything when there is no gap, else at the gap, between what was had before and the newest chunk. What comes
                // after is put back behind them; the rules that look at what came before a message see only what really did.
                let at = chan.history.iter().position(|h| !h.webhook && h.seq >= before).unwrap_or(chan.history.len());
                let newer = chan.history.split_off(at);
                let mut unused = Vec::new();
                apply_messages(chan, &state, msgs, &mut unused);
                let waiting = std::mem::take(&mut chan.deferred);
                for change in waiting {
                    if !apply_mod(&mut chan.history, &change) {
                        chan.deferred.push(change);
                    }
                }
                chan.history.extend(newer);
                Ok(true)
            })
        })
    }

    /// Whether a channel has older messages that have not been loaded.
    pub fn has_older(&self, guild: &GuildId, channel: &ChannelId) -> bool {
        self.guilds.iter().find(|g| &g.id == guild).and_then(|g| g.channels.iter().find(|c| &c.id == channel)).is_some_and(|c| c.session.older_before != 0)
    }
}

/// Takes the messages the server says have expired off a channel's history (or waits with the delete for a message that is not loaded yet). Whether any were.
fn forget_expired(conn: &mut GuildServer<PinnedTls>, session: &GuildSession, chan: &mut LiveChannel) -> bool {
    let mut any = false;
    // A look is a few hundred at a time; a long list is finished over the next looks.
    for _ in 0..10 {
        let Ok(gone) = conn.expired(session, &chan.session, chan.session.expired_seen) else { break };
        let more = gone.len() >= 200;
        for (n, id) in gone {
            let change = StoredMod { kind: ModKind::Delete, target: id, overrides: true, ..Default::default() };
            if !apply_mod(&mut chan.history, &change) {
                defer(chan, change);
            }
            chan.session.expired_seen = chan.session.expired_seen.max(n);
            any = true;
        }
        if !more {
            break;
        }
    }
    any
}

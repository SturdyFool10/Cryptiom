//! Sending and reading messages.

use super::*;

impl<T: Transport> GuildServer<T> {
    /// Encrypts and sends a text message. See [`send`](Self::send).
    #[allow(clippy::too_many_arguments)]
    pub fn send_text(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, peers: &PeerKeys, state: &GuildState, ch: &mut ChannelSession, text: &str, name: &str) -> Result<Receipt> {
        self.send(s, me, dev, peers, state, ch, Outgoing::Text { text, name, reply_to: None })
    }

    /// Sends a message, edit, reaction or delete. Syncs first, so it is encrypted under the newest epoch, and
    /// retries briefly if the server has not yet seen the epoch another member just created.
    #[allow(clippy::too_many_arguments)]
    pub fn send(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, peers: &PeerKeys, state: &GuildState, ch: &mut ChannelSession, out: Outgoing<'_>) -> Result<Receipt> {
        for attempt in 0..6 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(150));
            }
            self.sync_channel(s, me, dev, peers, state, ch)?;
            match self.send_once(s, me, peers, state, ch, &out) {
                Err(ClientError::Server { code: ErrorCode::StaleEpoch, .. }) => {}
                other => return other,
            }
        }
        Err(ClientError::Local("the channel's keys are still changing; try again".into()))
    }

    /// The devices a restricted message is wrapped for: every device of every member who may see the channel, except the people
    /// being left out, and always your own.
    pub(super) fn restricted_recipients(me: &DeviceIdentity, peers: &PeerKeys, state: &GuildState, ch: &ChannelSession) -> Vec<(DeviceId, cryptiom_crypto_suite::hpke::HpkePublicKey)> {
        let now = UtcMicros::now();
        let mut out = vec![];
        let mut add = |log: &cryptiom_account_keys::AccountKeyLog| {
            for d in log.devices().filter(|d| d.revoked_at.is_none() && d.cert.expires_at > now) {
                if let Ok(pk) = cryptiom_crypto_suite::hpke::HpkePublicKey::from_bytes(&d.cert.hpke_key) {
                    out.push((d.cert.device_id, pk));
                }
            }
        };
        add(&me.log);
        for account in state.members().filter(|a| **a != me.account && !ch.exclude.contains(a)) {
            if !state.permissions_in(account, &ch.channel).contains(Permissions::VIEW_CHANNEL) {
                continue;
            }
            if let Some(log) = peers.log_of(account) {
                add(&log);
            }
        }
        out
    }

    pub(super) fn send_once(&mut self, s: &GuildSession, me: &DeviceIdentity, peers: &PeerKeys, state: &GuildState, ch: &mut ChannelSession, out: &Outgoing<'_>) -> Result<Receipt> {
        ch.sender_seq += 1;
        let targets = std::mem::take(&mut ch.mentions);
        let thread = ch.thread.take();
        let mut h = Header::new(if matches!(out, Outgoing::Delete { .. } | Outgoing::Plain { .. }) { SecurityMode::SignOnly } else { SecurityMode::Encrypted }, ch.guild, ch.channel, MessageId::new_v7(), me.account, me.device_id(), ch.sender_seq, UtcMicros::now(), state.head(), me.log.head(), Head::new(0, [0; 32]));
        // Whom the message names is declared in its signed header, so the server can tell them (see `messaging::mention`).
        if matches!(out, Outgoing::Text { .. } | Outgoing::File { .. } | Outgoing::Plain { .. } | Outgoing::Poll { .. }) {
            h.mentions = targets;
        }
        let env = if let Outgoing::Delete { target } = out {
            // A delete is visible to the server, which tombstones the target (RFC 0001 section 11.8).
            h.kind = Some(VisibleKind::Delete);
            h.target_id = Some(*target);
            SignOnlyEnvelope::sign(&me.device, h, "text/plain", vec![], vec![], None).map_err(local)?.encode()
        } else if let Outgoing::Plain { text, name, reply_to } = out {
            h.kind = Some(VisibleKind::SignOnlyMessage);
            let content = cbor::to_bytes(&Obj::new().put(0, *text).put(1, *name).build());
            SignOnlyEnvelope::sign(&me.device, h, PLAIN_CONTENT_TYPE, content, vec![], *reply_to).map_err(local)?.encode()
        } else {
            let key = ch.sender.next_key();
            h.key = Some(KeyRef { epoch: ch.current, generation: ch.generation, n: key.n });
            let restricted = !ch.exclude.is_empty();
            let recipients = if restricted { Self::restricted_recipients(me, peers, state, ch) } else { vec![] };
            let seal = |secret: Value| crate::restricted::seal(&ch.guild, &ch.channel, &recipients, &secret);
            let inner = match out {
                Outgoing::Text { text, name, reply_to } if restricted => {
                    let secret = Obj::new().put(0, *text).put(1, *name).put_opt(2, reply_to.map(|r| r.to_vec())).put(3, Value::Array(vec![])).put_opt(4, thread.map(|t| t.to_vec())).build();
                    Inner { kind: InnerKind::Message, body: Obj::new().put(0, "").put(1, "").put(2, seal(secret)?).build(), attachments: vec![], reply_to: None, thread_id: None }
                }
                Outgoing::Edit { target, text } if restricted => {
                    let secret = Obj::new().put(0, *text).build();
                    Inner { kind: InnerKind::Edit, body: Obj::new().put(0, target.as_slice()).put(1, "").put(2, seal(secret)?).build(), attachments: vec![], reply_to: None, thread_id: None }
                }
                Outgoing::File { files, caption, name } if restricted => {
                    let secret = Obj::new().put(0, *caption).put(1, *name).put(3, Value::Array(files.iter().map(AttachmentRef::to_value).collect())).put_opt(4, thread.map(|t| t.to_vec())).build();
                    Inner { kind: InnerKind::Message, body: Obj::new().put(0, "").put(1, "").put(2, seal(secret)?).build(), attachments: vec![], reply_to: None, thread_id: None }
                }
                Outgoing::System { body } if restricted => {
                    // For chosen people only: sealed so that only they can open it (a private thread's notes).
                    let secret = (*body).clone();
                    Inner { kind: InnerKind::System, body: Obj::new().put(2, seal(secret)?).build(), attachments: vec![], reply_to: None, thread_id: None }
                }
                Outgoing::System { body } => Inner { kind: InnerKind::System, body: (*body).clone(), attachments: vec![], reply_to: None, thread_id: None },
                Outgoing::Poll { question, name, options, multi, ends_at } if restricted => {
                    let secret = Obj::new().put(0, *question).put(1, *name).put(2, Value::Array(options.iter().map(|o| Value::Text(o.clone())).collect())).put(3, *multi).put_int(4, *ends_at).put_opt(5, thread.map(|t| t.to_vec())).build();
                    Inner { kind: InnerKind::Poll, body: Obj::new().put(0, "").put(1, "").put(5, seal(secret)?).build(), attachments: vec![], reply_to: None, thread_id: None }
                }
                Outgoing::Vote { target, choices } if restricted => {
                    let secret = Obj::new().put(0, Value::Array(choices.iter().map(|c| Value::from(*c)).collect())).build();
                    Inner { kind: InnerKind::Vote, body: Obj::new().put(0, target.as_slice()).put(2, seal(secret)?).build(), attachments: vec![], reply_to: None, thread_id: None }
                }
                Outgoing::Reaction { target, emoji, add } if restricted => {
                    let secret = Obj::new().put(0, *emoji).build();
                    Inner { kind: if *add { InnerKind::Reaction } else { InnerKind::ReactionRemove }, body: Obj::new().put(0, target.as_slice()).put(2, seal(secret)?).build(), attachments: vec![], reply_to: None, thread_id: None }
                }
                Outgoing::Poll { question, name, options, multi, ends_at } => Inner { kind: InnerKind::Poll, body: Obj::new().put(0, *question).put(1, *name).put(2, Value::Array(options.iter().map(|o| Value::Text(o.clone())).collect())).put(3, *multi).put_int(4, *ends_at).build(), attachments: vec![], reply_to: None, thread_id: thread },
                Outgoing::Vote { target, choices } => Inner { kind: InnerKind::Vote, body: Obj::new().put(0, target.as_slice()).put(1, Value::Array(choices.iter().map(|c| Value::from(*c)).collect())).build(), attachments: vec![], reply_to: None, thread_id: None },
                Outgoing::Text { text, name, reply_to } => Inner { kind: InnerKind::Message, body: Obj::new().put(0, *text).put(1, *name).build(), attachments: vec![], reply_to: *reply_to, thread_id: thread },
                Outgoing::Edit { target, text } => Inner { kind: InnerKind::Edit, body: Obj::new().put(0, target.as_slice()).put(1, *text).build(), attachments: vec![], reply_to: None, thread_id: None },
                Outgoing::Reaction { target, emoji, add } => Inner { kind: if *add { InnerKind::Reaction } else { InnerKind::ReactionRemove }, body: Obj::new().put(0, target.as_slice()).put(1, *emoji).build(), attachments: vec![], reply_to: None, thread_id: None },
                Outgoing::File { files, caption, name } => Inner { kind: InnerKind::Message, body: Obj::new().put(0, *caption).put(1, *name).build(), attachments: files.iter().map(AttachmentRef::to_value).collect(), reply_to: None, thread_id: thread },
                Outgoing::Delete { .. } | Outgoing::Plain { .. } => return Err(local("internal error: a signed-only message was sent down the encrypted-message path")),
            };
            EncryptedEnvelope::seal(&me.device, h, &inner, &key).map_err(local)?.encode()
        };
        let r = check(self.call("POST", &format!("/v1/guilds/{}/messages", hex(ch.guild.as_bytes())), Some(&s.token), &env)?, &[201])?;
        let receipt = Receipt::decode(&r.body).map_err(|e| ClientError::BadReply(e.to_string()))?;
        receipt.verify_signature(&self.pinned).map_err(|_| ClientError::WrongServer("the receipt is not signed by this installation"))?;
        if !receipt.matches_envelope(&env) {
            return Err(ClientError::BadReply("the receipt is for a different message".into()));
        }
        Ok(receipt)
    }

    /// Reads and decrypts messages not returned before. Each is checked: the server's receipt signature,
    /// the receipt-to-envelope match, and the sender's device signature.
    ///
    /// A channel this device has not read yet starts from its newest messages (one chunk of them, oldest first among themselves); [`read_older`](Self::read_older) asks
    /// for the chunks before. From then on this reads forward from the newest position it has.
    pub fn read(&mut self, s: &GuildSession, dev: &MlsDevice, me: &DeviceIdentity, peers: &PeerKeys, state: &GuildState, ch: &mut ChannelSession) -> Result<Vec<Message>> {
        self.sync_channel(s, me, dev, peers, state, ch)?;
        if !ch.began && ch.last_seq == 0 {
            let first = self.read_page(s, me, peers, state, ch, 0)?;
            // A channel with nothing in it yet is still new: its first messages are its newest.
            ch.began = ch.last_seq > 0;
            return Ok(first);
        }
        ch.began = true;
        let r = check(self.call("GET", &format!("{}?after={}&limit=100", Self::path(&ch.guild, &ch.channel, "messages"), ch.last_seq), Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("not a list".into())) };
        // A whole page of news means this device is far behind (it was away): what the person wants first is the newest, not the oldest of what they missed. So the newest
        // chunk is read instead, and the messages in between are left as a gap that scrolling back fills (see `hole_floor`). One gap at a time: while there is one, what
        // comes is read forward from the newest message.
        if items.len() >= 100 && ch.hole_floor == 0 && ch.last_seq > 0 {
            ch.hole_floor = ch.last_seq;
            return self.read_page(s, me, peers, state, ch, 0);
        }
        self.open_items(&items, me, peers, state, ch)
    }

    /// The messages of a channel that expired on the server after the `after`th expiry, as `(n, hex id)`, oldest first: they come off the screen.
    pub fn expired(&mut self, s: &GuildSession, ch: &ChannelSession, after: u64) -> Result<Vec<(u64, String)>> {
        let r = check(self.call("GET", &format!("{}?after={after}&limit=200", Self::path(&ch.guild, &ch.channel, "expired")), Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("not a list".into())) };
        Ok(items.iter().filter_map(|i| Some((i.get(0).and_then(Value::as_u64)?, hex(i.get(1).and_then(Value::as_bytes)?)))).collect())
    }

    /// The chunk of messages before the ones loaded so far (oldest first among themselves), and none when the start of the channel has been reached.
    pub fn read_older(&mut self, s: &GuildSession, dev: &MlsDevice, me: &DeviceIdentity, peers: &PeerKeys, state: &GuildState, ch: &mut ChannelSession) -> Result<Vec<Message>> {
        if ch.older_before == 0 {
            return Ok(Vec::new());
        }
        self.sync_channel(s, me, dev, peers, state, ch)?;
        let before = ch.older_before;
        self.read_page(s, me, peers, state, ch, before)
    }

    /// Asks for one chunk of history read backwards from `before` (0: from the newest message), opens it, and notes where the next chunk would end. Oldest first.
    fn read_page(&mut self, s: &GuildSession, me: &DeviceIdentity, peers: &PeerKeys, state: &GuildState, ch: &mut ChannelSession, before: u64) -> Result<Vec<Message>> {
        let chunk = cryptiom_constants::frontend::client::history::CHUNK;
        let r = check(self.call("GET", &format!("{}?before={before}&limit={chunk}", Self::path(&ch.guild, &ch.channel, "messages")), Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("not a list".into())) };
        // Newest first, as asked. A full chunk may have more before it, unless it already starts at the first message or at the gap's lower edge, and what is at or
        // below the edge is what this device already has.
        let total = items.len();
        let lowest = items.iter().filter_map(|i| i.get(0).and_then(Value::as_u64)).min();
        let floor = ch.hole_floor;
        let wanted: Vec<Value> = items.into_iter().filter(|i| i.get(0).and_then(Value::as_u64).is_some_and(|seq| seq > floor)).collect();
        let mut out = self.open_items(&wanted, me, peers, state, ch)?;
        let more = total >= chunk && lowest.is_some_and(|l| l > floor + 1);
        ch.older_before = if more { lowest.unwrap_or(0) } else { 0 };
        if !more {
            ch.hole_floor = 0;
        }
        out.reverse();
        Ok(out)
    }

    /// Opens what the server listed, in the order it was listed.
    fn open_items(&mut self, items: &[Value], me: &DeviceIdentity, peers: &PeerKeys, state: &GuildState, ch: &mut ChannelSession) -> Result<Vec<Message>> {
        let mut out = Vec::new();
        for i in items {
            let Some(seq) = i.get(0).and_then(Value::as_u64) else { continue };
            let receipt = Receipt::from_value(i.get(2).ok_or_else(|| ClientError::BadReply("receipt".into()))?).map_err(|e| ClientError::BadReply(e.to_string()))?;
            receipt.verify_signature(&self.pinned).map_err(|_| ClientError::WrongServer("a receipt is not signed by this installation"))?;
            ch.last_seq = ch.last_seq.max(seq);
            let mid = hex(receipt.message_id.as_bytes());
            let base = |sender, device, kind| Message { id: mid.clone(), kind, reply_to: None, files: vec![], channel_seq: seq, sender, device, text: String::new(), name: String::new(), accepted_at: receipt.server_accepted_at, readable: false, sealing: Sealing::Channel, msg_key: None, inner_key: None, mentions_you: false, mentions: Vec::new(), thread: None };
            // Does the message name you: your account, a role you hold, or everyone (from someone who may). `@online` is only known to the
            // server, which says so in a ping.
            let names_me = |h: &Header| -> bool {
                h.sender != me.account
                    && (h.mentions.accounts.contains(&me.account)
                        || state.member_roles(&me.account).is_some_and(|mine| h.mentions.roles.iter().any(|r| mine.contains(r)))
                        || (h.mentions.everyone && state.permissions_in(&h.sender, &h.channel_id).contains(Permissions::MENTION_EVERYONE)))
            };
            let Some(env_bytes) = i.get(1).and_then(Value::as_bytes) else {
                // The server tombstoned this message (it was deleted): there is no ciphertext left to read.
                out.push(base(AccountRef::new(cryptiom_core::IssuerId::from_bytes([0; 16]), cryptiom_core::SubjectId::from_bytes([0; 16])), DeviceId::from_bytes([0; 16]), MessageKind::Delete { target: mid.clone() }));
                continue;
            };
            if !receipt.matches_envelope(env_bytes) {
                return Err(ClientError::BadReply("a receipt does not match its message".into()));
            }
            let header = peek_header(env_bytes).map_err(|e| ClientError::BadReply(e.message.unwrap_or_default()))?;
            let sender_key = peers.device_key_for(&header.sender, &header.sender_device).ok_or_else(|| ClientError::BadReply("unknown sender device".into()))?;
            if header.mode == SecurityMode::SignOnly {
                let env = SignOnlyEnvelope::decode(env_bytes).map_err(|e| ClientError::BadReply(e.to_string()))?;
                env.verify(&sender_key).map_err(|e| ClientError::BadReply(format!("a message failed verification: {e}")))?;
                if let (Some(VisibleKind::Delete), Some(t)) = (header.kind, header.target_id) {
                    let mut m = base(header.sender, header.sender_device, MessageKind::Delete { target: hex(&t) });
                    m.readable = true;
                    out.push(m);
                } else if header.kind == Some(VisibleKind::SignOnlyMessage) {
                    let mut m = base(header.sender, header.sender_device, MessageKind::Text);
                    m.mentions_you = names_me(&header);
                    m.mentions = header.mentions.accounts.iter().map(|a| hex(&[a.issuer.as_bytes().as_slice(), a.subject.as_bytes().as_slice()].concat())).collect();
                    m.sealing = Sealing::Plain;
                    m.readable = true;
                    m.reply_to = env.reply_to.map(|r| hex(&r));
                    // Ours carry the text and display name as CBOR; anyone else's content is plain text.
                    let parsed = (env.content_type == PLAIN_CONTENT_TYPE).then(|| cbor::decode(&env.content, cbor::Limits::new(MAX_PLAIN_TEXT * 4 + 1024)).ok()).flatten().and_then(|v| Reader::new(&v, &[0, 1]).ok().map(|r| (r.text(0).unwrap_or_default().to_owned(), r.text(1).unwrap_or_default().chars().take(64).collect::<String>())));
                    match parsed {
                        Some((text, name)) => {
                            m.text = text;
                            m.name = name;
                        }
                        None => m.text = String::from_utf8_lossy(&env.content).into_owned(),
                    }
                    out.push(m);
                }
                continue;
            }
            let env = EncryptedEnvelope::decode(env_bytes).map_err(|e| ClientError::BadReply(e.to_string()))?;
            let h = &env.header;
            let mut m = base(h.sender, h.sender_device, MessageKind::Text);
            m.mentions_you = names_me(h);
            m.mentions = h.mentions.accounts.iter().map(|a| hex(&[a.issuer.as_bytes().as_slice(), a.subject.as_bytes().as_slice()].concat())).collect();
            if let Some(kr) = h.key
                && let Some(keys) = ch.epochs.get_mut(&kr.epoch)
            {
                let chain = match keys.chains.entry((h.sender_device, kr.generation)) {
                    std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::hash_map::Entry::Vacant(e) => e.insert(HistoryChain::new(&keys.ces, &h.sender_device, kr.generation).map_err(local)?),
                };
                // Any message number, in any order: history is read from the newest backwards.
                let key = chain.key_at(kr.n);
                m.msg_key = Some(*key.as_bytes());
                let inner = env.open(&key, &sender_key).map_err(|e| ClientError::BadReply(format!("a message failed verification: {e}")))?;
                let target = || inner.body.get(0).and_then(Value::as_bytes).map(hex);
                match inner.kind {
                    InnerKind::Message if inner.body.get(2).and_then(Value::as_bytes).is_some() => {
                        // Sealed for particular people. If this device was left out it cannot open it, and the message stays
                        // unreadable (the screen says so).
                        let sealed = inner.body.get(2).and_then(Value::as_bytes).unwrap_or_default();
                        m.sealing = Sealing::Restricted;
                        if let Some((plain, inner_key)) = crate::restricted::open_keyed(sealed, &h.guild_id, &h.channel_id, &me.device_id(), &me.device_hpke)
                            && let Ok(r) = Reader::new(&plain, &[0, 1, 2, 3, 4])
                        {
                            m.inner_key = Some(inner_key);
                            m.text = r.text(0).unwrap_or_default().to_owned();
                            m.name = r.text(1).unwrap_or_default().chars().take(64).collect();
                            m.reply_to = r.opt_bytes_n::<16>(2).ok().flatten().map(|b| hex(&b));
                            m.thread = r.opt_bytes_n::<16>(4).ok().flatten().map(|b| hex(&b));
                            m.files = r.array(3).map(|a| a.iter().filter_map(|v| AttachmentRef::from_value(v).ok()).take(10).collect()).unwrap_or_default();
                            m.readable = true;
                        }
                    }
                    InnerKind::Edit if inner.body.get(2).and_then(Value::as_bytes).is_some() => {
                        let sealed = inner.body.get(2).and_then(Value::as_bytes).unwrap_or_default();
                        let Some(plain) = crate::restricted::open(sealed, &h.guild_id, &h.channel_id, &me.device_id(), &me.device_hpke) else { continue };
                        if let (Some(t), Ok(r)) = (target(), Reader::new(&plain, &[0])) {
                            m.kind = MessageKind::Edit { target: t };
                            m.text = r.text(0).unwrap_or_default().to_owned();
                            m.readable = true;
                        }
                    }
                    InnerKind::Message => {
                        if let Some(text) = inner.body.get(0).and_then(Value::as_text) {
                            m.text = text.to_owned();
                            m.name = inner.body.get(1).and_then(Value::as_text).unwrap_or_default().chars().take(64).collect();
                            m.reply_to = inner.reply_to.map(|r| hex(&r));
                            m.thread = inner.thread_id.map(|t| hex(&t));
                            m.files = inner.attachments.iter().filter_map(|a| AttachmentRef::from_value(a).ok()).take(10).collect();
                            m.readable = true;
                        }
                    }
                    InnerKind::Edit => {
                        if let (Some(t), Some(text)) = (target(), inner.body.get(1).and_then(Value::as_text)) {
                            m.kind = MessageKind::Edit { target: t };
                            m.text = text.to_owned();
                            m.readable = true;
                        }
                    }
                    InnerKind::Poll if inner.body.get(5).and_then(Value::as_bytes).is_some() => {
                        // A poll sealed for particular people; if this device was left out it shows as unreadable, like a message.
                        let sealed = inner.body.get(5).and_then(Value::as_bytes).unwrap_or_default();
                        m.sealing = Sealing::Restricted;
                        if let Some(plain) = crate::restricted::open(sealed, &h.guild_id, &h.channel_id, &me.device_id(), &me.device_hpke)
                            && let Ok(r) = Reader::new(&plain, &[0, 1, 2, 3, 4, 5])
                        {
                            let options: Vec<String> = r.array(2).map(|a| a.iter().filter_map(|o| o.as_text().map(|t| t.chars().take(MAX_POLL_OPTION).collect::<String>())).collect()).unwrap_or_default();
                            if (2..=MAX_POLL_OPTIONS).contains(&options.len()) {
                                m.text = r.text(0).unwrap_or_default().chars().take(MAX_POLL_QUESTION).collect();
                                m.name = r.text(1).unwrap_or_default().chars().take(64).collect();
                                m.thread = r.opt_bytes_n::<16>(5).ok().flatten().map(|b| hex(&b));
                                m.kind = MessageKind::Poll { options, multi: r.bool(3).unwrap_or(false), ends_at: r.i64(4).unwrap_or(0) };
                                m.readable = true;
                            }
                        }
                    }
                    InnerKind::Poll => {
                        let options: Vec<String> = inner.body.get(2).and_then(|v| if let Value::Array(a) = v { Some(a.iter().filter_map(|o| o.as_text().map(|t| t.chars().take(MAX_POLL_OPTION).collect::<String>())).collect()) } else { None }).unwrap_or_default();
                        if let Some(q) = inner.body.get(0).and_then(Value::as_text)
                            && (2..=MAX_POLL_OPTIONS).contains(&options.len())
                        {
                            m.text = q.chars().take(MAX_POLL_QUESTION).collect();
                            m.name = inner.body.get(1).and_then(Value::as_text).unwrap_or_default().chars().take(64).collect();
                            m.thread = inner.thread_id.map(|t| hex(&t));
                            m.kind = MessageKind::Poll { options, multi: matches!(inner.body.get(3), Some(Value::Bool(true))), ends_at: inner.body.get(4).and_then(Value::as_i64).unwrap_or(0) };
                            m.readable = true;
                        }
                    }
                    InnerKind::System if inner.body.get(2).and_then(Value::as_bytes).is_some() => {
                        let sealed = inner.body.get(2).and_then(Value::as_bytes).unwrap_or_default();
                        if let Some(plain) = crate::restricted::open(sealed, &h.guild_id, &h.channel_id, &me.device_id(), &me.device_hpke) {
                            m.kind = MessageKind::System { body: plain };
                            m.readable = true;
                        }
                    }
                    InnerKind::System => {
                        m.kind = MessageKind::System { body: inner.body.clone() };
                        m.readable = true;
                    }
                    InnerKind::Vote if inner.body.get(2).and_then(Value::as_bytes).is_some() => {
                        let sealed = inner.body.get(2).and_then(Value::as_bytes).unwrap_or_default();
                        let Some(plain) = crate::restricted::open(sealed, &h.guild_id, &h.channel_id, &me.device_id(), &me.device_hpke) else { continue };
                        if let (Some(t), Ok(r)) = (target(), Reader::new(&plain, &[0]))
                            && let Ok(c) = r.array(0)
                        {
                            let choices: Vec<u32> = c.iter().filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok())).take(MAX_POLL_OPTIONS).collect();
                            m.kind = MessageKind::Vote { target: t, choices };
                            m.readable = true;
                        }
                    }
                    InnerKind::Vote => {
                        if let (Some(t), Some(Value::Array(c))) = (target(), inner.body.get(1)) {
                            let choices: Vec<u32> = c.iter().filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok())).take(MAX_POLL_OPTIONS).collect();
                            m.kind = MessageKind::Vote { target: t, choices };
                            m.readable = true;
                        }
                    }
                    InnerKind::Reaction | InnerKind::ReactionRemove if inner.body.get(2).and_then(Value::as_bytes).is_some() => {
                        let sealed = inner.body.get(2).and_then(Value::as_bytes).unwrap_or_default();
                        let Some(plain) = crate::restricted::open(sealed, &h.guild_id, &h.channel_id, &me.device_id(), &me.device_hpke) else { continue };
                        if let (Some(t), Ok(r)) = (target(), Reader::new(&plain, &[0])) {
                            m.kind = MessageKind::Reaction { target: t, emoji: r.text(0).unwrap_or_default().chars().take(40).collect(), add: inner.kind == InnerKind::Reaction };
                            m.readable = true;
                        }
                    }
                    InnerKind::Reaction | InnerKind::ReactionRemove => {
                        if let (Some(t), Some(e)) = (target(), inner.body.get(1).and_then(Value::as_text)) {
                            m.kind = MessageKind::Reaction { target: t, emoji: e.chars().take(40).collect(), add: inner.kind == InnerKind::Reaction };
                            m.readable = true;
                        }
                    }
                }
            }
            out.push(m);
        }
        Ok(out)
    }
}

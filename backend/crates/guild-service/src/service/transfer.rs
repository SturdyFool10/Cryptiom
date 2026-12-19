//! Moving a guild: reading everything it is made of out of this server, taking it in on another, and refusing new things once it has left.
//!
//! Only someone who holds Administrator in the guild may do any of it. What moves is what this server held and could not read anyway (the signed log, the sealed messages and
//! files, the key groups' public parts); the members' computers hold the keys and re-check the whole log before they follow the guild to its new place. A server that takes a
//! guild in cannot check the signatures of devices it has not met (their members have not signed in to it yet), so it relies on the Administrator for that and on every member's
//! client for the rest.

use cryptiom_constants::backend::guild_service::transfer::{PAGE_BYTES, PAGE_ITEMS};
use cryptiom_messaging::{MovedBlob, MovedMessage, TransferItem, TransferPage};
use cryptiom_wire::{Obj, Reader, cbor};

use super::*;

/// Which part of a guild an export is at.
const MESSAGES: u8 = 0;
const GROUP_INFO: u8 = 1;
const HANDSHAKES: u8 = 2;
const EPOCHS: u8 = 3;
const BLOBS: u8 = 4;

/// Where an export is: the part, the channel (by place in the sorted list), how far into the part, and for files the last id.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Cursor {
    part: u8,
    channel: u32,
    at: u64,
    after: Option<[u8; 32]>,
}

impl Cursor {
    fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&Obj::new().put(0, u64::from(self.part)).put(1, u64::from(self.channel)).put(2, self.at).put_opt(3, self.after).build())
    }

    fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        let bad = || perr(ErrorCode::BadRequest, "that is not a place in an export");
        let v = cbor::decode(bytes, cbor::Limits::new(256)).map_err(|_| bad())?;
        let r = Reader::new(&v, &[0, 1, 2, 3]).map_err(|_| bad())?;
        Ok(Self { part: u8::try_from(r.u64(0).map_err(|_| bad())?).map_err(|_| bad())?, channel: u32::try_from(r.u64(1).map_err(|_| bad())?).map_err(|_| bad())?, at: r.u64(2).map_err(|_| bad())?, after: r.opt_bytes_n(3).map_err(|_| bad())? })
    }

    fn next_part(self) -> Self {
        Self { part: self.part + 1, at: 0, after: None, ..self }
    }

    fn next_channel(self) -> Self {
        Self { part: MESSAGES, channel: self.channel + 1, at: 0, after: None }
    }
}

impl<S: GuildBackend + 'static> GuildService<S> {
    /// The guild's state, for someone who holds Administrator in it.
    fn require_administrator(&self, session: &Session, guild: &GuildId) -> Result<GuildState, ProtocolError> {
        self.authenticate(session)?;
        let state = self.state(guild)?;
        if !state.base_permissions(&session.account).contains(Permissions::ADMINISTRATOR) {
            return Err(Self::refusal(&state, &session.account, "ADMINISTRATOR"));
        }
        Ok(state)
    }

    /// Refuses a change to a guild that has moved to another server (this one keeps answering reads, and the export, so the move can be finished and checked).
    pub(crate) fn refuse_if_moved(&self, state: &GuildState) -> Result<(), ProtocolError> {
        match state.moved_to() {
            Some(m) if m.installation != self.installation.public().to_bytes() => Err(perr(ErrorCode::Forbidden, "this guild has moved to another server")),
            _ => Ok(()),
        }
    }

    /// One page of what the guild is made of (everything but the log and the files' bytes), from `cursor` (empty for the start). Administrators only; allowed after the
    /// guild has moved.
    pub fn export_page(&self, session: &Session, guild: &GuildId, cursor: &[u8]) -> Result<TransferPage, ProtocolError> {
        let state = self.require_administrator(session, guild)?;
        let scope = GuildScope::new(*guild);
        let mut channels: Vec<ChannelId> = state.channels().map(|c| c.id).collect();
        channels.sort();
        let mut at = Cursor::decode(cursor)?;
        loop {
            if at.part == BLOBS {
                let found = self.store.list_blobs(&scope, at.after, PAGE_ITEMS).map_err(store_err)?;
                let next = (found.len() == PAGE_ITEMS).then(|| Cursor { after: found.last().map(|b| b.id), ..at }.encode());
                let items = found.into_iter().map(|b| TransferItem::Blob(MovedBlob { id: b.id, channel: b.channel, uploader: b.uploader, len: b.len, message: b.message, created_at: b.created_at })).collect();
                return Ok(TransferPage { items, next });
            }
            let Some(channel) = channels.get(at.channel as usize).copied() else {
                at = Cursor { part: BLOBS, ..Cursor::default() };
                continue;
            };
            match at.part {
                MESSAGES => {
                    let mut found = self.store.messages(&scope, &channel, at.at, PAGE_ITEMS).map_err(store_err)?;
                    let mut bytes = 0usize;
                    let keep = found.iter().position(|m| {
                        bytes += m.envelope.as_ref().map_or(0, Vec::len);
                        bytes > PAGE_BYTES
                    });
                    if let Some(k) = keep.filter(|k| *k > 0) {
                        found.truncate(k);
                    }
                    if let Some(last) = found.last() {
                        let next = Some(Cursor { at: last.channel_seq, ..at }.encode());
                        let items = found.into_iter().map(|m| TransferItem::Message(MovedMessage { channel, channel_seq: m.channel_seq, message_id: m.message_id, sender: m.sender, envelope: m.envelope, envelope_hash: m.envelope_hash, receipt: m.receipt, pinned: m.pinned })).collect();
                        return Ok(TransferPage { items, next });
                    }
                    at = at.next_part();
                }
                GROUP_INFO => {
                    let next = Some(at.next_part().encode());
                    if let Some((epoch, bytes)) = self.store.latest_group_info(&scope, &channel).map_err(store_err)? {
                        return Ok(TransferPage { items: vec![TransferItem::GroupInfo { channel, epoch, bytes }], next });
                    }
                    at = at.next_part();
                }
                HANDSHAKES => {
                    let mut found = self.store.mls_messages(&scope, &channel, at.at, PAGE_ITEMS).map_err(store_err)?;
                    let mut bytes = 0usize;
                    if let Some(k) = found.iter().position(|(_, b)| {
                        bytes += b.len();
                        bytes > PAGE_BYTES
                    }) && k > 0
                    {
                        found.truncate(k);
                    }
                    if let Some((seq, _)) = found.last() {
                        let next = Some(Cursor { at: *seq, ..at }.encode());
                        let items = found.into_iter().map(|(seq, bytes)| TransferItem::Handshake { channel, seq, bytes }).collect();
                        return Ok(TransferPage { items, next });
                    }
                    at = at.next_part();
                }
                EPOCHS => {
                    let latest = self.store.latest_epoch(&scope, &channel).map_err(store_err)?;
                    let (mut items, mut bytes, mut epoch) = (vec![], 0usize, at.at);
                    while let Some(latest) = latest.filter(|l| epoch <= *l) {
                        if let Some(record) = self.store.epoch_record(&scope, &channel, epoch).map_err(store_err)? {
                            bytes += record.len();
                            items.push(TransferItem::Epoch { channel, epoch, bytes: record });
                        }
                        epoch += 1;
                        if items.len() >= PAGE_ITEMS || bytes > PAGE_BYTES || epoch > latest {
                            break;
                        }
                    }
                    if items.is_empty() {
                        at = at.next_channel();
                        continue;
                    }
                    let done = latest.is_none_or(|l| epoch > l);
                    let next = Some(if done { at.next_channel() } else { Cursor { at: epoch, ..at } }.encode());
                    return Ok(TransferPage { items, next });
                }
                _ => return Err(perr(ErrorCode::BadRequest, "that is not a place in an export")),
            }
        }
    }

    /// The file of an uploaded blob (an attachment, an emoji or a sound), whatever channel it is in. Administrators only; allowed after the guild has moved.
    pub fn export_blob(&self, session: &Session, guild: &GuildId, id: &[u8; 32]) -> Result<Option<(u64, Box<dyn std::io::Read + Send>)>, ProtocolError> {
        self.require_administrator(session, guild)?;
        let scope = GuildScope::new(*guild);
        let Some(meta) = self.store.blob_meta(&scope, id).map_err(store_err)? else { return Ok(None) };
        if let Some(file) = self.store.open_blob(&scope, id).map_err(store_err)? {
            return Ok(Some((meta.len, Box::new(file))));
        }
        Ok(self.store.blob_bytes(&scope, id).map_err(store_err)?.map(|b| (b.len() as u64, Box::new(std::io::Cursor::new(b)) as Box<dyn std::io::Read + Send>)))
    }

    /// Takes in a guild from its log: replays it (the guild must not be here yet, or be here already with the same log), requires that the one sending it holds
    /// Administrator in it, and stores it. Everything else is added with [`import_page`](Self::import_page) and [`import_blob`](Self::import_blob).
    pub fn import_begin(&self, session: &Session, log: &[Vec<u8>]) -> Result<Head, ProtocolError> {
        self.authenticate(session)?;
        self.refuse_while_recovering(None)?;
        let events = log.iter().map(|b| GuildEvent::decode(b).map_err(|e| perr(e.code(), &e.to_string()))).collect::<Result<Vec<_>, _>>()?;
        let state = GuildState::from_log(&events, &self.directory.historical_view()).map_err(|e| perr(e.code(), &format!("the guild's log does not replay: {e}")))?;
        if !state.base_permissions(&session.account).contains(Permissions::ADMINISTRATOR) {
            return Err(Self::refusal(&state, &session.account, "ADMINISTRATOR"));
        }
        let guild = state.guild_id();
        let scope = GuildScope::new(guild);
        if let Some(have) = self.store.guild_head(&scope).map_err(store_err)? {
            // Starting again after a stop: fine if what is here is a start of this log.
            let ours = self.store.guild_log(&scope, None, usize::MAX >> 1).map_err(store_err)?;
            if ours.len() > events.len() || ours.iter().zip(&events).any(|(a, b)| a.encode() != b.encode()) {
                return Err(perr(ErrorCode::StateConflict, "this server already has a different guild with that id"));
            }
            for ev in &events[ours.len()..] {
                self.store.append_guild_event(&scope, ev).map_err(store_err)?;
            }
            let _ = have;
        } else {
            self.store.create_guild(&events[0]).map_err(store_err)?;
            for ev in &events[1..] {
                self.store.append_guild_event(&scope, ev).map_err(store_err)?;
            }
        }
        let head = state.head();
        self.states.lock_or_recover().insert(guild, state);
        self.publisher.publish(Event::GuildStateChanged { guild, guild_seq: head.seq });
        Ok(head)
    }

    /// Takes in one page of an export. Messages keep the place they had in their channel (so a member's place in a channel still means the same), with a receipt from this
    /// server; a page that skips a message is refused.
    pub fn import_page(&self, session: &Session, guild: &GuildId, page: &TransferPage) -> Result<(), ProtocolError> {
        let state = self.require_administrator(session, guild)?;
        let scope = GuildScope::new(*guild);
        for item in &page.items {
            match item {
                TransferItem::Message(m) => {
                    if let Some(envelope) = &m.envelope {
                        let header = peek_header(envelope)?;
                        if header.guild_id != *guild || header.channel_id != m.channel || header.message_id != m.message_id || header.sender != m.sender || cryptiom_crypto_suite::hash::sha256(envelope) != m.envelope_hash {
                            return Err(perr(ErrorCode::BadRequest, "a message does not match its own envelope"));
                        }
                    }
                    if state.channel(&m.channel).is_none() {
                        return Err(perr(ErrorCode::NotFound, "a message is in a channel this guild does not have"));
                    }
                    let stored = StoredMessage { channel_seq: m.channel_seq, message_id: m.message_id, sender: m.sender, envelope: m.envelope.clone(), envelope_hash: m.envelope_hash, receipt: m.receipt.clone(), pinned: m.pinned };
                    let sign = |prev: &[u8; 32]| Receipt::reissue(self.installation.signing_key(), &m.receipt, prev);
                    self.store.import_message(&scope, &m.channel, &stored, &sign).map_err(store_err)?;
                }
                // The file itself comes with `import_blob`.
                TransferItem::Blob(_) => {}
                TransferItem::GroupInfo { channel, epoch, bytes } => {
                    self.store.put_group_info(&scope, channel, *epoch, bytes).map_err(store_err)?;
                }
                TransferItem::Handshake { channel, seq, bytes } => {
                    // Numbered, so doing the same page again (after a stop) adds nothing twice, and a gap is refused.
                    let have = self.store.mls_messages(&scope, channel, seq.saturating_sub(1), 1).map_err(store_err)?;
                    match have.first() {
                        Some((n, _)) if n >= seq => {}
                        _ => {
                            let at = self.store.append_mls_message(&scope, channel, bytes).map_err(store_err)?;
                            if at != *seq {
                                return Err(perr(ErrorCode::StateConflict, "a handshake message is not the next one in its channel"));
                            }
                        }
                    }
                }
                TransferItem::Epoch { channel, epoch, bytes } => {
                    self.store.put_epoch_record(&scope, channel, *epoch, bytes).map_err(store_err)?;
                }
            }
        }
        Ok(())
    }

    /// Takes in a file: kept only if it is as long as `blob` says and hashes to its id, and bound to its message as it was.
    pub fn import_blob(&self, session: &Session, guild: &GuildId, blob: &MovedBlob, source: &mut dyn std::io::Read) -> Result<(), ProtocolError> {
        self.require_administrator(session, guild)?;
        let scope = GuildScope::new(*guild);
        let meta = BlobMeta { id: blob.id, channel: blob.channel, uploader: blob.uploader, len: blob.len, message: None, created_at: blob.created_at };
        match self.store.put_blob_stream(&scope, &meta, source).map_err(store_err)? {
            cryptiom_storage::BlobWrite::Stored => {}
            cryptiom_storage::BlobWrite::WrongHash => return Err(perr(ErrorCode::Forbidden, "the file does not hash to its id")),
            cryptiom_storage::BlobWrite::WrongLength => return Err(perr(ErrorCode::Forbidden, "the file is not the length it was said to be")),
        }
        if let Some(message) = blob.message {
            self.store.bind_blob(&scope, &blob.id, &message).map_err(store_err)?;
        }
        Ok(())
    }
}

//! What a guild is made of apart from its log, as pages for moving it to another server.
//!
//! An Administrator's computer reads pages from the old server (`export`) and hands each one, unchanged, to the new server (`import`). Everything in a page is what the
//! old server already held and could read: ciphertext, the signed envelopes the members sent, the sealed files, the group keys' public parts. A page has some items and where
//! the next one starts; a missing next place is the end.

use cryptiom_core::{AccountRef, ChannelId, MessageId, UtcMicros};
use cryptiom_wire::{Obj, Reader, Value, WireError, account_from_value, account_to_value, cbor};

use crate::{MessagingError, Receipt};

pub use cryptiom_constants::shared::messaging::transfer::MAX_PAGE_BYTES;

/// A message as it was stored: at its place in its channel, and with the receipt the old server gave it (the new server gives it its own). A deleted message has no envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MovedMessage {
    pub channel: ChannelId,
    pub channel_seq: u64,
    pub message_id: MessageId,
    pub sender: AccountRef,
    pub envelope: Option<Vec<u8>>,
    pub envelope_hash: [u8; 32],
    pub receipt: Receipt,
    pub pinned: bool,
}

/// An uploaded file's record. Its bytes are fetched and sent on their own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MovedBlob {
    pub id: [u8; 32],
    pub channel: ChannelId,
    pub uploader: AccountRef,
    pub len: u64,
    pub message: Option<MessageId>,
    pub created_at: UtcMicros,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferItem {
    Message(MovedMessage),
    Blob(MovedBlob),
    /// The newest group info of a channel's key group.
    GroupInfo { channel: ChannelId, epoch: u64, bytes: Vec<u8> },
    /// A handshake message of a channel's key group: number `seq` in the order they were posted.
    Handshake { channel: ChannelId, seq: u64, bytes: Vec<u8> },
    /// The record of one epoch of a channel.
    Epoch { channel: ChannelId, epoch: u64, bytes: Vec<u8> },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransferPage {
    pub items: Vec<TransferItem>,
    /// Where the next page starts, to be handed back as it is; `None` when this was the last.
    pub next: Option<Vec<u8>>,
}

fn bad(key: u64, expected: &'static str) -> MessagingError {
    WireError::Field { key, expected }.into()
}

impl TransferItem {
    fn to_value(&self) -> Value {
        match self {
            Self::Message(m) => Obj::new()
                .put(0, 0u64)
                .put(1, m.channel.as_bytes())
                .put(2, m.channel_seq)
                .put(3, m.message_id.as_bytes())
                .put(4, account_to_value(&m.sender))
                .put_opt(5, m.envelope.clone())
                .put(6, m.envelope_hash)
                .put(7, m.receipt.encode())
                .put(8, m.pinned)
                .build(),
            Self::Blob(b) => Obj::new()
                .put(0, 1u64)
                .put(1, b.channel.as_bytes())
                .put(2, b.id)
                .put(3, account_to_value(&b.uploader))
                .put(4, b.len)
                .put_opt(5, b.message.map(|m| m.as_bytes().to_vec()))
                .put_int(6, b.created_at.as_unix_micros())
                .build(),
            Self::GroupInfo { channel, epoch, bytes } => Obj::new().put(0, 2u64).put(1, channel.as_bytes()).put(2, *epoch).put(3, bytes.as_slice()).build(),
            Self::Handshake { channel, seq, bytes } => Obj::new().put(0, 3u64).put(1, channel.as_bytes()).put(2, *seq).put(3, bytes.as_slice()).build(),
            Self::Epoch { channel, epoch, bytes } => Obj::new().put(0, 4u64).put(1, channel.as_bytes()).put(2, *epoch).put(3, bytes.as_slice()).build(),
        }
    }

    fn from_value(v: &Value) -> Result<Self, MessagingError> {
        let r = Reader::new(v, &[0, 1, 2, 3, 4, 5, 6, 7, 8])?;
        let channel = ChannelId::from_bytes(r.bytes_n(1)?);
        Ok(match r.u64(0)? {
            0 => Self::Message(MovedMessage {
                channel,
                channel_seq: r.u64(2)?,
                message_id: MessageId::from_bytes(r.bytes_n(3)?),
                sender: account_from_value(r.req(4)?, 4)?,
                envelope: r.opt_bytes(5)?.map(<[u8]>::to_vec),
                envelope_hash: r.bytes_n(6)?,
                receipt: Receipt::decode(r.bytes(7)?)?,
                pinned: r.bool(8)?,
            }),
            1 => Self::Blob(MovedBlob {
                channel,
                id: r.bytes_n(2)?,
                uploader: account_from_value(r.req(3)?, 3)?,
                len: r.u64(4)?,
                message: r.opt_bytes_n::<16>(5)?.map(MessageId::from_bytes),
                created_at: UtcMicros::from_unix_micros(r.i64(6)?),
            }),
            2 => Self::GroupInfo { channel, epoch: r.u64(2)?, bytes: r.bytes(3)?.to_vec() },
            3 => Self::Handshake { channel, seq: r.u64(2)?, bytes: r.bytes(3)?.to_vec() },
            4 => Self::Epoch { channel, epoch: r.u64(2)?, bytes: r.bytes(3)?.to_vec() },
            _ => return Err(bad(0, "a known kind of item")),
        })
    }
}

impl TransferPage {
    pub fn encode(&self) -> Vec<u8> {
        let items = Value::Array(self.items.iter().map(TransferItem::to_value).collect());
        cbor::to_bytes(&Obj::new().put(0, items).put_opt(1, self.next.clone()).build())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, MessagingError> {
        let v = cbor::decode(bytes, cbor::Limits::new(MAX_PAGE_BYTES)).map_err(WireError::from)?;
        let r = Reader::new(&v, &[0, 1])?;
        Ok(Self { items: r.array(0)?.iter().map(TransferItem::from_value).collect::<Result<_, _>>()?, next: r.opt_bytes(1)?.map(<[u8]>::to_vec) })
    }
}

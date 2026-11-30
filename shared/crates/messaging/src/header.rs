//! The routable header (RFC 0001 section 11.1).

use cryptiom_core::{AccountRef, ChannelId, DeviceId, GuildId, Head, MessageId, UtcMicros};
use cryptiom_crypto_suite::SuiteId;
use cryptiom_wire::{Obj, Reader, Value, WireError, account_from_value, account_to_value, cbor, head_from_value, head_to_value};

use crate::error::MessagingError;
use cryptiom_core::time;

/// A critical, signed field: a message's mode can never be reinterpreted (section 11.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityMode {
    Encrypted = 0,
    SignOnly = 1,
}

/// The only event kinds a header may reveal to the server (section 11.8).
///
/// Delete, pin and unpin travel as sign-only-structured envelopes: they need a device signature and
/// a visible target the server can tombstone or flag, and carry no secret content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VisibleKind {
    SignOnlyMessage = 0,
    Delete = 1,
    Pin = 2,
    Unpin = 3,
}

impl VisibleKind {
    pub fn needs_target(self) -> bool {
        !matches!(self, Self::SignOnlyMessage)
    }
}

/// `[channel_epoch, generation, n]`: which key encrypted this message (encrypted mode only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRef {
    pub epoch: u64,
    pub generation: u64,
    pub n: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub protocol_version: u16,
    pub mode: SecurityMode,
    /// The guild, or the DM space id for direct messages.
    pub guild_id: GuildId,
    pub channel_id: ChannelId,
    pub message_id: MessageId,
    pub sender: AccountRef,
    pub sender_device: DeviceId,
    pub sender_seq: u64,
    pub client_sent_at: UtcMicros,
    pub client_composed_at: Option<UtcMicros>,
    pub suite: SuiteId,
    pub guild_head: Head,
    pub account_log_head: Head,
    pub channel_head: Head,
    pub key: Option<KeyRef>,
    pub target_id: Option<[u8; 16]>,
    pub kind: Option<VisibleKind>,
    /// Whom the message names, declared to the server so it can tell them (see `mention`).
    pub mentions: crate::mention::Mentions,
    ext: Vec<(Value, Value)>,
}

impl Header {
    const KEYS: &'static [u64] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17];

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mode: SecurityMode,
        guild_id: GuildId,
        channel_id: ChannelId,
        message_id: MessageId,
        sender: AccountRef,
        sender_device: DeviceId,
        sender_seq: u64,
        client_sent_at: UtcMicros,
        guild_head: Head,
        account_log_head: Head,
        channel_head: Head,
    ) -> Self {
        Self {
            protocol_version: cryptiom_wire::PROTOCOL_VERSION,
            mode,
            guild_id,
            channel_id,
            message_id,
            sender,
            sender_device,
            sender_seq,
            client_sent_at,
            client_composed_at: None,
            suite: SuiteId::V1,
            guild_head,
            account_log_head,
            channel_head,
            key: None,
            target_id: None,
            kind: None,
            mentions: Default::default(),
            ext: vec![],
        }
    }

    pub fn to_value(&self) -> Value {
        Obj::new()
            .put(0, self.protocol_version)
            .put(1, self.mode as u8)
            .put(2, self.guild_id.as_bytes())
            .put(3, self.channel_id.as_bytes())
            .put(4, self.message_id.as_bytes())
            .put(5, account_to_value(&self.sender))
            .put(6, self.sender_device.as_bytes())
            .put(7, self.sender_seq)
            .put_int(8, self.client_sent_at.as_unix_micros())
            .put_opt(9, self.client_composed_at.map(|t| Value::int(t.as_unix_micros())))
            .put(10, self.suite.as_u16())
            .put(11, head_to_value(&self.guild_head))
            .put(12, head_to_value(&self.account_log_head))
            .put(13, head_to_value(&self.channel_head))
            .put_opt(14, self.key.map(|k| Value::Array(vec![Value::Uint(k.epoch), Value::Uint(k.generation), Value::Uint(k.n)])))
            .put_opt(15, self.target_id)
            .put_opt(16, self.kind.map(|k| k as u8))
            .put_opt(17, (!self.mentions.is_empty()).then(|| self.mentions.to_value()))
            .ext(&self.ext)
            .build()
    }

    /// Canonical bytes: this is the AEAD associated data and part of every signature.
    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&self.to_value())
    }

    pub fn from_value(v: &Value) -> Result<Self, MessagingError> {
        let r = Reader::new(v, Self::KEYS)?;
        let mode = match r.u64(1)? {
            0 => SecurityMode::Encrypted,
            1 => SecurityMode::SignOnly,
            _ => return Err(MessagingError::Malformed("unknown security mode")),
        };
        let key = match r.opt_array(14)? {
            None => None,
            Some([Value::Uint(epoch), Value::Uint(generation), Value::Uint(n)]) => Some(KeyRef { epoch: *epoch, generation: *generation, n: *n }),
            Some(_) => return Err(WireError::Field { key: 14, expected: "[epoch, generation, n]" }.into()),
        };
        let kind = match r.opt_u64(16)? {
            None => None,
            Some(0) => Some(VisibleKind::SignOnlyMessage),
            Some(1) => Some(VisibleKind::Delete),
            Some(2) => Some(VisibleKind::Pin),
            Some(3) => Some(VisibleKind::Unpin),
            Some(_) => return Err(MessagingError::Malformed("unknown visible kind")),
        };
        let mentions = match r.get(17) {
            None => crate::mention::Mentions::default(),
            Some(v) => crate::mention::Mentions::from_value(v)?,
        };
        let suite_id = u16::try_from(r.u64(10)?).map_err(|_| MessagingError::Malformed("suite id"))?;
        Ok(Self {
            protocol_version: u16::try_from(r.u64(0)?).map_err(|_| MessagingError::Malformed("protocol version"))?,
            mode,
            guild_id: GuildId::from_bytes(r.bytes_n(2)?),
            channel_id: ChannelId::from_bytes(r.bytes_n(3)?),
            message_id: MessageId::from_bytes(r.bytes_n(4)?),
            sender: account_from_value(r.req(5)?, 5)?,
            sender_device: DeviceId::from_bytes(r.bytes_n(6)?),
            sender_seq: r.u64(7)?,
            client_sent_at: UtcMicros::from_unix_micros(r.i64(8)?),
            client_composed_at: r.opt_i64(9)?.map(UtcMicros::from_unix_micros),
            suite: SuiteId::from_u16(suite_id)?,
            guild_head: head_from_value(r.req(11)?, 11)?,
            account_log_head: head_from_value(r.req(12)?, 12)?,
            channel_head: head_from_value(r.req(13)?, 13)?,
            key,
            target_id: r.opt_bytes_n(15)?,
            kind,
            mentions,
            ext: r.ext(Self::KEYS),
        })
    }

    /// Structural rules that depend on the mode. A message that breaks them is rejected, never reinterpreted.
    pub fn validate_shape(&self) -> Result<(), MessagingError> {
        let bad = |m| Err(MessagingError::Malformed(m));
        match self.mode {
            SecurityMode::Encrypted => {
                if self.key.is_none() {
                    return bad("encrypted messages carry [epoch, generation, n]");
                }
                if self.kind.is_some() || self.target_id.is_some() {
                    return bad("encrypted messages reveal no kind or target");
                }
            }
            SecurityMode::SignOnly => {
                if self.key.is_some() {
                    return bad("sign-only messages have no key reference");
                }
                let Some(kind) = self.kind else { return bad("sign-only messages carry a visible kind") };
                if kind.needs_target() != self.target_id.is_some() {
                    return bad("target_id is present exactly for delete, pin and unpin");
                }
            }
        }
        if self.client_composed_at.is_some_and(|c| !time::check_composed_at(c, self.client_sent_at)) {
            return bad("client_composed_at must not be after client_sent_at nor more than 30 days before it");
        }
        Ok(())
    }
}

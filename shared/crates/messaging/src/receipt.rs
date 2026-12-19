//! Acceptance receipts, chain verification, and equivocation proofs (RFC 0001 sections 11.5, 11.7).
//!
//! The Guild Server signs each accepted message into a chain: `chain_hash` covers the previous
//! chain hash, the message's position, and its envelope hash. Clients verify the chain over every
//! range they fetch, so a dropped, reordered, or altered message breaks it. Two valid receipts for
//! the same position with different content are signed proof that the server equivocated.

use std::collections::HashMap;

use cryptiom_core::{ChannelId, DeviceId, MessageId, UtcMicros};
use cryptiom_crypto_suite::hash::{sha256, sha256_parts};
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, Value, WireError, cbor};

use crate::error::MessagingError;

use cryptiom_constants::shared::messaging::receipt::MAX_RECEIPT_LEN;

/// `SHA-256(prev_chain_hash || channel_seq || envelope_hash)`. `prev` is all zeros before the first message.
pub fn chain_hash(prev: &[u8; 32], channel_seq: u64, envelope_hash: &[u8; 32]) -> [u8; 32] {
    sha256_parts(&[prev, &channel_seq.to_be_bytes(), envelope_hash])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub message_id: MessageId,
    pub channel_id: ChannelId,
    pub channel_seq: u64,
    pub envelope_hash: [u8; 32],
    pub server_received_at: UtcMicros,
    pub server_accepted_at: UtcMicros,
    pub guild_seq: u64,
    pub chain_hash: [u8; 32],
    pub sig: [u8; 64],
    ext: Vec<(Value, Value)>,
}

impl Receipt {
    /// Issued by the server, signed with the Installation Key.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        installation_key: &SigningKey,
        message_id: MessageId,
        channel_id: ChannelId,
        channel_seq: u64,
        envelope_bytes: &[u8],
        server_received_at: UtcMicros,
        server_accepted_at: UtcMicros,
        guild_seq: u64,
        prev_chain_hash: &[u8; 32],
    ) -> Self {
        let envelope_hash = sha256(envelope_bytes);
        let mut r = Self {
            message_id,
            channel_id,
            channel_seq,
            envelope_hash,
            server_received_at,
            server_accepted_at,
            guild_seq,
            chain_hash: chain_hash(prev_chain_hash, channel_seq, &envelope_hash),
            sig: [0; 64],
            ext: vec![],
        };
        r.sig = installation_key.sign(V, Label::Receipt, &r.signing_body()).to_bytes();
        r
    }

    /// A receipt for the same message at the same place, signed by another installation (a guild that moved): the envelope hash comes from the old receipt, so this
    /// works for a deleted message too, whose envelope is gone.
    pub fn reissue(installation_key: &SigningKey, old: &Receipt, prev_chain_hash: &[u8; 32]) -> Self {
        let mut r = Self { chain_hash: chain_hash(prev_chain_hash, old.channel_seq, &old.envelope_hash), sig: [0; 64], ..old.clone() };
        r.sig = installation_key.sign(V, Label::Receipt, &r.signing_body()).to_bytes();
        r
    }

    fn unsigned(&self) -> Obj {
        Obj::new()
            .put(0, self.message_id.as_bytes())
            .put(1, self.channel_id.as_bytes())
            .put(2, self.channel_seq)
            .put(3, self.envelope_hash)
            .put_int(4, self.server_received_at.as_unix_micros())
            .put_int(5, self.server_accepted_at.as_unix_micros())
            .put(6, self.guild_seq)
            .put(7, self.chain_hash)
            .ext(&self.ext)
    }

    fn signing_body(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().build())
    }

    pub fn to_value(&self) -> cryptiom_wire::Value {
        self.unsigned().put(8, self.sig).build()
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&self.to_value())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, MessagingError> {
        let v = cbor::decode(bytes, cbor::Limits::new(MAX_RECEIPT_LEN)).map_err(WireError::from)?;
        Self::from_value(&v)
    }

    pub fn from_value(v: &cryptiom_wire::Value) -> Result<Self, MessagingError> {
        let r = Reader::new(v, &[0, 1, 2, 3, 4, 5, 6, 7, 8])?;
        Ok(Self {
            message_id: MessageId::from_bytes(r.bytes_n(0)?),
            channel_id: ChannelId::from_bytes(r.bytes_n(1)?),
            channel_seq: r.u64(2)?,
            envelope_hash: r.bytes_n(3)?,
            server_received_at: UtcMicros::from_unix_micros(r.i64(4)?),
            server_accepted_at: UtcMicros::from_unix_micros(r.i64(5)?),
            guild_seq: r.u64(6)?,
            chain_hash: r.bytes_n(7)?,
            sig: r.bytes_n(8)?,
            ext: r.ext(&[0, 1, 2, 3, 4, 5, 6, 7, 8]),
        })
    }

    pub fn verify_signature(&self, installation_key: &VerifyingKey) -> Result<(), MessagingError> {
        installation_key
            .verify(V, Label::Receipt, &self.signing_body(), &Signature::from_bytes(self.sig))
            .map_err(|_| MessagingError::BadSignature)
    }

    /// Does this receipt cover exactly these envelope bytes?
    pub fn matches_envelope(&self, envelope_bytes: &[u8]) -> bool {
        cryptiom_crypto_suite::kdf::ct_eq(&sha256(envelope_bytes), &self.envelope_hash)
    }
}

/// Verifies a contiguous range of receipts: every signature, gapless `channel_seq`, and the hash
/// chain starting from `prev_chain` (the chain hash of the message before the range). Returns the
/// chain hash at the end of the range. Deleted messages stay in the chain as tombstones holding
/// their `envelope_hash`, so deletion does not break verification.
pub fn verify_chain(prev_chain: &[u8; 32], first_seq: u64, receipts: &[Receipt], installation_key: &VerifyingKey) -> Result<[u8; 32], MessagingError> {
    let mut prev = *prev_chain;
    for (i, r) in receipts.iter().enumerate() {
        r.verify_signature(installation_key)?;
        if r.channel_seq != first_seq + i as u64 {
            return Err(MessagingError::BrokenChain("channel_seq is not gapless"));
        }
        if r.chain_hash != chain_hash(&prev, r.channel_seq, &r.envelope_hash) {
            return Err(MessagingError::BrokenChain("chain_hash does not follow from the previous message"));
        }
        prev = r.chain_hash;
    }
    Ok(prev)
}

/// Signed proof that the server issued two different histories for one position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Equivocation {
    pub a: Receipt,
    pub b: Receipt,
}

impl Equivocation {
    /// `Some` only if both receipts carry a valid signature from `installation_key`, name the same
    /// position, and differ. The proof is exportable and checkable by anyone who has the key.
    pub fn detect(a: &Receipt, b: &Receipt, installation_key: &VerifyingKey) -> Option<Self> {
        let same_position = a.channel_id == b.channel_id && a.channel_seq == b.channel_seq;
        let differ = a.envelope_hash != b.envelope_hash || a.chain_hash != b.chain_hash || a.message_id != b.message_id;
        (same_position && differ && a.verify_signature(installation_key).is_ok() && b.verify_signature(installation_key).is_ok())
            .then(|| Self { a: a.clone(), b: b.clone() })
    }

    pub fn export(&self) -> Vec<u8> {
        cbor::to_bytes(&Obj::new().put(0, self.a.to_value()).put(1, self.b.to_value()).build())
    }

    pub fn import(bytes: &[u8]) -> Result<Self, MessagingError> {
        let v = cbor::decode(bytes, cbor::Limits::new(2 * MAX_RECEIPT_LEN + 16)).map_err(WireError::from)?;
        let r = Reader::new(&v, &[0, 1])?;
        Ok(Self { a: Receipt::from_value(r.req(0)?)?, b: Receipt::from_value(r.req(1)?)? })
    }

    /// Re-checks an imported proof.
    pub fn verify(&self, installation_key: &VerifyingKey) -> bool {
        Self::detect(&self.a, &self.b, installation_key).is_some()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeqObservation {
    Ok,
    /// `sender_seq` jumped: messages in `missing` may be missing ("messages from this person may be missing").
    Gap { missing_from: u64, missing_to: u64 },
    /// A `sender_seq` at or below one already seen.
    Replay,
}

/// Tracks `sender_seq` per `(device, channel)` (RFC 0001 section 11.7).
#[derive(Default)]
pub struct SenderSeqTracker {
    last: HashMap<(DeviceId, ChannelId), u64>,
}

impl SenderSeqTracker {
    pub fn observe(&mut self, device: DeviceId, channel: ChannelId, seq: u64) -> SeqObservation {
        match self.last.get(&(device, channel)).copied() {
            Some(last) if seq <= last => SeqObservation::Replay,
            Some(last) if seq > last + 1 => {
                self.last.insert((device, channel), seq);
                SeqObservation::Gap { missing_from: last + 1, missing_to: seq - 1 }
            }
            _ => {
                self.last.insert((device, channel), seq);
                SeqObservation::Ok
            }
        }
    }
}

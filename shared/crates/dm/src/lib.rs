//! Direct messages (RFC 0001 amendment 21).
//!
//! A DM goes sender device -> sender's Identity Server -> recipient's Identity Server -> recipient.
//! The payload is end-to-end encrypted by the clients and opaque to every server on the way. Two signed
//! objects exist:
//!
//! * [`DmEnvelope`]: signed by the sending device. It binds the payload to the sender, recipient and a
//!   client-chosen message id, so neither server can alter or redirect it and the recipient's client can
//!   check the sender against the sender's account key log.
//! * [`RelayFrame`]: signed by the sender's Identity Server installation key. The recipient's server
//!   trusts it only for the claim "this envelope came from one of *my* accounts, and I authenticated it".

use cryptiom_core::{AccountRef, DeviceId, IssuerId, UtcMicros};
use cryptiom_crypto_suite::hash::sha256_parts;
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_crypto_suite::{CryptoError, random};
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, Value, WireError, account_from_value, account_to_value, cbor};
use thiserror::Error;

/// Largest opaque payload (a Padme-padded ciphertext with its framing).
pub const MAX_PAYLOAD: usize = 64 * 1024;
const MAX_ENVELOPE: usize = MAX_PAYLOAD + 1024;
const MAX_FRAME: usize = MAX_ENVELOPE + 512;
/// An envelope must be this fresh when its own server first accepts it.
pub const ENVELOPE_TTL_MICROS: i64 = 5 * 60 * 1_000_000;
/// A relay frame is signed again on every delivery attempt, so it can be short-lived.
pub const RELAY_TTL_MICROS: i64 = 10 * 60 * 1_000_000;
const SKEW_MICROS: i64 = 60 * 1_000_000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DmError {
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("the payload is too large")]
    TooLarge,
    #[error("signature does not verify")]
    BadSignature,
    #[error("stale or from the future")]
    NotFresh,
}

/// The conversation id of two accounts: the same from either side.
pub fn dm_id(a: &AccountRef, b: &AccountRef) -> [u8; 16] {
    let key = |x: &AccountRef| [x.issuer.as_bytes().as_slice(), x.subject.as_bytes().as_slice()].concat();
    let (ka, kb) = (key(a), key(b));
    let (lo, hi) = if ka <= kb { (ka, kb) } else { (kb, ka) };
    cryptiom_core::prefix(&sha256_parts(&[b"RFC0001 dm", &lo, &hi]))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmEnvelope {
    pub recipient: AccountRef,
    pub sender: AccountRef,
    pub sender_device: DeviceId,
    /// Chosen by the sender; (sender, recipient, id) makes retries idempotent.
    pub client_msg_id: [u8; 16],
    pub sent_at: UtcMicros,
    pub payload: Vec<u8>,
    /// Set for a group DM: the group this copy belongs to. A group DM is one envelope per member, all
    /// naming the same group, so no server holds group state and each member's own server sees only its copy.
    pub group: Option<[u8; 16]>,
    /// A friend request (RFC 0001 section 13.2): an ordinary DM request carrying this flag. The server sees
    /// a request, never a friendship: acceptance is recorded only in each user's own encrypted vault.
    pub friend: bool,
    pub sig: [u8; 64],
    ext: Vec<(Value, Value)>,
}

/// Most members a group DM may have, the sender included. Clients enforce it; servers cannot see groups.
pub const MAX_GROUP_MEMBERS: usize = 10;

impl DmEnvelope {
    const KEYS: &'static [u64] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9];

    pub fn sign(device_key: &SigningKey, sender: AccountRef, recipient: AccountRef, sent_at: UtcMicros, payload: Vec<u8>) -> Result<Self, DmError> {
        Self::sign_in(device_key, sender, recipient, sent_at, payload, None, false)
    }

    /// A friend request: a DM request with the friend flag set.
    pub fn sign_friend_request(device_key: &SigningKey, sender: AccountRef, recipient: AccountRef, sent_at: UtcMicros, payload: Vec<u8>) -> Result<Self, DmError> {
        Self::sign_in(device_key, sender, recipient, sent_at, payload, None, true)
    }

    /// One member's copy of a group message.
    pub fn sign_group(device_key: &SigningKey, sender: AccountRef, recipient: AccountRef, sent_at: UtcMicros, payload: Vec<u8>, group: [u8; 16]) -> Result<Self, DmError> {
        Self::sign_in(device_key, sender, recipient, sent_at, payload, Some(group), false)
    }

    fn sign_in(device_key: &SigningKey, sender: AccountRef, recipient: AccountRef, sent_at: UtcMicros, payload: Vec<u8>, group: Option<[u8; 16]>, friend: bool) -> Result<Self, DmError> {
        if payload.len() > MAX_PAYLOAD {
            return Err(DmError::TooLarge);
        }
        let mut e = Self { recipient, sender, sender_device: device_key.verifying_key().device_id(), client_msg_id: random::array()?, sent_at, payload, group, friend, sig: [0; 64], ext: vec![] };
        e.sig = device_key.sign(V, Label::DmEnvelope, &e.signing_body()).to_bytes();
        Ok(e)
    }

    fn unsigned(&self) -> Obj {
        Obj::new()
            .put(0, 1u64)
            .put(1, account_to_value(&self.recipient))
            .put(2, account_to_value(&self.sender))
            .put(3, self.sender_device.as_bytes())
            .put(4, self.client_msg_id)
            .put_int(5, self.sent_at.as_unix_micros())
            .put(6, self.payload.as_slice())
            .put_opt(8, self.group.map(|g| g.to_vec()))
            .put_opt(9, self.friend.then_some(true))
            .ext(&self.ext)
    }

    fn signing_body(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().build())
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().put(7, self.sig).build())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DmError> {
        let v = cbor::decode(bytes, cbor::Limits::new(MAX_ENVELOPE)).map_err(WireError::from)?;
        let r = Reader::new(&v, Self::KEYS)?;
        if r.u64(0)? != 1 {
            return Err(WireError::Schema("unsupported dm envelope version").into());
        }
        let payload = r.bytes(6)?.to_vec();
        if payload.len() > MAX_PAYLOAD {
            return Err(DmError::TooLarge);
        }
        Ok(Self {
            recipient: account_from_value(r.req(1)?, 1)?,
            sender: account_from_value(r.req(2)?, 2)?,
            sender_device: DeviceId::from_bytes(r.bytes_n(3)?),
            client_msg_id: r.bytes_n(4)?,
            sent_at: UtcMicros::from_unix_micros(r.i64(5)?),
            payload,
            group: r.opt_bytes_n(8)?,
            // Absent means false; an explicit false would be a second encoding of the same thing.
            friend: match r.get(9) {
                None => false,
                Some(Value::Bool(true)) => true,
                Some(_) => return Err(WireError::Field { key: 9, expected: "true when present" }.into()),
            },
            sig: r.bytes_n(7)?,
            ext: r.ext(Self::KEYS),
        })
    }

    /// Checks the sending device's signature.
    pub fn verify(&self, device_key: &VerifyingKey) -> Result<(), DmError> {
        if device_key.device_id() != self.sender_device {
            return Err(DmError::BadSignature);
        }
        device_key.verify(V, Label::DmEnvelope, &self.signing_body(), &Signature::from_bytes(self.sig)).map_err(|_| DmError::BadSignature)
    }

    /// Only the sender's own server applies this, when the envelope first arrives.
    pub fn check_fresh(&self, now: UtcMicros) -> Result<(), DmError> {
        fresh(now.since(self.sent_at), ENVELOPE_TTL_MICROS)
    }
}

fn fresh(age: i64, ttl: i64) -> Result<(), DmError> {
    if (-SKEW_MICROS..=ttl).contains(&age) { Ok(()) } else { Err(DmError::NotFresh) }
}

/// One server-to-server delivery attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayFrame {
    pub origin: IssuerId,
    pub relayed_at: UtcMicros,
    pub envelope: Vec<u8>,
    pub sig: [u8; 64],
}

impl RelayFrame {
    pub fn sign(installation_key: &SigningKey, origin: IssuerId, relayed_at: UtcMicros, envelope: Vec<u8>) -> Result<Self, DmError> {
        if envelope.len() > MAX_ENVELOPE {
            return Err(DmError::TooLarge);
        }
        let mut f = Self { origin, relayed_at, envelope, sig: [0; 64] };
        f.sig = installation_key.sign(V, Label::DmRelay, &f.signing_body()).to_bytes();
        Ok(f)
    }

    fn unsigned(&self) -> Obj {
        Obj::new().put(0, 1u64).put(1, self.origin.as_bytes()).put_int(2, self.relayed_at.as_unix_micros()).put(3, self.envelope.as_slice())
    }

    fn signing_body(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().build())
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().put(4, self.sig).build())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DmError> {
        let v = cbor::decode(bytes, cbor::Limits::new(MAX_FRAME)).map_err(WireError::from)?;
        let r = Reader::new(&v, &[0, 1, 2, 3, 4])?;
        if r.u64(0)? != 1 {
            return Err(WireError::Schema("unsupported relay frame version").into());
        }
        let envelope = r.bytes(3)?.to_vec();
        if envelope.len() > MAX_ENVELOPE {
            return Err(DmError::TooLarge);
        }
        Ok(Self { origin: IssuerId::from_bytes(r.bytes_n(1)?), relayed_at: UtcMicros::from_unix_micros(r.i64(2)?), envelope, sig: r.bytes_n(4)? })
    }

    pub fn verify(&self, origin_key: &VerifyingKey, now: UtcMicros) -> Result<(), DmError> {
        origin_key.verify(V, Label::DmRelay, &self.signing_body(), &Signature::from_bytes(self.sig)).map_err(|_| DmError::BadSignature)?;
        fresh(now.since(self.relayed_at), RELAY_TTL_MICROS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_core::SubjectId;

    fn t(s: i64) -> UtcMicros {
        UtcMicros::from_unix_micros(s * 1_000_000)
    }

    fn acct() -> AccountRef {
        AccountRef::new(IssuerId::random(), SubjectId::random())
    }

    #[test]
    fn dm_id_is_symmetric_and_distinct_per_pair() {
        let (a, b, c) = (acct(), acct(), acct());
        assert_eq!(dm_id(&a, &b), dm_id(&b, &a));
        assert_ne!(dm_id(&a, &b), dm_id(&a, &c));
    }

    #[test]
    fn envelopes_bind_everything_and_round_trip() {
        let k = SigningKey::generate().unwrap();
        let (me, you) = (acct(), acct());
        let e = DmEnvelope::sign(&k, me, you, t(100), b"ciphertext".to_vec()).unwrap();
        let back = DmEnvelope::decode(&e.encode()).unwrap();
        assert_eq!(back, e);
        assert!(back.verify(&k.verifying_key()).is_ok());
        assert!(back.verify(&SigningKey::generate().unwrap().verifying_key()).is_err());
        assert!(back.check_fresh(t(101)).is_ok());
        assert_eq!(back.check_fresh(t(100 + 301)), Err(DmError::NotFresh));
        for tamper in [|e: &mut DmEnvelope| e.recipient = acct(), |e: &mut DmEnvelope| e.sender = acct(), |e: &mut DmEnvelope| e.payload.push(1), |e: &mut DmEnvelope| e.client_msg_id[0] ^= 1, |e: &mut DmEnvelope| e.sent_at = t(5)] {
            let mut m = back.clone();
            tamper(&mut m);
            assert!(m.verify(&k.verifying_key()).is_err());
        }
        assert_eq!(DmEnvelope::sign(&k, me, you, t(1), vec![0; MAX_PAYLOAD + 1]).err(), Some(DmError::TooLarge));
        let g = DmEnvelope::sign_group(&k, me, you, t(100), b"x".to_vec(), [7; 16]).unwrap();
        let back = DmEnvelope::decode(&g.encode()).unwrap();
        assert_eq!(back.group, Some([7; 16]));
        assert!(back.verify(&k.verifying_key()).is_ok());
        let mut moved = back;
        moved.group = Some([8; 16]);
        assert!(moved.verify(&k.verifying_key()).is_err(), "a copy cannot be moved to another group");
        assert!(DmEnvelope::decode(&[0xff]).is_err());
    }

    #[test]
    fn relay_frames_are_signed_by_the_origin_and_short_lived() {
        let ik = SigningKey::generate().unwrap();
        let f = RelayFrame::sign(&ik, IssuerId::random(), t(100), vec![1, 2, 3]).unwrap();
        let back = RelayFrame::decode(&f.encode()).unwrap();
        assert_eq!(back, f);
        assert!(back.verify(&ik.verifying_key(), t(200)).is_ok());
        assert_eq!(back.verify(&ik.verifying_key(), t(100 + 601)), Err(DmError::NotFresh));
        assert!(back.verify(&SigningKey::generate().unwrap().verifying_key(), t(200)).is_err());
        let mut moved = back;
        moved.origin = IssuerId::random();
        assert!(moved.verify(&ik.verifying_key(), t(200)).is_err(), "the claimed origin is signed");
    }

    #[test]
    fn a_friend_request_is_a_dm_request_with_a_signed_flag() {
        let k = SigningKey::generate().unwrap();
        let (me, you) = (AccountRef::new(cryptiom_core::IssuerId::random(), cryptiom_core::SubjectId::random()), AccountRef::new(cryptiom_core::IssuerId::random(), cryptiom_core::SubjectId::random()));
        let plain = DmEnvelope::sign(&k, me, you, t(100), b"hi".to_vec()).unwrap();
        assert!(!plain.friend && !DmEnvelope::decode(&plain.encode()).unwrap().friend);
        let f = DmEnvelope::sign_friend_request(&k, me, you, t(100), b"hi".to_vec()).unwrap();
        let back = DmEnvelope::decode(&f.encode()).unwrap();
        assert!(back.friend);
        assert!(back.verify(&k.verifying_key()).is_ok());
        // The flag is covered by the signature: it cannot be added or removed in transit.
        let mut stripped = back.clone();
        stripped.friend = false;
        assert!(stripped.verify(&k.verifying_key()).is_err());
        let mut added = plain.clone();
        added.friend = true;
        assert!(added.verify(&k.verifying_key()).is_err());
    }
}

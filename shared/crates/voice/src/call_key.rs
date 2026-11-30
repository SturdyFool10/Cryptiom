//! Call media keys (RFC 0001 section 16.2, as amended).
//!
//! Each participant makes a fresh random SFrame sender key whenever the call's roster changes (a join, a leave, a
//! removal) and at least every ten minutes, and sends it, sealed to the device key of every *other* participant
//! currently in the call. A device that has left, or was never in the call, is not sent it, so it cannot read any
//! media from that moment on. That is the property the channel's own MLS epoch cannot give: a channel member who is
//! not in the call (or just left it) still holds every key derived from the channel group.
//!
//! A grant is signed by the sender's device (so the server that relays it cannot forge or swap one), sealed with
//! HPKE to the recipient's certified device key, and names its guild, channel and recipient, so it cannot be
//! replayed elsewhere. The server sees only the sealed bytes.

use cryptiom_core::{AccountRef, ChannelId, DeviceId, GuildId, UtcMicros};
use cryptiom_crypto_suite::hpke::{self, HpkePublicKey, HpkeSecretKey, Sealed};
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_crypto_suite::CryptoError;
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, WireError, account_from_value, account_to_value, cbor};
use thiserror::Error;

const MAX_LEN: usize = 2 * 1024;
/// A grant older than this is refused (it cannot be held back and replayed much later).
pub const GRANT_TTL_MICROS: i64 = 15 * 60 * 1_000_000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CallKeyError {
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("the call key does not open or is not signed by its sender")]
    Invalid,
    #[error("the call key is for another call or device")]
    WrongTarget,
    #[error("the call key is stale")]
    Stale,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallKeyGrant {
    pub guild: GuildId,
    pub channel: ChannelId,
    pub sender: AccountRef,
    pub sender_device: DeviceId,
    pub recipient: DeviceId,
    /// Counts up for each new key this sender makes in this call.
    pub generation: u64,
    pub key: [u8; 32],
    pub issued_at: UtcMicros,
}

fn info(guild: &GuildId, channel: &ChannelId, recipient: &DeviceId) -> Vec<u8> {
    let mut i = b"RFC0001 call key".to_vec();
    i.extend_from_slice(guild.as_bytes());
    i.extend_from_slice(channel.as_bytes());
    i.extend_from_slice(recipient.as_bytes());
    i
}

impl CallKeyGrant {
    fn unsigned(&self) -> Obj {
        Obj::new()
            .put(0, 1u64)
            .put(1, self.guild.as_bytes())
            .put(2, self.channel.as_bytes())
            .put(3, account_to_value(&self.sender))
            .put(4, self.sender_device.as_bytes())
            .put(5, self.recipient.as_bytes())
            .put(6, self.generation)
            .put(7, self.key)
            .put_int(8, self.issued_at.as_unix_micros())
    }

    /// Signs this grant with the sender's device key and seals it to `recipient_key`.
    pub fn seal(&self, sender_key: &SigningKey, recipient_key: &HpkePublicKey) -> Result<Vec<u8>, CallKeyError> {
        let body = cbor::to_bytes(&self.unsigned().build());
        let sig = sender_key.sign(V, Label::CallKey, &body).to_bytes();
        let signed = cbor::to_bytes(&Obj::new().put(0, body.as_slice()).put(1, sig).build());
        let sealed = hpke::seal(recipient_key, &info(&self.guild, &self.channel, &self.recipient), b"", &signed)?;
        Ok(cbor::to_bytes(&Obj::new().put(0, sealed.enc).put(1, sealed.ciphertext.as_slice()).build()))
    }

    /// Opens a grant addressed to `me` on this device, checks the sender's signature with `sender_key_of`
    /// (which must return the key the sender's account log certifies for that device), and that it is fresh.
    pub fn open(bytes: &[u8], me: &DeviceId, my_key: &HpkeSecretKey, guild: &GuildId, channel: &ChannelId, now: UtcMicros, sender_key_of: &dyn Fn(&AccountRef, &DeviceId) -> Option<VerifyingKey>) -> Result<Self, CallKeyError> {
        let v = cbor::decode(bytes, cbor::Limits::new(MAX_LEN)).map_err(WireError::from)?;
        let r = Reader::new(&v, &[0, 1])?;
        let sealed = Sealed { enc: r.bytes_n(0)?, ciphertext: r.bytes(1)?.to_vec() };
        let plain = hpke::open(my_key, &info(guild, channel, me), b"", &sealed).map_err(|_| CallKeyError::Invalid)?;
        let v = cbor::decode(&plain, cbor::Limits::new(MAX_LEN)).map_err(WireError::from)?;
        let r = Reader::new(&v, &[0, 1])?;
        let (body, sig) = (r.bytes(0)?.to_vec(), r.bytes_n::<64>(1)?);
        let bv = cbor::decode(&body, cbor::Limits::new(MAX_LEN)).map_err(WireError::from)?;
        let b = Reader::new(&bv, &[0, 1, 2, 3, 4, 5, 6, 7, 8])?;
        if b.u64(0)? != 1 {
            return Err(WireError::Schema("unsupported call-key version").into());
        }
        let grant = Self {
            guild: GuildId::from_bytes(b.bytes_n(1)?),
            channel: ChannelId::from_bytes(b.bytes_n(2)?),
            sender: account_from_value(b.req(3)?, 3)?,
            sender_device: DeviceId::from_bytes(b.bytes_n(4)?),
            recipient: DeviceId::from_bytes(b.bytes_n(5)?),
            generation: b.u64(6)?,
            key: b.bytes_n(7)?,
            issued_at: UtcMicros::from_unix_micros(b.i64(8)?),
        };
        if grant.guild != *guild || grant.channel != *channel || grant.recipient != *me {
            return Err(CallKeyError::WrongTarget);
        }
        let key = sender_key_of(&grant.sender, &grant.sender_device).ok_or(CallKeyError::Invalid)?;
        key.verify(V, Label::CallKey, &body, &Signature::from_bytes(sig)).map_err(|_| CallKeyError::Invalid)?;
        if !(-60_000_000..=GRANT_TTL_MICROS).contains(&now.since(grant.issued_at)) {
            return Err(CallKeyError::Stale);
        }
        Ok(grant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_core::{IssuerId, SubjectId};

    struct Party {
        account: AccountRef,
        sign: SigningKey,
        hpke_sk: HpkeSecretKey,
        hpke_pk: HpkePublicKey,
    }

    fn party() -> Party {
        let (hpke_sk, hpke_pk) = hpke::generate_keypair();
        Party { account: AccountRef::new(IssuerId::random(), SubjectId::random()), sign: SigningKey::generate().unwrap(), hpke_sk, hpke_pk }
    }

    fn dev(p: &Party) -> DeviceId {
        p.sign.verifying_key().device_id()
    }

    fn grant(from: &Party, to: &Party, g: &GuildId, c: &ChannelId, at: i64) -> CallKeyGrant {
        CallKeyGrant { guild: *g, channel: *c, sender: from.account, sender_device: dev(from), recipient: dev(to), generation: 3, key: [9; 32], issued_at: UtcMicros::from_unix_micros(at) }
    }

    #[test]
    fn a_grant_reaches_only_its_recipient_and_names_its_sender() {
        let (a, b, eve) = (party(), party(), party());
        let (g, c) = (GuildId::new_v7(), ChannelId::new_v7());
        let now = UtcMicros::from_unix_micros(1_000_000_000);
        let keys = |acct: &AccountRef, d: &DeviceId| (*acct == a.account && *d == dev(&a)).then(|| a.sign.verifying_key());
        let sealed = grant(&a, &b, &g, &c, 1_000_000_000).seal(&a.sign, &b.hpke_pk).unwrap();

        let opened = CallKeyGrant::open(&sealed, &dev(&b), &b.hpke_sk, &g, &c, now, &keys).unwrap();
        assert_eq!((opened.sender, opened.generation, opened.key), (a.account, 3, [9; 32]));
        assert!(CallKeyGrant::open(&sealed, &dev(&b), &eve.hpke_sk, &g, &c, now, &keys).is_err(), "someone else cannot open it");
        assert!(CallKeyGrant::open(&sealed, &dev(&b), &b.hpke_sk, &g, &ChannelId::new_v7(), now, &keys).is_err(), "not for another channel");
    }

    #[test]
    fn a_forged_stale_or_misaddressed_grant_is_refused() {
        let (a, b, mallory) = (party(), party(), party());
        let (g, c) = (GuildId::new_v7(), ChannelId::new_v7());
        let now = UtcMicros::from_unix_micros(1_000_000_000);
        let keys = |acct: &AccountRef, d: &DeviceId| (*acct == a.account && *d == dev(&a)).then(|| a.sign.verifying_key());

        // Mallory claims to be alice: sealed to bob, but signed with mallory's key.
        let forged = CallKeyGrant { sender: a.account, sender_device: dev(&a), ..grant(&mallory, &b, &g, &c, 1_000_000_000) }.seal(&mallory.sign, &b.hpke_pk).unwrap();
        assert_eq!(CallKeyGrant::open(&forged, &dev(&b), &b.hpke_sk, &g, &c, now, &keys), Err(CallKeyError::Invalid));

        let old = grant(&a, &b, &g, &c, 1_000_000_000 - GRANT_TTL_MICROS - 1).seal(&a.sign, &b.hpke_pk).unwrap();
        assert_eq!(CallKeyGrant::open(&old, &dev(&b), &b.hpke_sk, &g, &c, now, &keys), Err(CallKeyError::Stale));

        // Addressed to another of bob's devices: refused even though bob can open the envelope.
        let other = party();
        let wrong = grant(&a, &other, &g, &c, 1_000_000_000).seal(&a.sign, &b.hpke_pk).unwrap();
        assert!(CallKeyGrant::open(&wrong, &dev(&b), &b.hpke_sk, &g, &c, now, &keys).is_err());
        assert!(CallKeyGrant::open(&[1, 2, 3], &dev(&b), &b.hpke_sk, &g, &c, now, &keys).is_err());
    }
}

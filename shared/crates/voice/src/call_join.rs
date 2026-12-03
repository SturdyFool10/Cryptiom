//! The signed `call-join` (RFC 0001 section 16.2).
//!
//! A device joining a call signs it, carrying the MLS KeyPackage that other participants will Add.
//! Participants (and the server) verify CONNECT_VOICE against the guild state before anyone commits.

use cryptiom_core::{AccountRef, ChannelId, DeviceId, GuildId, UtcMicros};
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_crypto_suite::{CryptoError, random};
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, Value, WireError, account_from_value, account_to_value, cbor};
use thiserror::Error;

use cryptiom_constants::shared::voice::call_join::MAX_LEN;
use cryptiom_constants::shared::voice::call_join::MAX_KEY_PACKAGE;
pub use cryptiom_constants::shared::voice::call_join::CALL_JOIN_TTL_MICROS;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CallJoinError {
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("the key package is too large")]
    TooLarge,
    #[error("signature does not verify")]
    BadSignature,
    #[error("the call-join is stale or from the future")]
    NotFresh,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallJoin {
    pub guild: GuildId,
    pub channel: ChannelId,
    pub account: AccountRef,
    pub device: DeviceId,
    pub joined_at: UtcMicros,
    pub nonce: [u8; 16],
    /// The MLS KeyPackage other participants Add to the call group.
    pub key_package: Vec<u8>,
    pub sig: [u8; 64],
    ext: Vec<(Value, Value)>,
}

impl CallJoin {
    const KEYS: &'static [u64] = &[0, 1, 2, 3, 4, 5, 6, 7, 8];

    pub fn sign(device_key: &SigningKey, guild: GuildId, channel: ChannelId, account: AccountRef, joined_at: UtcMicros, key_package: Vec<u8>) -> Result<Self, CallJoinError> {
        if key_package.len() > MAX_KEY_PACKAGE {
            return Err(CallJoinError::TooLarge);
        }
        let mut c = Self { guild, channel, account, device: device_key.verifying_key().device_id(), joined_at, nonce: random::array()?, key_package, sig: [0; 64], ext: vec![] };
        c.sig = device_key.sign(V, Label::CallJoin, &c.signing_body()).to_bytes();
        Ok(c)
    }

    fn unsigned(&self) -> Obj {
        Obj::new()
            .put(0, 1u64)
            .put(1, self.guild.as_bytes())
            .put(2, self.channel.as_bytes())
            .put(3, account_to_value(&self.account))
            .put(4, self.device.as_bytes())
            .put_int(5, self.joined_at.as_unix_micros())
            .put(6, self.nonce)
            .put(7, self.key_package.as_slice())
            .ext(&self.ext)
    }

    fn signing_body(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().build())
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().put(8, self.sig).build())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CallJoinError> {
        let v = cbor::decode(bytes, cbor::Limits::new(MAX_LEN)).map_err(WireError::from)?;
        let r = Reader::new(&v, Self::KEYS)?;
        if r.u64(0)? != 1 {
            return Err(WireError::Schema("unsupported call-join version").into());
        }
        let kp = r.bytes(7)?.to_vec();
        if kp.len() > MAX_KEY_PACKAGE {
            return Err(CallJoinError::TooLarge);
        }
        Ok(Self {
            guild: GuildId::from_bytes(r.bytes_n(1)?),
            channel: ChannelId::from_bytes(r.bytes_n(2)?),
            account: account_from_value(r.req(3)?, 3)?,
            device: DeviceId::from_bytes(r.bytes_n(4)?),
            joined_at: UtcMicros::from_unix_micros(r.i64(5)?),
            nonce: r.bytes_n(6)?,
            key_package: kp,
            sig: r.bytes_n(8)?,
            ext: r.ext(Self::KEYS),
        })
    }

    /// Checks the device signature and freshness (a join can not be replayed hours later).
    pub fn verify(&self, device_key: &VerifyingKey, now: UtcMicros) -> Result<(), CallJoinError> {
        if device_key.device_id() != self.device {
            return Err(CallJoinError::BadSignature);
        }
        device_key.verify(V, Label::CallJoin, &self.signing_body(), &Signature::from_bytes(self.sig)).map_err(|_| CallJoinError::BadSignature)?;
        let age = now.since(self.joined_at);
        if !(-60_000_000..=CALL_JOIN_TTL_MICROS).contains(&age) {
            return Err(CallJoinError::NotFresh);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_core::{IssuerId, SubjectId};

    fn t(s: i64) -> UtcMicros {
        UtcMicros::from_unix_micros(s * 1_000_000)
    }

    #[test]
    fn sign_encode_verify_and_bind_everything() {
        let k = SigningKey::generate().unwrap();
        let acct = AccountRef::new(IssuerId::random(), SubjectId::random());
        let c = CallJoin::sign(&k, GuildId::new_v7(), ChannelId::new_v7(), acct, t(100), vec![1, 2, 3]).unwrap();
        let back = CallJoin::decode(&c.encode()).unwrap();
        assert_eq!(back, c);
        assert!(back.verify(&k.verifying_key(), t(101)).is_ok());
        assert!(back.verify(&SigningKey::generate().unwrap().verifying_key(), t(101)).is_err(), "another device");
        assert_eq!(back.verify(&k.verifying_key(), t(100 + 301)), Err(CallJoinError::NotFresh), "stale");
        assert_eq!(back.verify(&k.verifying_key(), t(100 - 120)), Err(CallJoinError::NotFresh), "from the future");
        let mut moved = back.clone();
        moved.channel = ChannelId::new_v7();
        assert!(moved.verify(&k.verifying_key(), t(101)).is_err(), "cannot be redirected to another channel");
        assert_eq!(CallJoin::sign(&k, GuildId::new_v7(), ChannelId::new_v7(), acct, t(1), vec![0; 5000]).err(), Some(CallJoinError::TooLarge));
        assert!(CallJoin::decode(&[0xff]).is_err());
    }
}

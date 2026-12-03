//! History shares: handing past epoch secrets to a joiner (RFC 0001 sections 10.6 and 13.5).
//!
//! After an admission, any online member that holds the relevant CES values seals them with HPKE
//! to each joiner device. The joiner checks every secret against the commitment in the signed
//! epoch record, so a sharer cannot slip in fake keys. The server separately enforces
//! READ_HISTORY on retrieval, so history stays unavailable even if a client over-shares.

use std::collections::HashMap;

use cryptiom_core::{AccountRef, ChannelId, DeviceId, UtcMicros};
use cryptiom_crypto_suite::hpke::{self, HpkePublicKey, HpkeSecretKey, Sealed};
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_crypto_suite::CryptoError;
use cryptiom_group_keys::ces::{ChannelEpochSecret, matches_commit};
use cryptiom_guild_state::HistoryPolicy;
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, Value, WireError, account_from_value, account_to_value, cbor};
use thiserror::Error;

use cryptiom_constants::shared::history::MAX_SHARE_LEN;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HistoryError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("share signature is invalid")]
    BadSignature,
    #[error("no commitment known for epoch {0}")]
    UnknownEpoch(u64),
    #[error("secret for epoch {0} does not match its commitment")]
    CommitMismatch(u64),
    #[error("channel policy forbids sharing history")]
    PolicyForbids,
}

fn seal_info(channel: &ChannelId, epoch: u64, joiner: &DeviceId) -> Vec<u8> {
    let mut v = b"RFC0001 history-share".to_vec();
    v.extend_from_slice(channel.as_bytes());
    v.extend_from_slice(&epoch.to_be_bytes());
    v.extend_from_slice(joiner.as_bytes());
    v
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryShare {
    pub channel_id: ChannelId,
    pub sharer: AccountRef,
    pub sharer_device: DeviceId,
    pub joiner_device: DeviceId,
    pub created_at: UtcMicros,
    /// `(epoch, secret sealed to the joiner device)`.
    pub entries: Vec<(u64, Sealed)>,
    pub sig: [u8; 64],
    ext: Vec<(Value, Value)>,
}

impl HistoryShare {
    /// Seals each `(epoch, CES)` to the joiner device and signs the list. `policy` is the channel's;
    /// `from_join` channels share nothing (section 10.6).
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        sharer_key: &SigningKey,
        sharer: AccountRef,
        channel_id: ChannelId,
        policy: HistoryPolicy,
        joiner_device: DeviceId,
        joiner_hpke: &HpkePublicKey,
        secrets: &[(u64, &ChannelEpochSecret)],
        created_at: UtcMicros,
    ) -> Result<Self, HistoryError> {
        if matches!(policy, HistoryPolicy::FromJoin) {
            return Err(HistoryError::PolicyForbids);
        }
        let entries = secrets
            .iter()
            .map(|(epoch, ces)| Ok((*epoch, hpke::seal(joiner_hpke, &seal_info(&channel_id, *epoch, &joiner_device), b"", ces.as_bytes())?)))
            .collect::<Result<Vec<_>, HistoryError>>()?;
        let mut share = Self { channel_id, sharer, sharer_device: sharer_key.verifying_key().device_id(), joiner_device, created_at, entries, sig: [0; 64], ext: vec![] };
        share.sig = sharer_key.sign(V, Label::HistoryShare, &share.signing_body()).to_bytes();
        Ok(share)
    }

    fn unsigned(&self) -> Obj {
        let entries = self.entries.iter().map(|(e, s)| Obj::new().put(0, *e).put(1, s.enc).put(2, s.ciphertext.as_slice()).build()).collect();
        Obj::new()
            .put(0, self.channel_id.as_bytes())
            .put(1, account_to_value(&self.sharer))
            .put(2, self.sharer_device.as_bytes())
            .put(3, self.joiner_device.as_bytes())
            .put_int(4, self.created_at.as_unix_micros())
            .put(5, Value::Array(entries))
            .ext(&self.ext)
    }

    fn signing_body(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().build())
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().put(6, self.sig).build())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, HistoryError> {
        let v = cbor::decode(bytes, cbor::Limits::new(MAX_SHARE_LEN)).map_err(WireError::from)?;
        let r = Reader::new(&v, &[0, 1, 2, 3, 4, 5, 6])?;
        let entries = r
            .array(5)?
            .iter()
            .map(|ev| {
                let e = Reader::new(ev, &[0, 1, 2])?;
                Ok((e.u64(0)?, Sealed { enc: e.bytes_n(1)?, ciphertext: e.bytes(2)?.to_vec() }))
            })
            .collect::<Result<Vec<_>, WireError>>()?;
        Ok(Self {
            channel_id: ChannelId::from_bytes(r.bytes_n(0)?),
            sharer: account_from_value(r.req(1)?, 1)?,
            sharer_device: DeviceId::from_bytes(r.bytes_n(2)?),
            joiner_device: DeviceId::from_bytes(r.bytes_n(3)?),
            created_at: UtcMicros::from_unix_micros(r.i64(4)?),
            entries,
            sig: r.bytes_n(6)?,
            ext: r.ext(&[0, 1, 2, 3, 4, 5, 6]),
        })
    }

    /// Opens every entry for the joiner. `commitments` maps epoch to the `ces_commit` from the signed
    /// channel epoch record (or the epoch's `shard_commit` for single-shard channels). Any secret that
    /// does not match its commitment fails the whole share.
    pub fn open(
        &self,
        sharer_key: &VerifyingKey,
        joiner_key: &HpkeSecretKey,
        commitments: &HashMap<u64, [u8; 32]>,
    ) -> Result<Vec<(u64, ChannelEpochSecret)>, HistoryError> {
        sharer_key.verify(V, Label::HistoryShare, &self.signing_body(), &Signature::from_bytes(self.sig)).map_err(|_| HistoryError::BadSignature)?;
        self.entries
            .iter()
            .map(|(epoch, sealed)| {
                let commit = commitments.get(epoch).ok_or(HistoryError::UnknownEpoch(*epoch))?;
                let plain = hpke::open(joiner_key, &seal_info(&self.channel_id, *epoch, &self.joiner_device), b"", sealed)?;
                let ces = ChannelEpochSecret::from_bytes(plain.try_into().map_err(|_| HistoryError::CommitMismatch(*epoch))?);
                if !matches_commit(&ces, commit) {
                    return Err(HistoryError::CommitMismatch(*epoch));
                }
                Ok((*epoch, ces))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_core::{IssuerId, SubjectId};

    struct Setup {
        sharer: SigningKey,
        acct: AccountRef,
        joiner_sk: HpkeSecretKey,
        joiner_pk: HpkePublicKey,
        joiner_dev: DeviceId,
        secrets: Vec<ChannelEpochSecret>,
        commits: HashMap<u64, [u8; 32]>,
    }
    fn setup() -> Setup {
        let (joiner_sk, joiner_pk) = hpke::generate_keypair();
        let secrets: Vec<_> = (0..3).map(|_| ChannelEpochSecret::generate().unwrap()).collect();
        Setup {
            sharer: SigningKey::generate().unwrap(),
            acct: AccountRef::new(IssuerId::random(), SubjectId::random()),
            joiner_sk,
            joiner_pk,
            joiner_dev: DeviceId::from_bytes([5; 16]),
            commits: secrets.iter().enumerate().map(|(i, s)| (i as u64 + 1, s.commit())).collect(),
            secrets,
        }
    }
    fn build(s: &Setup, policy: HistoryPolicy, secrets: &[(u64, &ChannelEpochSecret)]) -> Result<HistoryShare, HistoryError> {
        HistoryShare::build(&s.sharer, s.acct, ChannelId::new_v7(), policy, s.joiner_dev, &s.joiner_pk, secrets, UtcMicros::from_unix_micros(0))
    }

    #[test]
    fn share_opens_for_the_joiner_and_verifies_commitments() {
        let s = setup();
        let all: Vec<_> = s.secrets.iter().enumerate().map(|(i, c)| (i as u64 + 1, c)).collect();
        let share = HistoryShare::decode(&build(&s, HistoryPolicy::Shareable, &all).unwrap().encode()).unwrap();
        let opened = share.open(&s.sharer.verifying_key(), &s.joiner_sk, &s.commits).unwrap();
        assert_eq!(opened.len(), 3);
        for ((epoch, ces), want) in opened.iter().zip(&s.secrets) {
            assert_eq!((*epoch, ces.as_bytes()), (*epoch, want.as_bytes()));
        }
    }

    #[test]
    fn fake_keys_and_wrong_recipients_fail() {
        let s = setup();
        let fake = ChannelEpochSecret::generate().unwrap();
        let share = build(&s, HistoryPolicy::Shareable, &[(1, &s.secrets[0]), (2, &fake)]).unwrap();
        assert_eq!(share.open(&s.sharer.verifying_key(), &s.joiner_sk, &s.commits).err(), Some(HistoryError::CommitMismatch(2)), "a sharer cannot supply fake keys");
        let good = build(&s, HistoryPolicy::Shareable, &[(1, &s.secrets[0])]).unwrap();
        assert!(good.open(&SigningKey::generate().unwrap().verifying_key(), &s.joiner_sk, &s.commits).is_err(), "not signed by that device");
        assert!(good.open(&s.sharer.verifying_key(), &hpke::generate_keypair().0, &s.commits).is_err(), "sealed to another device");
        assert_eq!(good.open(&s.sharer.verifying_key(), &s.joiner_sk, &HashMap::new()).err(), Some(HistoryError::UnknownEpoch(1)));
        let mut moved = good.clone();
        moved.joiner_device = DeviceId::from_bytes([6; 16]);
        assert!(moved.open(&s.sharer.verifying_key(), &s.joiner_sk, &s.commits).is_err(), "bound to the joiner device");
    }

    #[test]
    fn from_join_channels_share_nothing() {
        let s = setup();
        assert_eq!(build(&s, HistoryPolicy::FromJoin, &[(1, &s.secrets[0])]).err(), Some(HistoryError::PolicyForbids));
        assert!(build(&s, HistoryPolicy::Bounded { days: 7 }, &[(1, &s.secrets[0])]).is_ok());
    }
}

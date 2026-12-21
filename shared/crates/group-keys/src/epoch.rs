//! The `channel_epoch` record: one fresh CES sealed to every shard (RFC 0001 section 10.3).
//!
//! Any member device can act as distributor. For a healthy shard the CES is sealed with HPKE to the
//! public key of the shard's ratchet-tree root, which every current member can derive. For a shard
//! with a pending removal it is sealed to each node in the resolution of the tree after the removed
//! leaves are blanked (exclusion encryption), so the removed device holds none of those keys and no
//! member of that shard needs to be online.
//!
//! The MLS layer supplies the node public keys and tree hashes; this module does the sealing,
//! signing, verification, and the commitment check.

use shared_core::{AccountRef, ChannelId, DeviceId, UtcMicros};
use crypto_suite::hpke::{self, HpkePublicKey, HpkeSecretKey, Sealed};
use crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, Value, WireError, account_from_value, account_to_value, cbor};

use crate::GroupKeyError;
use crate::ces::{ChannelEpochSecret, matches_commit};

use constants::shared::group_keys::epoch::MAX_RECORD_LEN;

/// HPKE `info` for sealing a CES: `"RFC0001 ces" || channel_id || epoch || shard_id || shard_epoch`.
pub fn seal_info(channel: &ChannelId, epoch: u64, shard_id: u32, shard_epoch: u64) -> Vec<u8> {
    let mut v = b"RFC0001 ces".to_vec();
    v.extend_from_slice(channel.as_bytes());
    v.extend_from_slice(&epoch.to_be_bytes());
    v.extend_from_slice(&shard_id.to_be_bytes());
    v.extend_from_slice(&shard_epoch.to_be_bytes());
    v
}

/// Who can open a shard's copy of the CES.
pub enum Recipients {
    /// The shard's current tree-root key.
    Root(HpkePublicKey),
    /// Exclusion encryption: `(node index, node public key)` for each node in the post-removal resolution.
    Resolution(Vec<(u32, HpkePublicKey)>),
}

pub struct ShardTarget {
    pub shard_id: u32,
    pub shard_epoch: u64,
    pub tree_hash: [u8; 32],
    pub recipients: Recipients,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedCopy {
    /// `None` for the tree root; the node index for exclusion encryption.
    pub node: Option<u32>,
    pub sealed: Sealed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardEntry {
    pub shard_id: u32,
    pub shard_epoch: u64,
    pub tree_hash: [u8; 32],
    pub copies: Vec<SealedCopy>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelEpochRecord {
    pub channel_id: ChannelId,
    pub epoch: u64,
    pub distributor: AccountRef,
    pub distributor_device: DeviceId,
    pub sent_at: UtcMicros,
    pub shards: Vec<ShardEntry>,
    pub ces_commit: [u8; 32],
    pub sig: [u8; 64],
    ext: Vec<(Value, Value)>,
}

impl ChannelEpochRecord {
    pub fn build(
        distributor_key: &SigningKey,
        distributor: AccountRef,
        ces: &ChannelEpochSecret,
        channel_id: ChannelId,
        epoch: u64,
        sent_at: UtcMicros,
        targets: Vec<ShardTarget>,
    ) -> Result<Self, GroupKeyError> {
        let mut shards = Vec::with_capacity(targets.len());
        for t in targets {
            let info = seal_info(&channel_id, epoch, t.shard_id, t.shard_epoch);
            let copies = match t.recipients {
                Recipients::Root(pk) => vec![SealedCopy { node: None, sealed: hpke::seal(&pk, &info, b"", ces.as_bytes())? }],
                Recipients::Resolution(nodes) => nodes
                    .into_iter()
                    .map(|(i, pk)| Ok(SealedCopy { node: Some(i), sealed: hpke::seal(&pk, &info, b"", ces.as_bytes())? }))
                    .collect::<Result<_, GroupKeyError>>()?,
            };
            shards.push(ShardEntry { shard_id: t.shard_id, shard_epoch: t.shard_epoch, tree_hash: t.tree_hash, copies });
        }
        let mut rec = Self {
            channel_id,
            epoch,
            distributor,
            distributor_device: distributor_key.verifying_key().device_id(),
            sent_at,
            shards,
            ces_commit: ces.commit(),
            sig: [0; 64],
            ext: vec![],
        };
        rec.sig = distributor_key.sign(V, Label::ChannelEpoch, &rec.signing_body()).to_bytes();
        Ok(rec)
    }

    fn shard_value(s: &ShardEntry) -> Value {
        let copies = s
            .copies
            .iter()
            .map(|c| Obj::new().put_opt(0, c.node).put(1, c.sealed.enc).put(2, c.sealed.ciphertext.as_slice()).build())
            .collect();
        Obj::new().put(0, s.shard_id).put(1, s.shard_epoch).put(2, s.tree_hash).put(3, Value::Array(copies)).build()
    }

    fn unsigned(&self) -> Obj {
        Obj::new()
            .put(0, self.channel_id.as_bytes())
            .put(1, self.epoch)
            .put(2, account_to_value(&self.distributor))
            .put(3, self.distributor_device.as_bytes())
            .put_int(4, self.sent_at.as_unix_micros())
            .put(5, Value::Array(self.shards.iter().map(Self::shard_value).collect()))
            .put(6, self.ces_commit)
            .ext(&self.ext)
    }

    fn signing_body(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().build())
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().put(7, self.sig).build())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, GroupKeyError> {
        let v = cbor::decode(bytes, cbor::Limits::new(MAX_RECORD_LEN)).map_err(WireError::from)?;
        let r = Reader::new(&v, &[0, 1, 2, 3, 4, 5, 6, 7])?;
        let u32f = |k, n: u64| u32::try_from(n).map_err(|_| WireError::Field { key: k, expected: "a u32" });
        let shards = r
            .array(5)?
            .iter()
            .map(|sv| {
                let s = Reader::new(sv, &[0, 1, 2, 3])?;
                let copies = s
                    .array(3)?
                    .iter()
                    .map(|cv| {
                        let c = Reader::new(cv, &[0, 1, 2])?;
                        Ok(SealedCopy {
                            node: c.opt_u64(0)?.map(|n| u32f(0, n)).transpose()?,
                            sealed: Sealed { enc: c.bytes_n(1)?, ciphertext: c.bytes(2)?.to_vec() },
                        })
                    })
                    .collect::<Result<Vec<_>, WireError>>()?;
                Ok(ShardEntry { shard_id: u32f(0, s.u64(0)?)?, shard_epoch: s.u64(1)?, tree_hash: s.bytes_n(2)?, copies })
            })
            .collect::<Result<Vec<_>, WireError>>()?;
        Ok(Self {
            channel_id: ChannelId::from_bytes(r.bytes_n(0)?),
            epoch: r.u64(1)?,
            distributor: account_from_value(r.req(2)?, 2)?,
            distributor_device: DeviceId::from_bytes(r.bytes_n(3)?),
            sent_at: UtcMicros::from_unix_micros(r.i64(4)?),
            shards,
            ces_commit: r.bytes_n(6)?,
            sig: r.bytes_n(7)?,
            ext: r.ext(&[0, 1, 2, 3, 4, 5, 6, 7]),
        })
    }

    /// Checks the distributor's signature (the caller has already validated the distributor's
    /// device certificate and channel membership).
    pub fn verify_signature(&self, distributor_key: &VerifyingKey) -> Result<(), GroupKeyError> {
        distributor_key.verify(V, Label::ChannelEpoch, &self.signing_body(), &Signature::from_bytes(self.sig))?;
        Ok(())
    }

    /// Recovers the CES from this record. `node` is `None` for a root copy, or the node index for an
    /// exclusion copy. A distributor that sealed a wrong secret is caught by the commitment check.
    pub fn open_for_shard(&self, shard_id: u32, key: &HpkeSecretKey, node: Option<u32>) -> Result<ChannelEpochSecret, GroupKeyError> {
        let shard = self.shards.iter().find(|s| s.shard_id == shard_id).ok_or(GroupKeyError::NoCopy)?;
        let copy = shard.copies.iter().find(|c| c.node == node).ok_or(GroupKeyError::NoCopy)?;
        let info = seal_info(&self.channel_id, self.epoch, shard.shard_id, shard.shard_epoch);
        let plain = hpke::open(key, &info, b"", &copy.sealed)?;
        let ces = ChannelEpochSecret::from_bytes(plain.try_into().map_err(|_| GroupKeyError::BadRecord("sealed secret has the wrong length"))?);
        if !matches_commit(&ces, &self.ces_commit) {
            return Err(GroupKeyError::CommitMismatch);
        }
        Ok(ces)
    }
}

#[cfg(test)]
mod tests;

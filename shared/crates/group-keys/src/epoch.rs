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

use cryptiom_core::{AccountRef, ChannelId, DeviceId, UtcMicros};
use cryptiom_crypto_suite::hpke::{self, HpkePublicKey, HpkeSecretKey, Sealed};
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, Value, WireError, account_from_value, account_to_value, cbor};

use crate::GroupKeyError;
use crate::ces::{ChannelEpochSecret, matches_commit};

use cryptiom_constants::shared::group_keys::epoch::MAX_RECORD_LEN;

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
mod tests {
    use super::*;
    use cryptiom_core::{IssuerId, SubjectId};

    fn acct() -> AccountRef {
        AccountRef::new(IssuerId::random(), SubjectId::random())
    }
    fn root_target(pk: HpkePublicKey) -> ShardTarget {
        ShardTarget { shard_id: 0, shard_epoch: 0, tree_hash: [0; 32], recipients: Recipients::Root(pk) }
    }

    #[test]
    fn root_sealing_round_trip_with_signature() {
        let dist = SigningKey::generate().unwrap();
        let ces = ChannelEpochSecret::generate().unwrap();
        let (root_sk, root_pk) = hpke::generate_keypair();
        let rec = ChannelEpochRecord::build(
            &dist,
            acct(),
            &ces,
            ChannelId::new_v7(),
            5,
            UtcMicros::from_unix_micros(1),
            vec![ShardTarget { shard_id: 3, shard_epoch: 9, tree_hash: [4; 32], recipients: Recipients::Root(root_pk) }],
        )
        .unwrap();
        let rec = ChannelEpochRecord::decode(&rec.encode()).unwrap();
        rec.verify_signature(&dist.verifying_key()).unwrap();
        assert!(rec.verify_signature(&SigningKey::generate().unwrap().verifying_key()).is_err());
        assert_eq!(rec.open_for_shard(3, &root_sk, None).unwrap().as_bytes(), ces.as_bytes());
        assert_eq!(rec.open_for_shard(4, &root_sk, None).err(), Some(GroupKeyError::NoCopy));
        let (other_sk, _) = hpke::generate_keypair();
        assert!(rec.open_for_shard(3, &other_sk, None).is_err());
    }

    #[test]
    fn exclusion_encryption_locks_out_the_removed_member() {
        let dist = SigningKey::generate().unwrap();
        let ces = ChannelEpochSecret::generate().unwrap();
        // The resolution of a tree after blanking a removed leaf: only nodes the removed device
        // holds no keys for.
        let nodes: Vec<_> = (0..4).map(|_| hpke::generate_keypair()).collect();
        let (removed_sk, _) = hpke::generate_keypair();
        let rec = ChannelEpochRecord::build(
            &dist,
            acct(),
            &ces,
            ChannelId::new_v7(),
            2,
            UtcMicros::from_unix_micros(1),
            vec![ShardTarget {
                shard_id: 0,
                shard_epoch: 1,
                tree_hash: [0; 32],
                recipients: Recipients::Resolution(nodes.iter().enumerate().map(|(i, (_, pk))| (i as u32 * 2 + 1, pk.clone())).collect()),
            }],
        )
        .unwrap();
        for (i, (sk, _)) in nodes.iter().enumerate() {
            let got = rec.open_for_shard(0, sk, Some(i as u32 * 2 + 1)).unwrap();
            assert_eq!(got.as_bytes(), ces.as_bytes(), "every remaining member can open some node's copy");
        }
        for node in [None, Some(1), Some(3), Some(5), Some(7)] {
            assert!(rec.open_for_shard(0, &removed_sk, node).is_err(), "the removed device cannot open any copy");
        }
        assert!(rec.open_for_shard(0, &nodes[1].0, Some(1)).is_err(), "a node key opens only its own copy");
    }

    #[test]
    fn a_distributor_who_seals_a_wrong_secret_is_caught_by_the_commitment() {
        let dist = SigningKey::generate().unwrap();
        let real = ChannelEpochSecret::generate().unwrap();
        let fake = ChannelEpochSecret::generate().unwrap();
        let (sk, pk) = hpke::generate_keypair();
        let mut rec = ChannelEpochRecord::build(&dist, acct(), &fake, ChannelId::new_v7(), 1, UtcMicros::from_unix_micros(0), vec![root_target(pk)]).unwrap();
        rec.ces_commit = real.commit();
        assert_eq!(rec.open_for_shard(0, &sk, None).err(), Some(GroupKeyError::CommitMismatch));
    }

    #[test]
    fn sealed_copies_are_bound_to_channel_epoch_and_shard() {
        let dist = SigningKey::generate().unwrap();
        let ces = ChannelEpochSecret::generate().unwrap();
        let (sk, pk) = hpke::generate_keypair();
        let rec = ChannelEpochRecord::build(&dist, acct(), &ces, ChannelId::new_v7(), 1, UtcMicros::from_unix_micros(0), vec![root_target(pk)]).unwrap();
        let mut moved = rec.clone();
        moved.epoch = 2;
        assert!(moved.open_for_shard(0, &sk, None).is_err(), "cannot replay a copy into another epoch");
        let mut other_ch = rec.clone();
        other_ch.channel_id = ChannelId::new_v7();
        assert!(other_ch.open_for_shard(0, &sk, None).is_err());
        let mut tampered = rec;
        tampered.shards[0].tree_hash = [9; 32];
        assert!(tampered.verify_signature(&dist.verifying_key()).is_err(), "the tree hash is signed");
    }

    #[test]
    fn epoch_record_size_for_440_shards_is_tens_of_kilobytes() {
        let dist = SigningKey::generate().unwrap();
        let ces = ChannelEpochSecret::generate().unwrap();
        let targets = (0..440)
            .map(|i| ShardTarget { shard_id: i, shard_epoch: 1, tree_hash: [i as u8; 32], recipients: Recipients::Root(hpke::generate_keypair().1) })
            .collect();
        let rec = ChannelEpochRecord::build(&dist, acct(), &ces, ChannelId::new_v7(), 1, UtcMicros::from_unix_micros(0), targets).unwrap();
        let n = rec.encode().len();
        assert!((40_000..90_000).contains(&n), "RFC estimates roughly 50 KB, got {n}");
    }
}

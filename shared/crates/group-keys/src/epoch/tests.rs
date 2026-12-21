use super::*;
use shared_core::{IssuerId, SubjectId};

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

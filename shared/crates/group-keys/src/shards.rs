//! Partitioning a large channel's devices into MLS shards (RFC 0001 section 10.3).

use cryptiom_core::AccountRef;

use crate::GroupKeyError;

/// A channel with at most this many devices is a single MLS group.
pub const MAX_SHARD_DEVICES: usize = 4096;

/// Assigns accounts to shards of at most `cap` devices, keeping every device of one account in the
/// same shard. Returns, per shard, the accounts in it.
pub fn plan_shards(accounts: &[(AccountRef, usize)], cap: usize) -> Result<Vec<Vec<AccountRef>>, GroupKeyError> {
    let mut shards: Vec<Vec<AccountRef>> = vec![];
    let mut used = 0usize;
    for &(acct, devices) in accounts {
        if devices > cap {
            return Err(GroupKeyError::ShardOverflow);
        }
        match shards.last_mut() {
            Some(shard) if used.saturating_add(devices) <= cap => {
                shard.push(acct);
                used = used.saturating_add(devices);
            }
            _ => {
                shards.push(vec![acct]);
                used = devices;
            }
        }
    }
    Ok(shards)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_core::{IssuerId, SubjectId};

    fn acct(i: u32) -> AccountRef {
        let mut s = [0u8; 16];
        s[..4].copy_from_slice(&i.to_be_bytes());
        AccountRef::new(IssuerId::from_bytes([1; 16]), SubjectId::from_bytes(s))
    }

    #[test]
    fn small_channel_is_one_shard() {
        let accts: Vec<_> = (0..100).map(|i| (acct(i), 2)).collect();
        assert_eq!(plan_shards(&accts, MAX_SHARD_DEVICES).unwrap().len(), 1);
        assert!(plan_shards(&[], MAX_SHARD_DEVICES).unwrap().is_empty());
    }

    #[test]
    fn an_accounts_devices_never_straddle_shards() {
        let accts = [(acct(0), 3), (acct(1), 3), (acct(2), 3)];
        let shards = plan_shards(&accts, 5).unwrap();
        assert_eq!(shards.iter().map(Vec::len).collect::<Vec<_>>(), [1, 1, 1], "3+3 > 5, so each account opens a new shard");
        assert!(plan_shards(&[(acct(0), 6)], 5).is_err());
    }

    #[test]
    fn rfc_example_1_2_million_members_needs_about_440_shards() {
        // 1.2M members at 1.5 devices each = 1.8M devices.
        let accts: Vec<_> = (0..1_200_000u32).map(|i| (acct(i), if i % 2 == 0 { 1 } else { 2 })).collect();
        let shards = plan_shards(&accts, MAX_SHARD_DEVICES).unwrap();
        assert!((439..=442).contains(&shards.len()), "got {}", shards.len());
        assert_eq!(shards.iter().map(Vec::len).sum::<usize>(), 1_200_000);
    }
}

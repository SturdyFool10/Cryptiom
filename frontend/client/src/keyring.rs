//! The media keys of the call this device is in (RFC 0001 section 16.2, as amended).
//!
//! This device makes its own random sender key and keeps the sender keys other participants sent it. The key is
//! replaced whenever the roster changes (someone joins, leaves, or is removed), when the channel's key group moves
//! to a new epoch, and at least every [`REKEY_EVERY`]. Each new key is sent only to the devices in the call right
//! then, so a device that left cannot read anything after it left, and a device that has just joined cannot read
//! what was said before.

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use cryptiom_core::DeviceId;
use cryptiom_crypto_suite::random;
use cryptiom_voice::CallKeyGrant;

use crate::call::CallKeys;
use crate::media::key_id;

/// A key is replaced at least this often, even if nothing changed.
pub const REKEY_EVERY: Duration = Duration::from_secs(10 * 60);
/// How many generations of another sender's key are kept, so frames already in flight still play.
const KEPT: usize = 2;

/// A sender's leaf and its keys by generation, newest first.
type Held = (u32, Vec<(u64, [u8; 32])>);

pub struct Keyring {
    my_leaf: u32,
    generation: u64,
    key: [u8; 32],
    /// Devices in the call when the current key was made.
    roster: BTreeSet<DeviceId>,
    /// Devices that have been sent the current key.
    sent_to: BTreeSet<DeviceId>,
    channel_epoch: u64,
    made_at: Instant,
    /// Latest keys received from each other device: its leaf, and `(generation, key)` newest first.
    held: HashMap<DeviceId, Held>,
    /// Position in the server's mailbox read so far.
    pub cursor: u64,
}

impl Keyring {
    pub fn new(my_leaf: u32, channel_epoch: u64) -> Result<Self, cryptiom_crypto_suite::CryptoError> {
        Ok(Self { my_leaf, generation: 1, key: random::array()?, roster: BTreeSet::new(), sent_to: BTreeSet::new(), channel_epoch, made_at: Instant::now(), held: HashMap::new(), cursor: 0 })
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn key(&self) -> [u8; 32] {
        self.key
    }

    /// How many other devices' keys this device holds.
    pub fn peers_held(&self) -> usize {
        self.held.len()
    }

    /// Whether the key must be replaced now: the roster is not what it was, the channel's keys moved on, or it is old.
    pub fn due(&self, roster: &BTreeSet<DeviceId>, channel_epoch: u64) -> bool {
        *roster != self.roster || channel_epoch != self.channel_epoch || self.made_at.elapsed() >= REKEY_EVERY
    }

    /// Makes a fresh key for exactly this roster. Nobody has it yet.
    pub fn rotate(&mut self, roster: BTreeSet<DeviceId>, channel_epoch: u64) -> Result<(), cryptiom_crypto_suite::CryptoError> {
        // A new key first: if the system cannot supply randomness, nothing about the current key changes.
        let key = random::array()?;
        self.generation = self.generation.saturating_add(1);
        self.key = key;
        self.roster = roster;
        self.channel_epoch = channel_epoch;
        self.sent_to.clear();
        self.made_at = Instant::now();
        Ok(())
    }

    pub fn needs_sending_to(&self, roster: &BTreeSet<DeviceId>, me: &DeviceId) -> Vec<DeviceId> {
        roster.iter().filter(|d| *d != me && !self.sent_to.contains(d)).copied().collect()
    }

    pub fn mark_sent(&mut self, device: DeviceId) {
        self.sent_to.insert(device);
    }

    /// Files a key a participant sent. Older generations than one already held are ignored.
    pub fn accept(&mut self, grant: &CallKeyGrant, leaf: u32) -> bool {
        let entry = self.held.entry(grant.sender_device).or_insert((leaf, vec![]));
        if entry.1.first().is_some_and(|(g, _)| *g >= grant.generation) {
            return false;
        }
        entry.0 = leaf;
        entry.1.insert(0, (grant.generation, grant.key));
        entry.1.truncate(KEPT);
        true
    }

    /// Forgets the keys of devices no longer in the call. Returns whether any were held.
    pub fn forget_absent(&mut self, roster: &BTreeSet<DeviceId>) -> bool {
        let before = self.held.len();
        self.held.retain(|d, _| roster.contains(d));
        self.held.len() != before
    }

    /// Everything the call thread needs.
    pub fn call_keys(&self) -> CallKeys {
        let mut keys = HashMap::new();
        keys.insert(key_id(self.generation, self.my_leaf), self.key);
        for (leaf, list) in self.held.values() {
            for (g, k) in list {
                keys.insert(key_id(*g, *leaf), *k);
            }
        }
        CallKeys { epoch: self.generation, my_leaf: self.my_leaf, keys }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_core::{AccountRef, ChannelId, GuildId, IssuerId, SubjectId, UtcMicros};

    fn dev(n: u8) -> DeviceId {
        DeviceId::from_bytes([n; 16])
    }

    fn grant(from: u8, generation: u64, key: u8) -> CallKeyGrant {
        CallKeyGrant { guild: GuildId::new_v7(), channel: ChannelId::new_v7(), sender: AccountRef::new(IssuerId::random(), SubjectId::random()), sender_device: dev(from), recipient: dev(0), generation, key: [key; 32], issued_at: UtcMicros::now() }
    }

    #[test]
    fn the_key_changes_for_every_roster_change_and_only_for_the_people_present() {
        let mut ring = Keyring::new(0, 5).unwrap();
        let alone: BTreeSet<_> = [dev(0)].into();
        assert!(ring.due(&alone, 5), "a new call has not keyed anyone yet");
        let first = ring.key();
        ring.rotate(alone.clone(), 5).unwrap();
        assert_ne!(ring.key(), first);
        assert!(!ring.due(&alone, 5));

        // A join: due again, and the newcomer is sent the new key (the old one is not what they get).
        let two: BTreeSet<_> = [dev(0), dev(1)].into();
        assert!(ring.due(&two, 5));
        let before = ring.key();
        ring.rotate(two.clone(), 5).unwrap();
        assert_ne!(ring.key(), before, "joining rekeys, so the newcomer cannot read earlier media");
        assert_eq!(ring.needs_sending_to(&two, &dev(0)), vec![dev(1)]);
        ring.mark_sent(dev(1));
        assert!(ring.needs_sending_to(&two, &dev(0)).is_empty());

        // A leave: due, and the leaver is not in the new roster, so they are never sent the new key.
        assert!(ring.due(&alone, 5));
        ring.rotate(alone.clone(), 5).unwrap();
        assert!(ring.needs_sending_to(&alone, &dev(0)).is_empty());
        // The channel's own keys moving on also rekeys.
        assert!(ring.due(&alone, 6));
    }

    #[test]
    fn received_keys_are_newest_wins_bounded_and_dropped_when_their_owner_leaves() {
        let mut ring = Keyring::new(0, 1).unwrap();
        assert!(ring.accept(&grant(1, 1, 11), 1));
        assert!(!ring.accept(&grant(1, 1, 99), 1), "the same or an older generation is ignored");
        assert!(ring.accept(&grant(1, 2, 12), 1));
        assert!(ring.accept(&grant(1, 3, 13), 1));
        let keys = ring.call_keys();
        assert_eq!(keys.keys.get(&key_id(3, 1)), Some(&[13; 32]));
        assert_eq!(keys.keys.get(&key_id(2, 1)), Some(&[12; 32]), "the previous one stays for frames in flight");
        assert_eq!(keys.keys.get(&key_id(1, 1)), None, "older ones do not");
        assert_eq!(ring.peers_held(), 1);
        assert!(ring.forget_absent(&[dev(0)].into()));
        assert_eq!(ring.peers_held(), 0);
        assert!(ring.call_keys().my_key().is_some());
    }
}

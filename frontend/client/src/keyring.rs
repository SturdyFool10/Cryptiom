//! The media keys of the call this device is in (RFC 0001 section 16.2, as amended).
//!
//! This device makes its own random sender key and keeps the sender keys other participants sent it. The key is
//! replaced whenever the roster changes (someone joins, leaves, or is removed), when the channel's key group moves
//! to a new epoch, and at least every [`REKEY_EVERY`]. Each new key is sent only to the devices in the call right
//! then, so a device that left cannot read anything after it left, and a device that has just joined cannot read
//! what was said before.

use std::collections::{BTreeSet, HashMap};
use std::time::Instant;

use cryptiom_core::DeviceId;
use cryptiom_crypto_suite::random;
use cryptiom_voice::CallKeyGrant;

use crate::call::CallKeys;
use crate::media::key_id;

pub use cryptiom_constants::frontend::client::keyring::REKEY_EVERY;
use cryptiom_constants::frontend::client::keyring::KEPT;
use cryptiom_constants::frontend::client::keyring::LOOKUP_EVERY;
use cryptiom_constants::frontend::client::keyring::RESEND_EVERY;

/// The generation a new call's first key has: the time, in milliseconds. A key is newest by its generation, and a device that leaves a call and joins again (or
/// whose app starts over) makes a new keyring; if that began again at 1, everyone who still held the device's keys from before would take its new ones for old
/// ones and ignore them, and the person would be unheard, with keys "wrong" until someone else left. Time only goes up, and a key is replaced far less than once
/// a millisecond, so a new call's keys are always newer than the last one's. (The KID is `generation << 20 | leaf`, which holds a generation of this size.)
fn first_generation() -> u64 {
    u64::try_from(cryptiom_core::UtcMicros::now().as_unix_micros() / 1000).unwrap_or(1).max(1)
}

/// A sender's leaf and its keys by generation, newest first.
type Held = (u32, Vec<(u64, [u8; 32])>);

pub struct Keyring {
    my_leaf: u32,
    generation: u64,
    key: [u8; 32],
    /// Devices in the call when the current key was made.
    roster: BTreeSet<DeviceId>,
    /// Devices that have been sent the current key, and when it was last sent to each.
    sent_to: HashMap<DeviceId, Instant>,
    channel_epoch: u64,
    made_at: Instant,
    /// Latest keys received from each other device: its leaf, and `(generation, key)` newest first.
    held: HashMap<DeviceId, Held>,
    /// Position in the server's mailbox read so far.
    pub cursor: u64,
    /// Keys read from the mailbox that could not be used yet, and when each was first seen: the mailbox is read once, so a key put aside here is the only copy this
    /// device will ever get, and it is tried again each poll until its sender is known, in the call and in the channel's key group (or it is given up on).
    pub pending: Vec<(Vec<u8>, Instant)>,
    /// When the key log of a participant's computer was last asked for because it was not known.
    looked_up: HashMap<DeviceId, Instant>,
}

impl Keyring {
    pub fn new(my_leaf: u32, channel_epoch: u64) -> Result<Self, cryptiom_crypto_suite::CryptoError> {
        Ok(Self { my_leaf, generation: first_generation(), key: random::array()?, roster: BTreeSet::new(), sent_to: HashMap::new(), channel_epoch, made_at: Instant::now(), held: HashMap::new(), cursor: 0, pending: Vec::new(), looked_up: HashMap::new() })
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

    /// Whether it is time to ask for the key log of `device`'s account again (at most every few seconds, so a computer that is truly not certified is not asked about
    /// at every poll).
    pub fn lookup_due(&mut self, device: DeviceId) -> bool {
        let due = self.looked_up.get(&device).is_none_or(|at| at.elapsed() >= LOOKUP_EVERY);
        if due {
            self.looked_up.insert(device, Instant::now());
        }
        due
    }

    /// The devices that should be sent the current key now: those that have not been sent it, and those it was last sent to long enough ago that it is sent again
    /// (see [`RESEND_EVERY`]).
    pub fn needs_sending_to(&self, roster: &BTreeSet<DeviceId>, me: &DeviceId) -> Vec<DeviceId> {
        roster.iter().filter(|d| *d != me && self.sent_to.get(d).is_none_or(|at| at.elapsed() >= RESEND_EVERY)).copied().collect()
    }

    pub fn mark_sent(&mut self, device: DeviceId) {
        self.sent_to.insert(device, Instant::now());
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
        self.looked_up.retain(|d, _| roster.contains(d));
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
    fn a_call_that_starts_over_has_newer_keys_than_the_one_before_it() {
        let before = Keyring::new(0, 1).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(3));
        let after = Keyring::new(0, 1).unwrap();
        assert!(after.generation() > before.generation(), "a new call's first key is newer than an earlier call's");
        // Someone who held the sender's keys from before still takes the new ones: the sender left and joined again, it did not send an old key late.
        let mut listener = Keyring::new(5, 1).unwrap();
        assert!(listener.accept(&grant(1, before.generation(), 1), 1));
        assert!(listener.accept(&grant(1, after.generation(), 2), 1), "the new key is not mistaken for an old one");
        assert!(!listener.accept(&grant(1, before.generation(), 1), 1), "and an old one arriving late is still ignored");
        // A generation made from the clock fits the key id (which has 20 bits for the leaf).
        assert!(after.generation() < (1u64 << 44));
    }

    #[test]
    fn an_unknown_computer_is_looked_up_once_in_a_while_and_not_at_every_poll() {
        let mut ring = Keyring::new(0, 1).unwrap();
        assert!(ring.lookup_due(dev(1)), "the first time it is asked for");
        assert!(!ring.lookup_due(dev(1)), "not again at once");
        assert!(ring.lookup_due(dev(2)), "another computer has its own time");
        let roster: BTreeSet<_> = [dev(2)].into();
        ring.forget_absent(&roster);
        assert!(ring.lookup_due(dev(1)), "one that left and came back is asked for afresh");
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

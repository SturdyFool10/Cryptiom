//! Per-sender hash ratchet inside an epoch (RFC 0001 section 10.5).
//!
//! ```text
//! sender_ck[0]   = HKDF-Expand(CES, "sender" || device_id || generation, 32)
//! msg_key[n]     = HMAC-SHA256(sender_ck[n], 0x01)
//! sender_ck[n+1] = HMAC-SHA256(sender_ck[n], 0x02)
//! (aead_key, nonce) = HKDF-Expand(msg_key[n], "msg" || message_id, 32 + 12)
//! ```
//!
//! AEAD authentication here proves only that the sender holds the CES; authorship comes from the
//! device signature, so callers MUST verify it (section 10.5).

use std::collections::BTreeMap;

use cryptiom_core::{DeviceId, MessageId, UtcMicros};
use cryptiom_crypto_suite::aead::{AeadKey, KEY_LEN, NONCE_LEN};
use cryptiom_crypto_suite::kdf;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::GroupKeyError;
use crate::ces::ChannelEpochSecret;

pub use cryptiom_constants::shared::group_keys::ratchet::MAX_SKIPPED_KEYS;
pub use cryptiom_constants::shared::group_keys::ratchet::SKIPPED_KEY_TTL_MICROS;

fn initial_chain(ces: &ChannelEpochSecret, device: &DeviceId, generation: u64) -> Result<[u8; 32], GroupKeyError> {
    let mut info = Vec::with_capacity(6 + 16 + 8);
    info.extend_from_slice(b"sender");
    info.extend_from_slice(device.as_bytes());
    info.extend_from_slice(&generation.to_be_bytes());
    Ok(kdf::expand(ces.as_bytes(), &info)?)
}

fn step(ck: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    (kdf::hmac_sha256(ck, &[0x01]), kdf::hmac_sha256(ck, &[0x02]))
}

/// `msg_key[n]`. Revealing it exposes exactly one message (section 17.2).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MessageKey {
    pub n: u64,
    key: [u8; 32],
}

impl MessageKey {
    pub fn from_bytes(n: u64, key: [u8; 32]) -> Self {
        Self { n, key }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    /// The AEAD key and nonce for one message. Binding the `message_id` means a key is never usable
    /// for a different message even if a sender were to reuse `n`.
    pub fn aead(&self, message_id: &MessageId) -> Result<(AeadKey, [u8; NONCE_LEN]), GroupKeyError> {
        let mut info = Vec::with_capacity(3 + 16);
        info.extend_from_slice(b"msg");
        info.extend_from_slice(message_id.as_bytes());
        let okm = Zeroizing::new(kdf::expand::<{ KEY_LEN + NONCE_LEN }>(&self.key, &info)?);
        let nonce: [u8; NONCE_LEN] = cryptiom_core::suffix(&okm);
        Ok((AeadKey::from_bytes(cryptiom_core::prefix::<KEY_LEN, { KEY_LEN + NONCE_LEN }>(&okm)), nonce))
    }
}

/// A device's sending ratchet for one `(epoch, generation)`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SenderChain {
    ck: [u8; 32],
    next_n: u64,
}

impl SenderChain {
    pub fn new(ces: &ChannelEpochSecret, device: &DeviceId, generation: u64) -> Result<Self, GroupKeyError> {
        Ok(Self { ck: initial_chain(ces, device, generation)?, next_n: 0 })
    }

    pub fn next_n(&self) -> u64 {
        self.next_n
    }

    /// Takes the next key and advances; the previous chain key is overwritten (forward secrecy within the epoch).
    pub fn next_key(&mut self) -> MessageKey {
        let (key, next_ck) = step(&self.ck);
        let n = self.next_n;
        self.ck.zeroize();
        self.ck = next_ck;
        self.next_n += 1;
        MessageKey { n, key }
    }
}

/// How far apart the chain keys kept for looking up a key are: finding any message's key takes at most this many steps from the nearest one kept.
const CHECKPOINT_EVERY: u64 = 256;

/// One sender's ratchet read at any message number, in any order, for reading a channel's history from the newest message backwards (or from anywhere in it).
///
/// A [`ReceiverChain`] only goes forward and gives each key once, which suits reading every message as it arrives but not a page of history that starts at the newest:
/// the messages in between would have to be stepped over and kept. This one steps from the nearest chain key it holds (it keeps one every [`CHECKPOINT_EVERY`] steps,
/// and zeroizes them all when dropped), so looking a key up costs at most that many steps. A key is the same however many times it is asked for: whoever holds the
/// epoch's secret (this device does, for every epoch it has been in) could always make it.
pub struct HistoryChain {
    /// The chain key before each multiple of [`CHECKPOINT_EVERY`] steps, by the number of steps.
    checkpoints: BTreeMap<u64, [u8; 32]>,
}

impl Drop for HistoryChain {
    fn drop(&mut self) {
        for ck in self.checkpoints.values_mut() {
            ck.zeroize();
        }
    }
}

impl HistoryChain {
    pub fn new(ces: &ChannelEpochSecret, sender: &DeviceId, generation: u64) -> Result<Self, GroupKeyError> {
        Ok(Self { checkpoints: BTreeMap::from([(0, initial_chain(ces, sender, generation)?)]) })
    }

    /// The key for message number `n`.
    pub fn key_at(&mut self, n: u64) -> MessageKey {
        let (mut at, mut ck) = self.checkpoints.range(..=n).next_back().map(|(k, v)| (*k, *v)).unwrap_or((0, [0; 32]));
        while at < n {
            let (_, next) = step(&ck);
            ck.zeroize();
            ck = next;
            at += 1;
            if at % CHECKPOINT_EVERY == 0 {
                self.checkpoints.entry(at).or_insert(ck);
            }
        }
        let (key, _) = step(&ck);
        ck.zeroize();
        MessageKey { n, key }
    }
}

struct Skipped {
    key: MessageKey,
    stored_at: UtcMicros,
}

/// The receiving side of one sender's ratchet.
pub struct ReceiverChain {
    ck: [u8; 32],
    next_n: u64,
    skipped: BTreeMap<u64, Skipped>,
}

impl Drop for ReceiverChain {
    fn drop(&mut self) {
        self.ck.zeroize();
    }
}

impl ReceiverChain {
    pub fn new(ces: &ChannelEpochSecret, sender: &DeviceId, generation: u64) -> Result<Self, GroupKeyError> {
        Ok(Self { ck: initial_chain(ces, sender, generation)?, next_n: 0, skipped: BTreeMap::new() })
    }

    /// The key for message number `n`. Each key is released once: a repeat is a replay.
    pub fn key_for(&mut self, n: u64, now: UtcMicros) -> Result<MessageKey, GroupKeyError> {
        self.prune(now);
        if n < self.next_n {
            return self.skipped.remove(&n).map(|s| s.key).ok_or(GroupKeyError::Replayed);
        }
        let gap = n - self.next_n;
        if gap as usize > MAX_SKIPPED_KEYS || self.skipped.len() + gap as usize > MAX_SKIPPED_KEYS {
            return Err(GroupKeyError::TooFarAhead(n));
        }
        while self.next_n < n {
            let (key, next) = step(&self.ck);
            self.skipped.insert(self.next_n, Skipped { key: MessageKey { n: self.next_n, key }, stored_at: now });
            self.ck = next;
            self.next_n += 1;
        }
        let (key, next) = step(&self.ck);
        self.ck.zeroize();
        self.ck = next;
        self.next_n += 1;
        Ok(MessageKey { n, key })
    }

    /// Drops skipped keys older than seven days.
    pub fn prune(&mut self, now: UtcMicros) {
        self.skipped.retain(|_, s| now.since(s.stored_at) <= SKIPPED_KEY_TTL_MICROS);
    }

    pub fn skipped_len(&self) -> usize {
        self.skipped.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_keys_match_the_ones_a_receiver_would_have_taken_in_any_order() {
        let (ces, dev) = setup();
        let mut tx = SenderChain::new(&ces, &dev, 0).unwrap();
        let sent: Vec<MessageKey> = (0..600).map(|_| tx.next_key()).collect();
        let mut history = HistoryChain::new(&ces, &dev, 0).unwrap();
        // Newest first, then the older ones, then the same one again.
        for n in [599usize, 598, 300, 255, 256, 0, 1, 599] {
            assert_eq!(history.key_at(n as u64).as_bytes(), sent[n].as_bytes(), "message {n}");
        }
    }

    fn setup() -> (ChannelEpochSecret, DeviceId) {
        (ChannelEpochSecret::from_bytes([7; 32]), DeviceId::from_bytes([9; 16]))
    }
    fn at(s: i64) -> UtcMicros {
        UtcMicros::from_unix_micros(s * 1_000_000)
    }

    #[test]
    fn sender_and_receiver_agree_in_order() {
        let (ces, dev) = setup();
        let mut tx = SenderChain::new(&ces, &dev, 0).unwrap();
        let mut rx = ReceiverChain::new(&ces, &dev, 0).unwrap();
        for i in 0..20 {
            let k = tx.next_key();
            assert_eq!(k.n, i);
            assert_eq!(rx.key_for(i, at(0)).unwrap().as_bytes(), k.as_bytes());
        }
    }

    #[test]
    fn keys_differ_by_sender_generation_epoch_and_message() {
        let (ces, dev) = setup();
        let first = |c: &ChannelEpochSecret, d: &DeviceId, g| SenderChain::new(c, d, g).unwrap().next_key().as_bytes().to_owned();
        let base = first(&ces, &dev, 0);
        assert_ne!(base, first(&ces, &DeviceId::from_bytes([8; 16]), 0));
        assert_ne!(base, first(&ces, &dev, 1));
        assert_ne!(base, first(&ChannelEpochSecret::from_bytes([6; 32]), &dev, 0));

        let mk = SenderChain::new(&ces, &dev, 0).unwrap().next_key();
        let (k1, n1) = mk.aead(&MessageId::from_bytes([1; 16])).unwrap();
        let (k2, n2) = mk.aead(&MessageId::from_bytes([2; 16])).unwrap();
        assert_ne!(n1, n2);
        let sealed = cryptiom_crypto_suite::aead::seal(&k1, &n1, b"", b"x").unwrap();
        assert!(cryptiom_crypto_suite::aead::open(&k2, &n2, b"", &sealed).is_err());
    }

    #[test]
    fn out_of_order_delivery_uses_skipped_keys_exactly_once() {
        let (ces, dev) = setup();
        let mut tx = SenderChain::new(&ces, &dev, 0).unwrap();
        let mut rx = ReceiverChain::new(&ces, &dev, 0).unwrap();
        let keys: Vec<_> = (0..6).map(|_| tx.next_key()).collect();
        assert_eq!(rx.key_for(3, at(0)).unwrap().as_bytes(), keys[3].as_bytes());
        assert_eq!(rx.skipped_len(), 3);
        assert_eq!(rx.key_for(1, at(0)).unwrap().as_bytes(), keys[1].as_bytes());
        assert_eq!(rx.key_for(1, at(0)).err(), Some(GroupKeyError::Replayed));
        assert_eq!(rx.key_for(3, at(0)).err(), Some(GroupKeyError::Replayed), "the current key was consumed too");
        assert_eq!(rx.key_for(5, at(0)).unwrap().as_bytes(), keys[5].as_bytes());
        assert_eq!(rx.key_for(0, at(0)).unwrap().as_bytes(), keys[0].as_bytes());
    }

    #[test]
    fn skip_limit_and_expiry() {
        let (ces, dev) = setup();
        let mut rx = ReceiverChain::new(&ces, &dev, 0).unwrap();
        assert_eq!(rx.key_for(MAX_SKIPPED_KEYS as u64 + 1, at(0)).err(), Some(GroupKeyError::TooFarAhead(2001)));
        rx.key_for(MAX_SKIPPED_KEYS as u64, at(0)).unwrap();
        assert_eq!(rx.skipped_len(), MAX_SKIPPED_KEYS);
        assert_eq!(rx.key_for(MAX_SKIPPED_KEYS as u64 + 5, at(0)).err(), Some(GroupKeyError::TooFarAhead(2005)), "store is full");
        // After seven days the skipped keys are gone, so a very late message cannot be decrypted.
        assert_eq!(rx.key_for(10, at(8 * 24 * 3600)).err(), Some(GroupKeyError::Replayed));
        assert_eq!(rx.skipped_len(), 0);
    }

    #[test]
    fn chain_key_is_overwritten_after_use() {
        let (ces, dev) = setup();
        let mut tx = SenderChain::new(&ces, &dev, 0).unwrap();
        let before = tx.ck;
        tx.next_key();
        assert_ne!(before, tx.ck);
        assert_eq!(tx.next_n(), 1);
    }
}

//! SFrame (RFC 9605) media frame encryption.
//!
//! The header, key derivation and nonce construction follow RFC 9605 exactly. The AEAD is
//! ChaCha20-Poly1305 under a private-use cipher suite id, because the RFC defines only AES-based
//! suites and RFC 0001 keeps one AEAD family (section 5.5). Both ends are ours, so interoperability
//! with third-party SFrame stacks is not a goal.
//!
//! The relay sees the header (KID and counter, which it needs to route and to drop duplicates) and
//! nothing else. The KID encodes the MLS epoch and the sender's leaf index, so a key is never reused
//! across epochs.

use std::collections::HashMap;

use cryptiom_crypto_suite::aead::{self, AeadKey, NONCE_LEN};
use cryptiom_crypto_suite::{CryptoError, kdf};
use thiserror::Error;

/// Private-use SFrame cipher suite: ChaCha20-Poly1305 with a 16-byte tag.
pub const CIPHER_SUITE_CHACHA20_POLY1305: u16 = 0xFF01;
/// Leaf indices occupy the low 20 bits of a KID (up to 1,048,576 call participants).
pub const LEAF_BITS: u32 = 20;
/// Duplicates and reordering beyond this many frames are refused.
pub const REPLAY_WINDOW: u64 = 128;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SframeError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("malformed SFrame header")]
    BadHeader,
    #[error("frame authentication failed")]
    AuthFailed,
    #[error("replayed or too-old frame")]
    Replay,
    #[error("no key for this KID")]
    UnknownKey,
    #[error("the frame counter is exhausted; rekey")]
    CounterExhausted,
}

/// KID = `(mls_epoch << 20) | leaf_index`.
pub fn kid(epoch: u64, leaf_index: u32) -> u64 {
    (epoch << LEAF_BITS) | (leaf_index as u64 & ((1 << LEAF_BITS) - 1))
}

pub fn kid_epoch(kid: u64) -> u64 {
    kid >> LEAF_BITS
}

pub fn kid_leaf(kid: u64) -> u32 {
    (kid & ((1 << LEAF_BITS) - 1)) as u32
}

/// Minimum number of big-endian bytes for `n` (0 needs none when it fits in the config byte).
fn byte_len(n: u64) -> usize {
    ((64 - n.leading_zeros()) as usize).div_ceil(8).max(1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub kid: u64,
    pub ctr: u64,
}

impl Header {
    /// RFC 9605 section 4.3: one config byte `X(1) K(3) Y(1) C(3)`, then the extended KID and CTR if any.
    /// A value under 8 lives in the config byte itself; otherwise the field holds `length - 1`.
    pub fn encode(&self) -> Vec<u8> {
        let (x, k, kid_bytes) = if self.kid < 8 { (0u8, self.kid as u8, 0) } else { (1, (byte_len(self.kid) - 1) as u8, byte_len(self.kid)) };
        let (y, c, ctr_bytes) = if self.ctr < 8 { (0u8, self.ctr as u8, 0) } else { (1, (byte_len(self.ctr) - 1) as u8, byte_len(self.ctr)) };
        let mut out = vec![(x << 7) | (k << 4) | (y << 3) | c];
        out.extend_from_slice(self.kid.to_be_bytes().get(8usize.saturating_sub(kid_bytes)..).unwrap_or_default());
        out.extend_from_slice(self.ctr.to_be_bytes().get(8usize.saturating_sub(ctr_bytes)..).unwrap_or_default());
        out
    }

    /// Parses a header and returns it with its length in bytes.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), SframeError> {
        let cfg = *bytes.first().ok_or(SframeError::BadHeader)?;
        let (x, k, y, c) = (cfg >> 7, (cfg >> 4) & 7, (cfg >> 3) & 1, cfg & 7);
        let (kid_bytes, ctr_bytes) = (if x == 1 { k as usize + 1 } else { 0 }, if y == 1 { c as usize + 1 } else { 0 });
        let total = 1 + kid_bytes + ctr_bytes;
        let body = bytes.get(1..total).ok_or(SframeError::BadHeader)?;
        let read = |s: &[u8]| s.iter().fold(0u64, |a, &b| (a << 8) | b as u64);
        let (kid_field, ctr_field) = body.split_at_checked(kid_bytes).ok_or(SframeError::BadHeader)?;
        let kid = if x == 1 { read(kid_field) } else { k as u64 };
        let ctr = if y == 1 { read(ctr_field) } else { c as u64 };
        // Reject non-minimal encodings: one frame has one valid header.
        let h = Self { kid, ctr };
        if h.encode().len() != total {
            return Err(SframeError::BadHeader);
        }
        Ok((h, total))
    }
}

struct Keys {
    key: AeadKey,
    salt: [u8; NONCE_LEN],
}

/// RFC 9605 section 4.4.2: `sframe_secret = HKDF-Extract("", base_key)`, then key and salt by label.
fn derive(base_key: &[u8; 32], kid: u64) -> Result<Keys, SframeError> {
    let label = |what: &str| {
        let mut l = format!("SFrame 1.0 Secret {what} ").into_bytes();
        l.extend_from_slice(&kid.to_be_bytes());
        l.extend_from_slice(&CIPHER_SUITE_CHACHA20_POLY1305.to_be_bytes());
        l
    };
    let secret: [u8; 32] = kdf::derive(&[], base_key, b"")?; // extract-then-expand with empty info yields a PRK-grade secret
    let key: [u8; 32] = kdf::expand(&secret, &label("key"))?;
    let salt: [u8; NONCE_LEN] = kdf::expand(&secret, &label("salt"))?;
    Ok(Keys { key: AeadKey::from_bytes(key), salt })
}

fn nonce(salt: &[u8; NONCE_LEN], ctr: u64) -> [u8; NONCE_LEN] {
    let mut n = *salt;
    for (n_byte, c_byte) in n.iter_mut().rev().zip(ctr.to_be_bytes().iter().rev()) {
        *n_byte ^= c_byte;
    }
    n
}

/// Encrypts one sender's frames. A `SframeSender` belongs to one `(epoch, leaf)`: never share a base key.
pub struct SframeSender {
    kid: u64,
    keys: Keys,
    ctr: u64,
}

impl SframeSender {
    /// `base_key` is this sender's per-epoch media key, exported from the call's MLS group.
    pub fn new(base_key: &[u8; 32], epoch: u64, leaf_index: u32) -> Result<Self, SframeError> {
        let kid = kid(epoch, leaf_index);
        Ok(Self { kid, keys: derive(base_key, kid)?, ctr: 0 })
    }

    pub fn kid(&self) -> u64 {
        self.kid
    }

    /// `aad` is authenticated but not encrypted (frame metadata the relay may read). Output: `header || ciphertext || tag`.
    pub fn encrypt(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, SframeError> {
        let ctr = self.ctr;
        self.ctr = self.ctr.checked_add(1).ok_or(SframeError::CounterExhausted)?;
        let header = Header { kid: self.kid, ctr }.encode();
        let ad = [header.as_slice(), aad].concat();
        let mut out = header;
        out.extend(aead::seal(&self.keys.key, &nonce(&self.keys.salt, ctr), &ad, plaintext)?);
        Ok(out)
    }
}

#[derive(Default)]
struct Window {
    highest: Option<u64>,
    /// Bit i set = counter `highest - i` was seen.
    seen: u128,
}

impl Window {
    fn check(&self, ctr: u64) -> bool {
        match self.highest {
            None => true,
            Some(h) if ctr > h => true,
            Some(h) => h - ctr < REPLAY_WINDOW && self.seen & (1 << (h - ctr)) == 0,
        }
    }

    fn mark(&mut self, ctr: u64) {
        match self.highest {
            Some(h) if ctr <= h => self.seen |= 1 << (h - ctr),
            Some(h) => {
                let shift = ctr - h;
                self.seen = if shift >= 128 { 0 } else { self.seen << shift };
                self.seen |= 1;
                self.highest = Some(ctr);
            }
            None => {
                self.seen = 1;
                self.highest = Some(ctr);
            }
        }
    }
}

/// Decrypts frames from every sender in a call. Keys are looked up per KID through the caller, which
/// holds the MLS exporter for each `(epoch, leaf)`.
#[derive(Default)]
pub struct SframeReceiver {
    keys: HashMap<u64, Keys>,
    windows: HashMap<u64, Window>,
}

impl SframeReceiver {
    /// Returns `(kid, counter, plaintext)`. A frame is accepted at most once.
    pub fn decrypt(&mut self, base_key_for: &dyn Fn(u64) -> Option<[u8; 32]>, aad: &[u8], frame: &[u8]) -> Result<(u64, u64, Vec<u8>), SframeError> {
        let (h, len) = Header::decode(frame)?;
        if let std::collections::hash_map::Entry::Vacant(slot) = self.keys.entry(h.kid) {
            let base = base_key_for(h.kid).ok_or(SframeError::UnknownKey)?;
            slot.insert(derive(&base, h.kid)?);
        }
        if !self.windows.entry(h.kid).or_default().check(h.ctr) {
            return Err(SframeError::Replay);
        }
        let k = self.keys.get(&h.kid).ok_or(SframeError::UnknownKey)?;
        let (header, body) = frame.split_at_checked(len).ok_or(SframeError::BadHeader)?;
        let ad = [header, aad].concat();
        let plain = aead::open(&k.key, &nonce(&k.salt, h.ctr), &ad, body).map_err(|_| SframeError::AuthFailed)?;
        // Only authenticated frames advance the window, so garbage cannot burn counters.
        self.windows.entry(h.kid).or_default().mark(h.ctr);
        Ok((h.kid, h.ctr, plain))
    }

    /// Forget a sender's keys (it left the call, or its epoch ended).
    pub fn drop_kid(&mut self, kid: u64) {
        self.keys.remove(&kid);
        self.windows.remove(&kid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: [u8; 32] = [7; 32];

    #[test]
    fn header_follows_rfc_9605_section_4_3() {
        // Small KID and CTR fit in the config byte: X=0 K=3 Y=0 C=5.
        assert_eq!(Header { kid: 3, ctr: 5 }.encode(), [0x35]);
        // KID 0x1234 needs two bytes (X=1, K=1); CTR 2 stays inline: 1 001 0 010.
        assert_eq!(Header { kid: 0x1234, ctr: 2 }.encode(), [0x92, 0x12, 0x34]);
        // KID 0 and CTR 0x0100: X=0 K=0, Y=1 C=1 (two bytes).
        assert_eq!(Header { kid: 0, ctr: 0x100 }.encode(), [0x09, 0x01, 0x00]);
        // Both extended.
        assert_eq!(Header { kid: 8, ctr: 8 }.encode(), [0x88, 0x08, 0x08]);
        assert_eq!(Header { kid: u64::MAX, ctr: u64::MAX }.encode().len(), 1 + 8 + 8);
    }

    #[test]
    fn headers_round_trip_and_reject_non_minimal_or_truncated_forms() {
        for kid in [0u64, 1, 7, 8, 255, 256, 65_535, 65_536, 1 << 40, u64::MAX] {
            for ctr in [0u64, 7, 8, 255, 256, 1 << 33, u64::MAX] {
                let h = Header { kid, ctr };
                let enc = h.encode();
                assert_eq!(Header::decode(&enc).unwrap(), (h, enc.len()), "{kid} {ctr}");
            }
        }
        // KID 5 written as an extended one-byte field: valid parse of a non-canonical header, refused.
        assert_eq!(Header::decode(&[0x80, 0x05]), Err(SframeError::BadHeader));
        assert_eq!(Header::decode(&[0x90, 0x00, 0x05]), Err(SframeError::BadHeader), "leading zero byte");
        assert_eq!(Header::decode(&[]), Err(SframeError::BadHeader));
        assert_eq!(Header::decode(&[0xf8, 1]), Err(SframeError::BadHeader), "truncated");
    }

    #[test]
    fn kid_packs_epoch_and_leaf() {
        let k = kid(5, 9);
        assert_eq!((kid_epoch(k), kid_leaf(k)), (5, 9));
        assert_ne!(kid(5, 9), kid(6, 9));
        assert_ne!(kid(5, 9), kid(5, 10));
        assert_eq!(kid_leaf(kid(1, (1 << 20) - 1)), (1 << 20) - 1);
    }

    #[test]
    fn frames_round_trip_between_sender_and_receiver() {
        let mut tx = SframeSender::new(&BASE, 3, 2).unwrap();
        let mut rx = SframeReceiver::default();
        let keys = |k: u64| (k == kid(3, 2)).then_some(BASE);
        for i in 0..300u64 {
            let frame = tx.encrypt(b"rtp-meta", format!("opus frame {i}").as_bytes()).unwrap();
            let (k, ctr, plain) = rx.decrypt(&keys, b"rtp-meta", &frame).unwrap();
            assert_eq!((k, ctr, plain), (kid(3, 2), i, format!("opus frame {i}").into_bytes()));
        }
        assert!(!tx.encrypt(b"", b"hello").unwrap().windows(5).any(|w| w == b"hello"), "ciphertext hides the payload");
    }

    #[test]
    fn replays_tampering_wrong_keys_and_unknown_senders_are_refused() {
        let mut tx = SframeSender::new(&BASE, 1, 0).unwrap();
        let mut rx = SframeReceiver::default();
        let keys = |_: u64| Some(BASE);
        let f0 = tx.encrypt(b"a", b"zero").unwrap();
        let f1 = tx.encrypt(b"a", b"one").unwrap();
        rx.decrypt(&keys, b"a", &f1).unwrap();
        assert_eq!(rx.decrypt(&keys, b"a", &f1), Err(SframeError::Replay), "the same frame twice");
        assert_eq!(rx.decrypt(&keys, b"a", &f0).unwrap().2, b"zero", "late but inside the window");
        assert_eq!(rx.decrypt(&keys, b"a", &f0), Err(SframeError::Replay));

        let f2 = tx.encrypt(b"a", b"two").unwrap();
        let mut bad = f2.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(rx.decrypt(&keys, b"a", &bad), Err(SframeError::AuthFailed));
        assert_eq!(rx.decrypt(&keys, b"other-aad", &f2), Err(SframeError::AuthFailed), "metadata is authenticated");
        assert!(rx.decrypt(&keys, b"a", &f2).is_ok(), "a rejected forgery does not burn the real frame's counter");
        let mut other = SframeReceiver::default();
        assert_eq!(other.decrypt(&|_| Some([9; 32]), b"a", &f2), Err(SframeError::AuthFailed), "wrong key");
        assert_eq!(SframeReceiver::default().decrypt(&|_| None, b"a", &f2), Err(SframeError::UnknownKey));
        assert!(rx.decrypt(&keys, b"a", &[]).is_err() && rx.decrypt(&keys, b"a", &[0x80]).is_err());
    }

    #[test]
    fn the_window_drops_frames_that_are_far_too_old_but_accepts_reordering() {
        let mut tx = SframeSender::new(&BASE, 1, 0).unwrap();
        let mut rx = SframeReceiver::default();
        let keys = |_: u64| Some(BASE);
        let frames: Vec<_> = (0..400).map(|_| tx.encrypt(b"", b"x").unwrap()).collect();
        rx.decrypt(&keys, b"", &frames[399]).unwrap();
        assert_eq!(rx.decrypt(&keys, b"", &frames[0]), Err(SframeError::Replay), "400 frames behind is outside the 128 window");
        assert!(rx.decrypt(&keys, b"", &frames[300]).is_ok());
        assert!(rx.decrypt(&keys, b"", &frames[299]).is_ok(), "out of order within the window");
    }

    #[test]
    fn keys_are_separated_by_kid_epoch_and_sender() {
        let enc = |epoch, leaf| SframeSender::new(&BASE, epoch, leaf).unwrap().encrypt(b"", b"same").unwrap();
        let (a, b, c) = (enc(1, 0), enc(1, 1), enc(2, 0));
        // Same base key, same counter, same plaintext: different KIDs give different keys, so different ciphertexts.
        assert!(a[1..] != b[1..] && a[1..] != c[1..]);
        // And a receiver holding the wrong sender's key cannot open the frame.
        assert!(SframeReceiver::default().decrypt(&|_| Some([1; 32]), b"", &a).is_err());
    }
}

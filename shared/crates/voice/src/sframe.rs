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

use crypto_suite::aead::{self, AeadKey, NONCE_LEN};
use crypto_suite::{CryptoError, kdf};
use thiserror::Error;

pub use constants::shared::voice::sframe::CIPHER_SUITE_CHACHA20_POLY1305;
pub use constants::shared::voice::sframe::LEAF_BITS;
pub use constants::shared::voice::sframe::REPLAY_WINDOW;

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
mod tests;

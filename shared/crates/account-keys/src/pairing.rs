//! Adding a device with a short code (RFC 0001 section 7.5).
//!
//! The existing device shows a pairing code; the user types it on the new device. The two run SPAKE2
//! (RFC 9382) through a relay that carries messages but cannot learn the code or the key. A wrong code
//! yields different keys, so the confirmation tags disagree and the attempt fails closed. The relay
//! allows one attempt per pairing session, so the code's ~57 bits are enough against online guessing.
//!
//! The code is four pronounceable words (11 bits each) plus four digits, about 57 bits. The 2048
//! words are generated, not listed: consonant, vowel, consonant, vowel in 16 x 4 x 16 x 2 combinations.

use cryptiom_crypto_suite::aead::{self, AeadKey, NONCE_LEN};
use cryptiom_crypto_suite::{CryptoError, kdf, random};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use thiserror::Error;
use zeroize::Zeroizing;

use cryptiom_constants::shared::account_keys::pairing::C;
use cryptiom_constants::shared::account_keys::pairing::V1;
use cryptiom_constants::shared::account_keys::pairing::V2;
use cryptiom_constants::shared::account_keys::pairing::WORDS;
use cryptiom_constants::shared::account_keys::pairing::DIGITS;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PairingError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("not a valid pairing code")]
    BadCode,
    #[error("the pairing exchange failed (wrong code or a tampered message)")]
    Failed,
    #[error("confirmation did not match: the code was wrong")]
    WrongCode,
}

/// The letter at `i` of a table (the caller masks `i` to the table's size, so it is always there).
fn pick(table: &[u8], i: u16) -> u8 {
    table.get(usize::from(i)).copied().unwrap_or(b'a')
}

fn word(i: u16) -> [u8; 4] {
    [pick(&C, i & 15), pick(&V1, (i >> 4) & 3), pick(&C, (i >> 6) & 15), pick(&V2, (i >> 10) & 1)]
}

fn index(w: &[u8]) -> Option<u16> {
    let [c1, v1, c2, v2] = <[u8; 4]>::try_from(w).ok()?;
    let pos = |set: &[u8], b: u8| set.iter().position(|&x| x == b).map(|p| p as u16);
    Some(pos(&C, c1)? | (pos(&V1, v1)? << 4) | (pos(&C, c2)? << 6) | (pos(&V2, v2)? << 10))
}

/// 4 words + 4 digits.
#[derive(Clone, PartialEq, Eq)]
pub struct PairingCode {
    words: [u16; WORDS],
    digits: u16,
}

impl PairingCode {
    pub fn generate() -> Result<Self, CryptoError> {
        let b: [u8; 8] = random::array()?;
        let mut words = [0u16; WORDS];
        for (w, pair) in words.iter_mut().zip(b.chunks_exact(2)) {
            *w = u16::try_from(cryptiom_core::be_u64(pair)).unwrap_or(0) & 0x7ff;
        }
        // Rejection sampling for an unbiased 4-digit number.
        let digits = loop {
            let r: [u8; 2] = random::array()?;
            let n = u16::from_be_bytes(r);
            if n < 60_000 {
                break n % 10_000;
            }
        };
        Ok(Self { words, digits })
    }

    /// `bafu-kemi-ridu-sota-4821`
    pub fn display(&self) -> String {
        let w: Vec<String> = self.words.iter().map(|&i| String::from_utf8_lossy(&word(i)).into_owned()).collect();
        format!("{}-{:04}", w.join("-"), self.digits)
    }

    /// Case-insensitive; ignores spaces and hyphens.
    pub fn parse(input: &str) -> Result<Self, PairingError> {
        let s: Vec<u8> = input.bytes().filter(|b| !matches!(b, b'-' | b' ')).map(|b| b.to_ascii_lowercase()).collect();
        if s.len() != WORDS * 4 + DIGITS as usize {
            return Err(PairingError::BadCode);
        }
        let mut words = [0u16; WORDS];
        for (w, quad) in words.iter_mut().zip(s.chunks_exact(4)) {
            *w = index(quad).ok_or(PairingError::BadCode)?;
        }
        let digits = s.get(WORDS * 4..).and_then(|d| std::str::from_utf8(d).ok()).and_then(|d| d.parse::<u16>().ok()).ok_or(PairingError::BadCode)?;
        Ok(Self { words, digits })
    }

    fn secret(&self) -> Vec<u8> {
        self.display().into_bytes()
    }
}

impl std::fmt::Debug for PairingCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairingCode(..)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The device that already holds the account keys and shows the code.
    Existing = 0,
    /// The device being added.
    New = 1,
}

/// One side of an in-progress SPAKE2 exchange.
pub struct Pairing {
    state: Spake2<Ed25519Group>,
    role: Role,
}

impl Pairing {
    /// Starts the exchange. Returns the state and the message to send to the other side (via the relay).
    pub fn start(role: Role, code: &PairingCode) -> (Self, Vec<u8>) {
        let (a, b) = (Identity::new(b"RFC0001 pairing: existing device"), Identity::new(b"RFC0001 pairing: new device"));
        let pw = Password::new(code.secret());
        let (state, msg) = match role {
            Role::Existing => Spake2::<Ed25519Group>::start_a(&pw, &a, &b),
            Role::New => Spake2::<Ed25519Group>::start_b(&pw, &a, &b),
        };
        (Self { state, role }, msg)
    }

    pub fn finish(self, peer_message: &[u8]) -> Result<PairedChannel, PairingError> {
        let shared = self.state.finish(peer_message).map_err(|_| PairingError::Failed)?;
        let key: [u8; 32] = kdf::derive(b"RFC0001 pairing", &shared, b"session key")?;
        Ok(PairedChannel { key: AeadKey::from_bytes(key), raw: Zeroizing::new(key), role: self.role, sent: 0, received: 0 })
    }
}

/// The keyed channel after SPAKE2. Both sides must confirm before trusting it.
pub struct PairedChannel {
    key: AeadKey,
    raw: Zeroizing<[u8; 32]>,
    role: Role,
    sent: u64,
    received: u64,
}

impl PairedChannel {
    /// Proof of the shared key, to send to the peer. Different keys (a wrong code) give different tags.
    pub fn confirmation(&self) -> [u8; 32] {
        kdf::hmac_sha256(&self.raw[..], &[b"confirm" as &[u8], &[self.role as u8]].concat())
    }

    /// Checks the peer's confirmation. On failure the pairing session must be burned.
    pub fn verify_peer_confirmation(&self, tag: &[u8]) -> Result<(), PairingError> {
        let peer = match self.role {
            Role::Existing => Role::New,
            Role::New => Role::Existing,
        };
        let want = kdf::hmac_sha256(&self.raw[..], &[b"confirm" as &[u8], &[peer as u8]].concat());
        if kdf::ct_eq(&want, tag) { Ok(()) } else { Err(PairingError::WrongCode) }
    }

    fn nonce(role: Role, n: u64) -> [u8; NONCE_LEN] {
        let mut out = [0u8; NONCE_LEN];
        out[0] = role as u8;
        out[4..].copy_from_slice(&n.to_be_bytes());
        out
    }

    /// Encrypts a payload for the peer (device keys one way, account secrets the other). Each message uses a fresh counter.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, PairingError> {
        let n = self.sent;
        self.sent += 1;
        Ok(aead::seal(&self.key, &Self::nonce(self.role, n), &[self.role as u8], plaintext)?)
    }

    /// Decrypts the peer's next message. Messages must arrive in order; a replay or reorder fails.
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, PairingError> {
        let peer = match self.role {
            Role::Existing => Role::New,
            Role::New => Role::Existing,
        };
        let out = aead::open(&self.key, &Self::nonce(peer, self.received), &[peer as u8], ciphertext).map_err(|_| PairingError::Failed)?;
        self.received += 1;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exchange(code_a: &PairingCode, code_b: &PairingCode) -> (PairedChannel, PairedChannel) {
        let (e, m_e) = Pairing::start(Role::Existing, code_a);
        let (n, m_n) = Pairing::start(Role::New, code_b);
        (e.finish(&m_n).unwrap(), n.finish(&m_e).unwrap())
    }

    #[test]
    fn the_word_list_is_a_bijection_over_2048_pronounceable_words() {
        let words: std::collections::HashSet<[u8; 4]> = (0..2048u16).map(word).collect();
        assert_eq!(words.len(), 2048, "11 bits per word");
        for i in 0..2048u16 {
            assert_eq!(index(&word(i)), Some(i));
        }
        assert_eq!(index(b"xxxx"), None);
    }

    #[test]
    fn codes_have_the_documented_shape_and_round_trip() {
        for _ in 0..200 {
            let c = PairingCode::generate().unwrap();
            let shown = c.display();
            assert_eq!(shown.len(), 4 * 4 + 3 + 1 + 4, "{shown}");
            assert_eq!(PairingCode::parse(&shown).unwrap(), c);
            assert_eq!(PairingCode::parse(&shown.to_uppercase().replace('-', " ")).unwrap(), c);
        }
        assert_ne!(PairingCode::generate().unwrap(), PairingCode::generate().unwrap());
        for bad in ["", "bafu-kemi-ridu-sota", "bafu-kemi-ridu-sota-48x1", "xxxx-kemi-ridu-sota-4821", "bafu-kemi-ridu-sota-48210"] {
            assert_eq!(PairingCode::parse(bad), Err(PairingError::BadCode), "{bad}");
        }
        assert!(!format!("{:?}", PairingCode::generate().unwrap()).contains('-'), "the code never prints");
    }

    #[test]
    fn the_right_code_pairs_confirms_and_carries_payloads_both_ways() {
        let code = PairingCode::generate().unwrap();
        let (mut e, mut n) = exchange(&code, &PairingCode::parse(&code.display()).unwrap());
        assert!(e.verify_peer_confirmation(&n.confirmation()).is_ok());
        assert!(n.verify_peer_confirmation(&e.confirmation()).is_ok());
        assert_ne!(e.confirmation(), n.confirmation(), "a side cannot echo its own tag back");
        let to_e = n.seal(b"new device public keys").unwrap();
        assert_eq!(e.open(&to_e).unwrap(), b"new device public keys");
        let to_n = e.seal(b"certificate and account secrets").unwrap();
        assert_eq!(n.open(&to_n).unwrap(), b"certificate and account secrets");
        // Messages carry a counter: replays and reordering are refused.
        assert!(e.open(&to_e).is_err(), "replay");
        let (m1, m2) = (n.seal(b"one").unwrap(), n.seal(b"two").unwrap());
        assert!(e.open(&m2).is_err(), "out of order");
        assert!(e.open(&m1).is_ok());
    }

    #[test]
    fn a_wrong_code_fails_closed_at_confirmation() {
        let right = PairingCode::generate().unwrap();
        let wrong = PairingCode::generate().unwrap();
        let (e, n) = exchange(&right, &wrong);
        assert_eq!(e.verify_peer_confirmation(&n.confirmation()), Err(PairingError::WrongCode));
        assert_eq!(n.verify_peer_confirmation(&e.confirmation()), Err(PairingError::WrongCode));
        // And nothing sealed under the mismatched keys can be opened.
        let (mut e, mut n) = exchange(&right, &wrong);
        let ct = n.seal(b"secret").unwrap();
        assert!(e.open(&ct).is_err());
    }

    #[test]
    fn tampered_or_malformed_messages_fail_or_fail_confirmation() {
        let code = PairingCode::generate().unwrap();
        for flip in 0..32usize {
            let (e, _m_e) = Pairing::start(Role::Existing, &code);
            let (n, m_n) = Pairing::start(Role::New, &code);
            let mut tampered = m_n.clone();
            tampered[flip] ^= 0x40;
            // Either the exchange errors outright, or the keys differ and confirmation catches it.
            if let Ok(chan_e) = e.finish(&tampered) {
                let chan_n = n.finish(&_m_e).unwrap();
                assert!(chan_e.verify_peer_confirmation(&chan_n.confirmation()).is_err(), "byte {flip}");
            }
        }
        // Malformed lengths are rejected outright.
        for bad in [&b"short"[..], &[], &[0u8; 5]] {
            let (e, _) = Pairing::start(Role::Existing, &code);
            assert!(e.finish(bad).is_err());
        }
    }
}

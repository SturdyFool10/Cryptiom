//! ChaCha20-Poly1305 (RFC 8439).
//!
//! The caller chooses the nonce. RFC 0001 derives every key and nonce from a KDF so no key is ever
//! used with a repeated nonce (section 10.5); this module deliberately offers no random-nonce
//! helper for message traffic.

use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit,
    aead::{Aead, Payload},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::CryptoError;

pub use cryptiom_constants::shared::crypto_suite::aead::KEY_LEN;
pub use cryptiom_constants::shared::crypto_suite::aead::NONCE_LEN;
pub use cryptiom_constants::shared::crypto_suite::aead::TAG_LEN;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AeadKey([u8; KEY_LEN]);

impl AeadKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn generate() -> Result<Self, CryptoError> {
        crate::random::array().map(Self)
    }
}

impl std::fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AeadKey(..)")
    }
}

/// Output is `ciphertext || 16-byte tag`.
pub fn seal(key: &AeadKey, nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new((&key.0).into());
    cipher.encrypt(nonce.into(), Payload { msg: plaintext, aad }).map_err(|_| CryptoError::AeadFailure)
}

pub fn open(key: &AeadKey, nonce: &[u8; NONCE_LEN], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new((&key.0).into());
    cipher.decrypt(nonce.into(), Payload { msg: ciphertext, aad }).map_err(|_| CryptoError::AeadFailure)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        cryptiom_core::hex::decode(s).unwrap()
    }

    /// RFC 8439 section 2.8.2.
    #[test]
    fn rfc8439_aead_vector() {
        let key = AeadKey::from_bytes(hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").try_into().unwrap());
        let nonce: [u8; 12] = hex("070000004041424344454647").try_into().unwrap();
        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let sealed = seal(&key, &nonce, &aad, pt).unwrap();
        assert_eq!(&sealed[sealed.len() - 16..], &hex("1ae10b594f09e26a7e902ecbd0600691")[..]);
        assert_eq!(&sealed[..16], &hex("d31a8d34648e60db7b86afbc53ef7ec2")[..]);
        assert_eq!(open(&key, &nonce, &aad, &sealed).unwrap(), pt);
    }

    #[test]
    fn tampering_with_anything_fails() {
        let key = AeadKey::generate().unwrap();
        let nonce = [1u8; 12];
        let sealed = seal(&key, &nonce, b"header", b"hello").unwrap();
        assert_eq!(sealed.len(), 5 + TAG_LEN);
        assert!(open(&key, &nonce, b"header", &sealed).is_ok());
        assert_eq!(open(&key, &nonce, b"HEADER", &sealed), Err(CryptoError::AeadFailure));
        assert_eq!(open(&key, &[2u8; 12], b"header", &sealed), Err(CryptoError::AeadFailure));
        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert_eq!(open(&key, &nonce, b"header", &bad), Err(CryptoError::AeadFailure));
        assert_eq!(open(&AeadKey::generate().unwrap(), &nonce, b"header", &sealed), Err(CryptoError::AeadFailure));
        assert_eq!(open(&key, &nonce, b"header", &sealed[..10]), Err(CryptoError::AeadFailure));
    }
}

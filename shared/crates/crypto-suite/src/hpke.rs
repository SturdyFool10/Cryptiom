//! HPKE base mode (RFC 9180) for suite 0x0001: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
//! ChaCha20-Poly1305.
//!
//! Used for sealing channel epoch secrets to shards, history shares, DM request openers, pairing
//! payloads, and report bundles. The `info` string binds each use to its context, so a ciphertext
//! sealed for one purpose cannot be opened as another.

use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable,
    aead::ChaCha20Poly1305,
    kdf::HkdfSha256,
    kem::X25519HkdfSha256,
};
use zeroize::Zeroizing;

use crate::CryptoError;

type Kem = X25519HkdfSha256;

pub use cryptiom_constants::shared::crypto_suite::hpke::PUBLIC_KEY_LEN;
pub use cryptiom_constants::shared::crypto_suite::hpke::SECRET_KEY_LEN;
pub use cryptiom_constants::shared::crypto_suite::hpke::ENC_LEN;

#[derive(Clone, PartialEq, Eq)]
pub struct HpkePublicKey(<Kem as KemTrait>::PublicKey);

pub struct HpkeSecretKey(<Kem as KemTrait>::PrivateKey);

/// An HPKE ciphertext: the encapsulated key and the AEAD output (`ciphertext || tag`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub enc: [u8; ENC_LEN],
    pub ciphertext: Vec<u8>,
}

pub fn generate_keypair() -> (HpkeSecretKey, HpkePublicKey) {
    let (sk, pk) = Kem::gen_keypair();
    (HpkeSecretKey(sk), HpkePublicKey(pk))
}

/// Deterministic keypair from 32 bytes of input keying material (RFC 9180 `DeriveKeyPair`). Used to give
/// every member of an MLS group the same per-epoch key from the exporter.
pub fn derive_keypair(ikm: &[u8; 32]) -> (HpkeSecretKey, HpkePublicKey) {
    let (sk, pk) = Kem::derive_keypair(ikm);
    (HpkeSecretKey(sk), HpkePublicKey(pk))
}

impl HpkePublicKey {
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Result<Self, CryptoError> {
        <Kem as KemTrait>::PublicKey::from_bytes(bytes).map(Self).map_err(|_| CryptoError::MalformedKey)
    }

    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.to_bytes().into()
    }
}

impl HpkeSecretKey {
    pub fn from_bytes(bytes: &[u8; SECRET_KEY_LEN]) -> Result<Self, CryptoError> {
        <Kem as KemTrait>::PrivateKey::from_bytes(bytes).map(Self).map_err(|_| CryptoError::MalformedKey)
    }

    /// The caller is responsible for protecting and zeroizing the bytes.
    pub fn to_bytes(&self) -> Zeroizing<[u8; SECRET_KEY_LEN]> {
        Zeroizing::new(self.0.to_bytes().into())
    }

    pub fn public_key(&self) -> HpkePublicKey {
        HpkePublicKey(Kem::sk_to_pk(&self.0))
    }
}

impl std::fmt::Debug for HpkeSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HpkeSecretKey(..)")
    }
}

impl std::fmt::Debug for HpkePublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.to_bytes().iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

pub fn seal(recipient: &HpkePublicKey, info: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Sealed, CryptoError> {
    let (enc, ciphertext) =
        hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Kem>(&OpModeS::Base, &recipient.0, info, plaintext, aad)
            .map_err(|_| CryptoError::HpkeFailure)?;
    Ok(Sealed { enc: enc.to_bytes().into(), ciphertext })
}

pub fn open(recipient: &HpkeSecretKey, info: &[u8], aad: &[u8], sealed: &Sealed) -> Result<Vec<u8>, CryptoError> {
    let enc = <Kem as KemTrait>::EncappedKey::from_bytes(&sealed.enc).map_err(|_| CryptoError::MalformedKey)?;
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeR::Base,
        &recipient.0,
        &enc,
        info,
        &sealed.ciphertext,
        aad,
    )
    .map_err(|_| CryptoError::HpkeFailure)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_keypairs_are_deterministic_and_usable() {
        let (sk1, pk1) = derive_keypair(&[7; 32]);
        let (_, pk2) = derive_keypair(&[7; 32]);
        let (_, pk3) = derive_keypair(&[8; 32]);
        assert_eq!(pk1, pk2);
        assert_ne!(pk1, pk3);
        assert_eq!(sk1.public_key(), pk1);
        let sealed = seal(&pk1, b"i", b"", b"m").unwrap();
        assert_eq!(open(&sk1, b"i", b"", &sealed).unwrap(), b"m");
    }

    #[test]
    fn round_trip() {
        let (sk, pk) = generate_keypair();
        let sealed = seal(&pk, b"RFC0001 ces", b"aad", b"secret").unwrap();
        assert_eq!(open(&sk, b"RFC0001 ces", b"aad", &sealed).unwrap(), b"secret");
    }

    #[test]
    fn info_aad_key_and_ciphertext_are_all_bound() {
        let (sk, pk) = generate_keypair();
        let (other_sk, _) = generate_keypair();
        let sealed = seal(&pk, b"info", b"aad", b"secret").unwrap();
        assert_eq!(open(&sk, b"other", b"aad", &sealed), Err(CryptoError::HpkeFailure));
        assert_eq!(open(&sk, b"info", b"other", &sealed), Err(CryptoError::HpkeFailure));
        assert_eq!(open(&other_sk, b"info", b"aad", &sealed), Err(CryptoError::HpkeFailure));
        let mut bad = sealed.clone();
        bad.ciphertext[0] ^= 1;
        assert_eq!(open(&sk, b"info", b"aad", &bad), Err(CryptoError::HpkeFailure));
        let mut bad = sealed;
        bad.enc[0] ^= 1;
        assert!(open(&sk, b"info", b"aad", &bad).is_err());
    }

    #[test]
    fn every_seal_uses_a_fresh_encapsulation() {
        let (_, pk) = generate_keypair();
        let a = seal(&pk, b"i", b"", b"m").unwrap();
        let b = seal(&pk, b"i", b"", b"m").unwrap();
        assert_ne!(a.enc, b.enc);
    }

    #[test]
    fn key_serialization_round_trips() {
        let (sk, pk) = generate_keypair();
        let sk2 = HpkeSecretKey::from_bytes(&sk.to_bytes()).unwrap();
        assert_eq!(sk2.public_key(), pk);
        assert_eq!(HpkePublicKey::from_bytes(&pk.to_bytes()).unwrap(), pk);
        let sealed = seal(&pk, b"i", b"", b"m").unwrap();
        assert_eq!(open(&sk2, b"i", b"", &sealed).unwrap(), b"m");
    }
}

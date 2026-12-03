//! Ed25519 signatures with RFC 0001 domain separation (sections 5.4 and 7.1).
//!
//! Every signature goes through [`cryptiom_wire::signing_preimage`], so a signature made for one
//! object label cannot verify as another. Verification is strict (RFC 8032 section 5.1.7 with
//! small-order and non-canonical points rejected), which removes signature malleability.

use cryptiom_core::DeviceId;
use cryptiom_wire::{Label, Value, cbor, signing_preimage};
use ed25519_dalek::Signer;
use zeroize::ZeroizeOnDrop;

use crate::CryptoError;

pub use cryptiom_constants::shared::crypto_suite::sign::PUBLIC_KEY_LEN;
pub use cryptiom_constants::shared::crypto_suite::sign::SECRET_KEY_LEN;
pub use cryptiom_constants::shared::crypto_suite::sign::SIGNATURE_LEN;

#[derive(ZeroizeOnDrop)]
pub struct SigningKey(ed25519_dalek::SigningKey);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VerifyingKey(ed25519_dalek::VerifyingKey);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Signature([u8; SIGNATURE_LEN]);

impl SigningKey {
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self::from_bytes(&crate::random::array::<SECRET_KEY_LEN>()?))
    }

    pub fn from_bytes(secret: &[u8; SECRET_KEY_LEN]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(secret))
    }

    /// For wrapping into the Account Secret Bundle or a hardware-bound key-encryption key.
    /// The caller is responsible for zeroizing the returned bytes.
    pub fn to_bytes(&self) -> [u8; SECRET_KEY_LEN] {
        self.0.to_bytes()
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.0.verifying_key())
    }

    /// Signs `body` under `label` at `protocol_version`. See [`signing_preimage`] for `body`.
    pub fn sign(&self, protocol_version: u16, label: Label, body: &[u8]) -> Signature {
        let sig = self.0.sign(&signing_preimage(protocol_version, label, body));
        Signature(sig.to_bytes())
    }
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SigningKey(..)")
    }
}

impl VerifyingKey {
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Result<Self, CryptoError> {
        ed25519_dalek::VerifyingKey::from_bytes(bytes).map(Self).map_err(|_| CryptoError::MalformedKey)
    }

    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.to_bytes()
    }

    /// Self-certifying device id: first 16 bytes of SHA-256 of this key (section 5.2).
    pub fn device_id(&self) -> DeviceId {
        DeviceId::from_signing_key(self.0.as_bytes())
    }

    pub fn verify(&self, protocol_version: u16, label: Label, body: &[u8], sig: &Signature) -> Result<(), CryptoError> {
        let sig = ed25519_dalek::Signature::from_bytes(&sig.0);
        self.0
            .verify_strict(&signing_preimage(protocol_version, label, body), &sig)
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

impl std::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.to_bytes().iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl Signature {
    pub const fn from_bytes(bytes: [u8; SIGNATURE_LEN]) -> Self {
        Self(bytes)
    }

    pub const fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        self.0
    }
}

impl std::fmt::Debug for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Signature(..)")
    }
}

/// Signs an object per RFC 0001 section 5.4: the signature covers `dCBOR(object without its
/// signature field)`. `entries` must not yet contain `sig_key`; the signature is appended there.
pub fn sign_map(
    sk: &SigningKey,
    protocol_version: u16,
    label: Label,
    mut entries: Vec<(Value, Value)>,
    sig_key: u64,
) -> Result<Vec<(Value, Value)>, CryptoError> {
    let body = cbor::encode(&Value::Map(entries.clone())).map_err(|_| CryptoError::MalformedKey)?;
    let sig = sk.sign(protocol_version, label, &body);
    entries.push((Value::Uint(sig_key), Value::Bytes(sig.to_bytes().to_vec())));
    Ok(entries)
}

/// Verifies a signature made by [`sign_map`] over a decoded object. Unknown optional keys are part
/// of the signed bytes, so they must still be present in `object`.
pub fn verify_map(
    vk: &VerifyingKey,
    protocol_version: u16,
    label: Label,
    object: &Value,
    sig_key: u64,
) -> Result<(), CryptoError> {
    let Value::Map(entries) = object else { return Err(CryptoError::InvalidSignature) };
    let mut sig = None;
    let mut rest = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        if *k == Value::Uint(sig_key) {
            sig = v.as_bytes().and_then(|b| <[u8; SIGNATURE_LEN]>::try_from(b).ok());
        } else {
            rest.push((k.clone(), v.clone()));
        }
    }
    let sig = Signature::from_bytes(sig.ok_or(CryptoError::InvalidSignature)?);
    let body = cbor::encode(&Value::Map(rest)).map_err(|_| CryptoError::InvalidSignature)?;
    vk.verify(protocol_version, label, &body, &sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_wire::PROTOCOL_VERSION as V;

    fn hex(s: &str) -> Vec<u8> {
        cryptiom_core::hex::decode(s).unwrap()
    }

    /// RFC 8032 section 7.1, test 1: the key and the raw (empty-message) signature. This checks the
    /// underlying primitive; the domain-separated path is covered by the tests below.
    #[test]
    fn rfc8032_test_1_key_derivation() {
        let sk = SigningKey::from_bytes(&hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").try_into().unwrap());
        assert_eq!(sk.verifying_key().to_bytes().to_vec(), hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"));
        let raw = ed25519_dalek::SigningKey::from_bytes(&sk.to_bytes()).sign(b"");
        assert_eq!(
            raw.to_bytes().to_vec(),
            hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        );
    }

    #[test]
    fn sign_and_verify_round_trip() {
        let sk = SigningKey::generate().unwrap();
        let sig = sk.sign(V, Label::GuildEvent, b"body");
        assert!(sk.verifying_key().verify(V, Label::GuildEvent, b"body", &sig).is_ok());
    }

    #[test]
    fn a_signature_is_bound_to_label_version_key_and_body() {
        let sk = SigningKey::generate().unwrap();
        let other = SigningKey::generate().unwrap();
        let vk = sk.verifying_key();
        let sig = sk.sign(V, Label::MsgEncrypted, b"body");
        assert_eq!(vk.verify(V, Label::MsgSignOnly, b"body", &sig), Err(CryptoError::InvalidSignature), "label");
        assert_eq!(vk.verify(V + 1, Label::MsgEncrypted, b"body", &sig), Err(CryptoError::InvalidSignature), "version");
        assert_eq!(vk.verify(V, Label::MsgEncrypted, b"bodY", &sig), Err(CryptoError::InvalidSignature), "body");
        assert_eq!(other.verifying_key().verify(V, Label::MsgEncrypted, b"body", &sig), Err(CryptoError::InvalidSignature), "key");
        let mut flipped = sig.to_bytes();
        flipped[10] ^= 1;
        assert!(vk.verify(V, Label::MsgEncrypted, b"body", &Signature::from_bytes(flipped)).is_err());
    }

    #[test]
    fn malleated_s_is_rejected() {
        // S + L is a different encoding of the same scalar; strict verification must refuse it.
        let sk = SigningKey::generate().unwrap();
        let sig = sk.sign(V, Label::Receipt, b"x").to_bytes();
        let l: [u8; 32] = hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010").try_into().unwrap();
        let mut s = [0u8; 32];
        let mut carry = 0u16;
        for i in 0..32 {
            let v = sig[32 + i] as u16 + l[i] as u16 + carry;
            s[i] = v as u8;
            carry = v >> 8;
        }
        let mut bad = sig;
        bad[32..].copy_from_slice(&s);
        assert!(sk.verifying_key().verify(V, Label::Receipt, b"x", &Signature::from_bytes(bad)).is_err());
    }

    #[test]
    fn signed_maps_verify_and_detect_any_change() {
        let sk = SigningKey::generate().unwrap();
        let vk = sk.verifying_key();
        let entries = vec![(Value::Uint(0), Value::Uint(1)), (Value::Uint(1), Value::Text("x".into())), (Value::Uint(1500), Value::Null)];
        let signed = Value::Map(sign_map(&sk, V, Label::Invite, entries, 9).unwrap());
        assert!(verify_map(&vk, V, Label::Invite, &signed, 9).is_ok());
        assert!(verify_map(&vk, V, Label::Admission, &signed, 9).is_err());
        let Value::Map(mut e) = signed.clone() else { panic!("sign_map returned a map") };
        e[1].1 = Value::Text("y".into());
        assert!(verify_map(&vk, V, Label::Invite, &Value::Map(e.clone()), 9).is_err());
        e.retain(|(k, _)| *k != Value::Uint(1500));
        e[1].1 = Value::Text("x".into());
        assert!(verify_map(&vk, V, Label::Invite, &Value::Map(e), 9).is_err(), "dropping an unknown optional key breaks the signature");
        assert!(verify_map(&vk, V, Label::Invite, &Value::Map(vec![]), 9).is_err(), "missing signature");
    }

    #[test]
    fn device_id_matches_the_core_derivation() {
        let vk = SigningKey::generate().unwrap().verifying_key();
        assert_eq!(vk.device_id(), DeviceId::from_signing_key(&vk.to_bytes()));
    }

    #[test]
    fn rejects_malformed_public_keys() {
        // y = 2 is not on the curve.
        let mut bytes = [0u8; 32];
        bytes[0] = 2;
        assert!(VerifyingKey::from_bytes(&bytes).is_err());
    }
}

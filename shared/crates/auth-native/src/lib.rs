//! Installation-bound native credentials (RFC 0001 section 8.1).
//!
//! For installations without a domain (so no WebAuthn relying-party id). A key held in the TPM or
//! Secure Enclave signs a server-issued challenge. The signature covers the realm, the installation,
//! and the credential, so it cannot be replayed to another server or realm.
//!
//! Two key types: Ed25519 (32-byte public key) and P-256 (65-byte SEC1 point; the only curve Apple's
//! Secure Enclave and many TPMs offer). Both sign the same message; a P-256 signature is the 64-byte
//! raw `r || s` (convert the platform's DER output on the client).

use std::collections::HashMap;

use cryptiom_core::{InstallationId, IssuerId, UtcMicros};
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_crypto_suite::{CryptoError, random};
use cryptiom_wire::{Label, PROTOCOL_VERSION as V};
use thiserror::Error;

/// A challenge is valid for 120 seconds and usable once.
pub const CHALLENGE_TTL_MICROS: i64 = 120 * 1_000_000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NativeAuthError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("unknown, expired, or already used challenge")]
    BadChallenge,
    #[error("signature does not verify")]
    BadSignature,
    #[error("the stored public key is not a valid Ed25519 or P-256 key")]
    BadKey,
}

fn body(issuer: &IssuerId, installation: &InstallationId, credential_id: &[u8], challenge: &[u8; 32]) -> Vec<u8> {
    [&issuer.as_bytes()[..], installation.as_bytes(), credential_id, challenge].concat()
}

/// Client side: sign `issuer_id || installation_id || credential_id || challenge` (label `native-login`).
pub fn sign_login(key: &SigningKey, issuer: &IssuerId, installation: &InstallationId, credential_id: &[u8], challenge: &[u8; 32]) -> Signature {
    key.sign(V, Label::NativeLogin, &body(issuer, installation, credential_id, challenge))
}

pub fn verify_login(
    key: &VerifyingKey,
    issuer: &IssuerId,
    installation: &InstallationId,
    credential_id: &[u8],
    challenge: &[u8; 32],
    sig: &Signature,
) -> Result<(), NativeAuthError> {
    key.verify(V, Label::NativeLogin, &body(issuer, installation, credential_id, challenge), sig).map_err(|_| NativeAuthError::BadSignature)
}

/// A credential's public key, recognised by its length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativePublicKey {
    Ed25519(VerifyingKey),
    P256(p256::ecdsa::VerifyingKey),
}

impl NativePublicKey {
    pub fn from_credential_data(data: &[u8]) -> Result<Self, NativeAuthError> {
        match data.len() {
            32 => Ok(Self::Ed25519(VerifyingKey::from_bytes(&cryptiom_core::array_of::<32>(data).ok_or(NativeAuthError::BadKey)?).map_err(|_| NativeAuthError::BadKey)?)),
            65 => Ok(Self::P256(p256::ecdsa::VerifyingKey::from_sec1_bytes(data).map_err(|_| NativeAuthError::BadKey)?)),
            _ => Err(NativeAuthError::BadKey),
        }
    }

    /// Verifies a login signature of either type.
    pub fn verify_login(&self, issuer: &IssuerId, installation: &InstallationId, credential_id: &[u8], challenge: &[u8; 32], sig: &[u8; 64]) -> Result<(), NativeAuthError> {
        match self {
            Self::Ed25519(k) => verify_login(k, issuer, installation, credential_id, challenge, &Signature::from_bytes(*sig)),
            Self::P256(k) => {
                use p256::ecdsa::signature::Verifier;
                let preimage = cryptiom_wire::signing_preimage(V, Label::NativeLogin, &body(issuer, installation, credential_id, challenge));
                let sig = p256::ecdsa::Signature::from_slice(sig).map_err(|_| NativeAuthError::BadSignature)?;
                k.verify(&preimage, &sig).map_err(|_| NativeAuthError::BadSignature)
            }
        }
    }
}

/// Client side for a P-256 key: the 64-byte raw signature.
pub fn sign_login_p256(key: &p256::ecdsa::SigningKey, issuer: &IssuerId, installation: &InstallationId, credential_id: &[u8], challenge: &[u8; 32]) -> [u8; 64] {
    use p256::ecdsa::signature::Signer;
    let preimage = cryptiom_wire::signing_preimage(V, Label::NativeLogin, &body(issuer, installation, credential_id, challenge));
    let sig: p256::ecdsa::Signature = key.sign(&preimage);
    sig.to_bytes().into()
}

/// Server side: issues random challenges and consumes each at most once.
#[derive(Default)]
pub struct ChallengeIssuer {
    pending: HashMap<[u8; 32], UtcMicros>,
}

impl ChallengeIssuer {
    pub fn issue(&mut self, now: UtcMicros) -> Result<[u8; 32], NativeAuthError> {
        self.pending.retain(|_, exp| *exp > now);
        let c: [u8; 32] = random::array()?;
        self.pending.insert(c, UtcMicros::from_unix_micros(now.as_unix_micros() + CHALLENGE_TTL_MICROS));
        Ok(c)
    }

    /// Removes the challenge whether or not it is still valid, so a failed attempt cannot be retried on it.
    pub fn consume(&mut self, challenge: &[u8; 32], now: UtcMicros) -> Result<(), NativeAuthError> {
        match self.pending.remove(challenge) {
            Some(exp) if exp > now => Ok(()),
            _ => Err(NativeAuthError::BadChallenge),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: i64) -> UtcMicros {
        UtcMicros::from_unix_micros(s * 1_000_000)
    }

    #[test]
    fn login_signature_is_bound_to_realm_installation_credential_and_challenge() {
        let key = SigningKey::generate().unwrap();
        let vk = key.verifying_key();
        let (iss, inst, cred, ch) = (IssuerId::random(), InstallationId::from_installation_key(b"a"), [7u8; 16], [9u8; 32]);
        let sig = sign_login(&key, &iss, &inst, &cred, &ch);
        assert!(verify_login(&vk, &iss, &inst, &cred, &ch, &sig).is_ok());
        assert!(verify_login(&vk, &IssuerId::random(), &inst, &cred, &ch, &sig).is_err(), "another realm");
        assert!(verify_login(&vk, &iss, &InstallationId::from_installation_key(b"b"), &cred, &ch, &sig).is_err(), "another server");
        assert!(verify_login(&vk, &iss, &inst, &[8u8; 16], &ch, &sig).is_err(), "another credential");
        assert!(verify_login(&vk, &iss, &inst, &cred, &[1u8; 32], &sig).is_err(), "another challenge");
        assert!(verify_login(&SigningKey::generate().unwrap().verifying_key(), &iss, &inst, &cred, &ch, &sig).is_err());
    }

    #[test]
    fn p256_credentials_sign_and_verify_with_the_same_bindings() {
        let key = p256::ecdsa::SigningKey::from_bytes(&[11u8; 32].into()).unwrap();
        let public = NativePublicKey::from_credential_data(key.verifying_key().to_encoded_point(false).as_bytes()).unwrap();
        let (iss, inst, cred, ch) = (IssuerId::random(), InstallationId::from_installation_key(b"a"), [7u8; 16], [9u8; 32]);
        let sig = sign_login_p256(&key, &iss, &inst, &cred, &ch);
        assert!(public.verify_login(&iss, &inst, &cred, &ch, &sig).is_ok());
        assert!(public.verify_login(&IssuerId::random(), &inst, &cred, &ch, &sig).is_err(), "another realm");
        assert!(public.verify_login(&iss, &InstallationId::from_installation_key(b"b"), &cred, &ch, &sig).is_err(), "another server");
        assert!(public.verify_login(&iss, &inst, &[8u8; 16], &ch, &sig).is_err(), "another credential");
        assert!(public.verify_login(&iss, &inst, &cred, &[1u8; 32], &sig).is_err(), "another challenge");
        let mut bad = sig;
        bad[63] ^= 1;
        assert!(public.verify_login(&iss, &inst, &cred, &ch, &bad).is_err());
        // The Ed25519 path still works through the same entry point, and the two types do not cross.
        let ed = SigningKey::generate().unwrap();
        let ed_pub = NativePublicKey::from_credential_data(&ed.verifying_key().to_bytes()).unwrap();
        let ed_sig = sign_login(&ed, &iss, &inst, &cred, &ch).to_bytes();
        assert!(ed_pub.verify_login(&iss, &inst, &cred, &ch, &ed_sig).is_ok());
        assert!(ed_pub.verify_login(&iss, &inst, &cred, &ch, &sig).is_err());
        assert!(public.verify_login(&iss, &inst, &cred, &ch, &ed_sig).is_err());
        assert_eq!(NativePublicKey::from_credential_data(&[1; 33]), Err(NativeAuthError::BadKey));
        assert_eq!(NativePublicKey::from_credential_data(&[4; 65]), Err(NativeAuthError::BadKey), "not on the curve");
    }

    #[test]
    fn challenges_expire_and_are_single_use() {
        let mut s = ChallengeIssuer::default();
        let c = s.issue(at(0)).unwrap();
        assert!(s.consume(&c, at(119)).is_ok());
        assert_eq!(s.consume(&c, at(119)), Err(NativeAuthError::BadChallenge), "single use");
        let c2 = s.issue(at(0)).unwrap();
        assert_eq!(s.consume(&c2, at(120)), Err(NativeAuthError::BadChallenge), "expired");
        assert_eq!(s.consume(&[0; 32], at(0)), Err(NativeAuthError::BadChallenge), "never issued");
        assert_ne!(s.issue(at(0)).unwrap(), s.issue(at(0)).unwrap());
    }
}

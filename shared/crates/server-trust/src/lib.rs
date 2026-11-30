//! Installation identity, the exporter-bound installation proof, rotation chains, and pinning.
//!
//! RFC 0001 sections 6.1-6.3. Sans-IO: the TLS layer passes in the 32-byte exporter value and gets
//! a proof back (server) or checks one (client). The private-mode CA lives in the server-only
//! `server-pki` crate.

use cryptiom_core::{InstallationId, UtcMicros};
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_crypto_suite::{CryptoError, hash};
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, Value, cbor};
use data_encoding::BASE32_NOPAD;
use thiserror::Error;

/// TLS exporter label (RFC 8446 section 7.5) with an empty context.
pub const EXPORTER_LABEL: &str = "EXPORTER-RFC0001-installation";
pub const EXPORTER_LEN: usize = 32;
const MAX_CERT_LEN: usize = 512;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TrustError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Wire(#[from] cryptiom_wire::WireError),
    #[error("rotation chain does not lead from the pinned key")]
    BrokenChain,
    #[error("installation proof is invalid")]
    BadProof,
}

/// The long-term Ed25519 key that identifies one server installation.
pub struct InstallationKey(SigningKey);

impl InstallationKey {
    pub fn generate() -> Result<Self, CryptoError> {
        SigningKey::generate().map(Self)
    }

    pub fn from_bytes(secret: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(secret))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn public(&self) -> VerifyingKey {
        self.0.verifying_key()
    }

    /// For signing receipts and attestations with this installation's identity. Never leaves the process.
    pub fn signing_key(&self) -> &SigningKey {
        &self.0
    }

    pub fn installation_id(&self) -> InstallationId {
        installation_id(&self.public())
    }

    /// `HELLO.installation_proof`: a signature over the TLS exporter value, which binds this server's
    /// identity to this exact TLS session. A MITM holding a valid certificate cannot produce it.
    pub fn prove(&self, exporter: &[u8; EXPORTER_LEN]) -> Signature {
        self.0.sign(V, Label::InstallationProof, exporter)
    }

    /// Statement naming `new_key` as this installation's next key, signed by this (old) key.
    pub fn certify_successor(&self, new_key: &VerifyingKey, at: UtcMicros) -> InstallationCert {
        let mut cert = InstallationCert {
            old_id: self.installation_id(),
            new_key: new_key.to_bytes(),
            issued_at: at,
            sig: [0; 64],
            ext: vec![],
        };
        let sig = self.0.sign(V, Label::InstallationCert, &cert.signing_body());
        cert.sig = sig.to_bytes();
        cert
    }
}

pub fn installation_id(key: &VerifyingKey) -> InstallationId {
    InstallationId::from_installation_key(&key.to_bytes())
}

/// Client side: check `HELLO.installation_proof` against the pinned key before sending any credential.
pub fn verify_proof(pinned: &VerifyingKey, exporter: &[u8; EXPORTER_LEN], proof: &Signature) -> Result<(), TrustError> {
    pinned.verify(V, Label::InstallationProof, exporter, proof).map_err(|_| TrustError::BadProof)
}

/// `installation-cert`: a key rotation statement signed by the old key (RFC 0001 section 6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallationCert {
    pub old_id: InstallationId,
    pub new_key: [u8; 32],
    pub issued_at: UtcMicros,
    pub sig: [u8; 64],
    ext: Vec<(Value, Value)>,
}

impl InstallationCert {
    const KEYS: &'static [u64] = &[0, 1, 2, 3, 4];

    fn unsigned(&self) -> Obj {
        Obj::new().put(0, 1u64).put(1, self.old_id.as_bytes()).put(2, self.new_key).put_int(3, self.issued_at.as_unix_micros()).ext(&self.ext)
    }

    fn signing_body(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().build())
    }

    pub fn to_value(&self) -> Value {
        self.unsigned().put(4, self.sig).build()
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&self.to_value())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, TrustError> {
        let v = cbor::decode(bytes, cbor::Limits::new(MAX_CERT_LEN)).map_err(cryptiom_wire::WireError::from)?;
        let r = Reader::new(&v, Self::KEYS)?;
        if r.u64(0)? != 1 {
            return Err(cryptiom_wire::WireError::Schema("unsupported installation-cert version").into());
        }
        Ok(Self {
            old_id: InstallationId::from_bytes(r.bytes_n(1)?),
            new_key: r.bytes_n(2)?,
            issued_at: UtcMicros::from_unix_micros(r.i64(3)?),
            sig: r.bytes_n(4)?,
            ext: r.ext(Self::KEYS),
        })
    }

    pub fn verify(&self, old_key: &VerifyingKey) -> Result<(), TrustError> {
        if installation_id(old_key) != self.old_id {
            return Err(TrustError::BrokenChain);
        }
        old_key.verify(V, Label::InstallationCert, &self.signing_body(), &Signature::from_bytes(self.sig))?;
        Ok(())
    }
}

/// Follows a rotation chain from the pinned key to the key the server now presents.
pub fn follow_chain(pinned: &VerifyingKey, chain: &[InstallationCert]) -> Result<VerifyingKey, TrustError> {
    let mut current = *pinned;
    for cert in chain {
        cert.verify(&current)?;
        current = VerifyingKey::from_bytes(&cert.new_key)?;
    }
    Ok(current)
}

#[derive(Debug, PartialEq, Eq)]
pub enum PinDecision {
    /// The presented key is the pinned key.
    Trusted,
    /// Valid rotation chain to a new key. Connect, update the pin, and notify the user.
    Rotated(VerifyingKey),
    /// Unknown key with no valid chain. Block with a full-screen warning (RFC 0001 section 6.2).
    Blocked,
}

/// Decides whether to trust `presented` given what is pinned. There is no "continue anyway".
pub fn evaluate_pin(pinned: &VerifyingKey, presented: &VerifyingKey, chain: &[InstallationCert]) -> PinDecision {
    if presented == pinned {
        return PinDecision::Trusted;
    }
    match follow_chain(pinned, chain) {
        Ok(end) if end == *presented => PinDecision::Rotated(end),
        _ => PinDecision::Blocked,
    }
}

/// Manual-verification fingerprint: 8 groups of 4 base32 characters (RFC 0001 section 6.2).
///
/// 8x4 characters is 160 bits, more than the 128-bit `installation_id`, so this is derived from the
/// first 20 bytes of SHA-256(key); its leading 128 bits are the installation id.
pub fn fingerprint(key: &VerifyingKey) -> String {
    let digest = hash::sha256(&key.to_bytes());
    let text = BASE32_NOPAD.encode(&digest[..20]);
    text.chars().collect::<Vec<_>>().chunks(4).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join("-")
}

/// Compares a user-typed fingerprint, ignoring case, spaces, and hyphens.
pub fn fingerprint_matches(key: &VerifyingKey, typed: &str) -> bool {
    let norm = |s: &str| s.chars().filter(|c| !matches!(c, '-' | ' ')).flat_map(char::to_uppercase).collect::<String>();
    cryptiom_crypto_suite::kdf::ct_eq(norm(&fingerprint(key)).as_bytes(), norm(typed).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(n: i64) -> UtcMicros {
        UtcMicros::from_unix_micros(n)
    }

    #[test]
    fn proof_is_bound_to_key_and_exporter() {
        let k = InstallationKey::generate().unwrap();
        let exp = [7u8; 32];
        let proof = k.prove(&exp);
        assert!(verify_proof(&k.public(), &exp, &proof).is_ok());
        assert_eq!(verify_proof(&k.public(), &[8u8; 32], &proof), Err(TrustError::BadProof), "other TLS session");
        let other = InstallationKey::generate().unwrap();
        assert_eq!(verify_proof(&other.public(), &exp, &proof), Err(TrustError::BadProof), "other server");
    }

    #[test]
    fn rotation_chain_is_followed_and_notified() {
        let a = InstallationKey::generate().unwrap();
        let b = InstallationKey::generate().unwrap();
        let c = InstallationKey::generate().unwrap();
        let ab = a.certify_successor(&b.public(), at(1));
        let bc = b.certify_successor(&c.public(), at(2));
        let ab = InstallationCert::decode(&ab.encode()).unwrap();
        assert_eq!(follow_chain(&a.public(), &[ab.clone(), bc.clone()]).unwrap(), c.public());
        assert_eq!(evaluate_pin(&a.public(), &a.public(), &[]), PinDecision::Trusted);
        assert_eq!(evaluate_pin(&a.public(), &c.public(), &[ab.clone(), bc]), PinDecision::Rotated(c.public()));
        assert_eq!(evaluate_pin(&a.public(), &b.public(), &[ab]), PinDecision::Rotated(b.public()));
    }

    #[test]
    fn unknown_or_forged_keys_are_blocked() {
        let a = InstallationKey::generate().unwrap();
        let b = InstallationKey::generate().unwrap();
        let evil = InstallationKey::generate().unwrap();
        assert_eq!(evaluate_pin(&a.public(), &evil.public(), &[]), PinDecision::Blocked);
        // A chain signed by the attacker's own key does not start at the pinned key.
        let forged = evil.certify_successor(&evil.public(), at(1));
        assert_eq!(evaluate_pin(&a.public(), &evil.public(), &[forged]), PinDecision::Blocked);
        // A real chain to a different key than the one presented.
        let ab = a.certify_successor(&b.public(), at(1));
        assert_eq!(evaluate_pin(&a.public(), &evil.public(), std::slice::from_ref(&ab)), PinDecision::Blocked);
        // Tampered successor key.
        let mut bad = ab;
        bad.new_key = evil.public().to_bytes();
        assert_eq!(evaluate_pin(&a.public(), &evil.public(), &[bad]), PinDecision::Blocked);
    }

    #[test]
    fn fingerprint_format_and_matching() {
        let k = InstallationKey::generate().unwrap().public();
        let f = fingerprint(&k);
        assert_eq!(f.len(), 8 * 4 + 7);
        assert_eq!(f.split('-').count(), 8);
        assert!(fingerprint_matches(&k, &f));
        assert!(fingerprint_matches(&k, &f.to_lowercase().replace('-', " ")));
        assert!(!fingerprint_matches(&k, "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA"));
        // The installation id is the first 128 bits of the same digest.
        assert_eq!(installation_id(&k).as_bytes()[..], hash::sha256(&k.to_bytes())[..16]);
    }
}

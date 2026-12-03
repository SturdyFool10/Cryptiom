//! WebAuthn relying-party logic for the Identity Server (RFC 0001 section 8.1).
//!
//! One verifier serves two kinds of client:
//!
//! * **Browsers** (and anything speaking the web API): `origin` is the relying party's own
//!   `https://` origin.
//! * **Native apps** using the platform's passkey API (Android Credential Manager, Apple's
//!   AuthenticationServices, Windows Hello): the authenticator still produces a WebAuthn assertion for
//!   the same `rpId`, and the client data's `origin` is the app's identity, e.g.
//!   `android:apk-key-hash:<base64url of the signing certificate hash>`. List every origin you accept in
//!   [`RelyingParty::origins`]; anything else is refused.
//!
//! Installations without a domain, and devices whose hardware key is not exposed as a passkey, use the
//! native challenge credentials in `cryptiom-auth-native` instead; both end in the same session.
//!
//! Deliberately not here: attestation. A relying party that trusts an authenticator vendor's certificate
//! chain learns and gates on the user's hardware. The statement is ignored, and `none` is requested.
//! Passkeys are accepted for what they prove (control of a key, optionally user verification), nothing more.
//! This is a verifier written against the WebAuthn level 2 rules, not a wrapper around `webauthn-rs`
//! (which needs OpenSSL and an origin-bound state machine this server does not use).

pub mod cbor;
pub mod testing;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use cryptiom_crypto_suite::hash::sha256;
use thiserror::Error;

use cbor::Cbor;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PasskeyError {
    #[error("malformed WebAuthn data")]
    Malformed,
    #[error("wrong ceremony type")]
    WrongType,
    #[error("the challenge does not match")]
    WrongChallenge,
    #[error("origin is not accepted")]
    WrongOrigin,
    #[error("cross-origin requests are not accepted")]
    CrossOrigin,
    #[error("relying party id hash does not match")]
    WrongRelyingParty,
    #[error("user presence was not asserted")]
    NotPresent,
    #[error("no credential data in the attestation")]
    NoCredentialData,
    #[error("unsupported key type or algorithm")]
    UnsupportedKey,
    #[error("signature does not verify")]
    BadSignature,
    #[error("the signature counter did not increase: the credential may have been cloned")]
    CounterRegression,
    #[error("stored credential is corrupt")]
    BadStored,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelyingParty {
    /// The registrable domain the credential is scoped to.
    pub rp_id: String,
    /// Every accepted `clientDataJSON.origin`, browser and native alike.
    pub origins: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    /// ES256: SEC1 uncompressed point.
    Es256([u8; 65]),
    /// EdDSA over Ed25519.
    EdDsa([u8; 32]),
}

/// What the server keeps in `Credential::data`: the key and the last signature counter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPasskey {
    pub key: PublicKey,
    pub sign_count: u32,
}

impl StoredPasskey {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = match &self.key {
            PublicKey::Es256(k) => [&[1u8][..], k].concat(),
            PublicKey::EdDsa(k) => [&[2u8][..], k].concat(),
        };
        out.extend_from_slice(&self.sign_count.to_be_bytes());
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, PasskeyError> {
        let (alg, rest) = b.split_first().ok_or(PasskeyError::BadStored)?;
        let (key, count) = match alg {
            1 => {
                let (k, count) = rest.split_first_chunk::<65>().ok_or(PasskeyError::BadStored)?;
                (PublicKey::Es256(*k), count)
            }
            2 => {
                let (k, count) = rest.split_first_chunk::<32>().ok_or(PasskeyError::BadStored)?;
                (PublicKey::EdDsa(*k), count)
            }
            _ => return Err(PasskeyError::BadStored),
        };
        let count: [u8; 4] = count.try_into().map_err(|_| PasskeyError::BadStored)?;
        Ok(Self { key, sign_count: u32::from_be_bytes(count) })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Registered {
    pub credential_id: Vec<u8>,
    pub passkey: StoredPasskey,
    pub user_verified: bool,
    /// The credential syncs across the user's devices (BE flag): worth telling the user it is not device-bound.
    pub backup_eligible: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Assertion {
    pub new_sign_count: u32,
    pub user_verified: bool,
}

use cryptiom_constants::backend::auth_passkey::UP;
use cryptiom_constants::backend::auth_passkey::UV;
use cryptiom_constants::backend::auth_passkey::BE;
use cryptiom_constants::backend::auth_passkey::AT;

struct ClientData;

impl ClientData {
    fn check(rp: &RelyingParty, ceremony: &str, challenge: &[u8], json: &[u8]) -> Result<(), PasskeyError> {
        let v: serde_json::Value = serde_json::from_slice(json).map_err(|_| PasskeyError::Malformed)?;
        if v.get("type").and_then(|t| t.as_str()) != Some(ceremony) {
            return Err(PasskeyError::WrongType);
        }
        let got = v.get("challenge").and_then(|c| c.as_str()).and_then(|c| B64.decode(c).ok()).ok_or(PasskeyError::Malformed)?;
        if got != challenge {
            return Err(PasskeyError::WrongChallenge);
        }
        let origin = v.get("origin").and_then(|o| o.as_str()).ok_or(PasskeyError::Malformed)?;
        // A client that writes its origin as a URL ends it with "/" (`https://chat.example/`); a browser does not. Both mean
        // the same origin, and nothing else about the origin is loosened.
        let origin = origin.strip_suffix('/').unwrap_or(origin);
        if !rp.origins.iter().any(|o| o == origin) {
            return Err(PasskeyError::WrongOrigin);
        }
        if v.get("crossOrigin").and_then(|c| c.as_bool()) == Some(true) {
            return Err(PasskeyError::CrossOrigin);
        }
        Ok(())
    }
}

/// Splits authenticator data into (flags, counter, rest) after checking the RP id hash and user presence.
fn auth_data<'a>(rp: &RelyingParty, ad: &'a [u8]) -> Result<(u8, u32, &'a [u8]), PasskeyError> {
    let (rp_hash, rest) = ad.split_first_chunk::<32>().ok_or(PasskeyError::Malformed)?;
    let (flags, rest) = rest.split_first().ok_or(PasskeyError::Malformed)?;
    let (counter, rest) = rest.split_first_chunk::<4>().ok_or(PasskeyError::Malformed)?;
    if *rp_hash != sha256(rp.rp_id.as_bytes()) {
        return Err(PasskeyError::WrongRelyingParty);
    }
    if flags & UP == 0 {
        return Err(PasskeyError::NotPresent);
    }
    Ok((*flags, u32::from_be_bytes(*counter), rest))
}

fn cose_key(k: &Cbor) -> Result<PublicKey, PasskeyError> {
    let int = |key| k.get_int(key).and_then(Cbor::as_int);
    let bytes = |key| k.get_int(key).and_then(Cbor::as_bytes);
    match (int(1), int(3), int(-1)) {
        // EC2, ES256, P-256
        (Some(2), Some(-7), Some(1)) => {
            let (x, y) = (bytes(-2).ok_or(PasskeyError::Malformed)?, bytes(-3).ok_or(PasskeyError::Malformed)?);
            if x.len() != 32 || y.len() != 32 {
                return Err(PasskeyError::Malformed);
            }
            let mut p = [0u8; 65];
            p[0] = 4;
            p[1..33].copy_from_slice(x);
            p[33..].copy_from_slice(y);
            p256::ecdsa::VerifyingKey::from_sec1_bytes(&p).map_err(|_| PasskeyError::UnsupportedKey)?;
            Ok(PublicKey::Es256(p))
        }
        // OKP, EdDSA, Ed25519
        (Some(1), Some(-8), Some(6)) => {
            let x: [u8; 32] = bytes(-2).and_then(|x| x.try_into().ok()).ok_or(PasskeyError::Malformed)?;
            ed25519_dalek::VerifyingKey::from_bytes(&x).map_err(|_| PasskeyError::UnsupportedKey)?;
            Ok(PublicKey::EdDsa(x))
        }
        _ => Err(PasskeyError::UnsupportedKey),
    }
}

/// Verifies a registration ceremony (`navigator.credentials.create` or its native equivalent).
pub fn verify_registration(rp: &RelyingParty, challenge: &[u8], client_data_json: &[u8], attestation_object: &[u8]) -> Result<Registered, PasskeyError> {
    ClientData::check(rp, "webauthn.create", challenge, client_data_json)?;
    let (obj, used) = cbor::parse(attestation_object).map_err(|_| PasskeyError::Malformed)?;
    if used != attestation_object.len() {
        return Err(PasskeyError::Malformed);
    }
    let ad = obj.get_text("authData").and_then(Cbor::as_bytes).ok_or(PasskeyError::Malformed)?;
    let (flags, sign_count, rest) = auth_data(rp, ad)?;
    if flags & AT == 0 {
        return Err(PasskeyError::NoCredentialData);
    }
    // aaguid (16) | credential id length (2) | credential id | COSE key
    let after_aaguid = rest.get(16..).ok_or(PasskeyError::Malformed)?;
    let (len_bytes, after_len) = after_aaguid.split_first_chunk::<2>().ok_or(PasskeyError::Malformed)?;
    let id_len = usize::from(u16::from_be_bytes(*len_bytes));
    if id_len == 0 || id_len > 1023 {
        return Err(PasskeyError::Malformed);
    }
    let (credential_id, cose) = after_len.split_at_checked(id_len).ok_or(PasskeyError::Malformed)?;
    let credential_id = credential_id.to_vec();
    let (key, _) = cbor::parse(cose).map_err(|_| PasskeyError::Malformed)?;
    Ok(Registered { credential_id, passkey: StoredPasskey { key: cose_key(&key)?, sign_count }, user_verified: flags & UV != 0, backup_eligible: flags & BE != 0 })
}

/// Verifies an authentication ceremony (`navigator.credentials.get` or its native equivalent) against a stored passkey.
pub fn verify_assertion(rp: &RelyingParty, challenge: &[u8], stored: &StoredPasskey, client_data_json: &[u8], authenticator_data: &[u8], signature: &[u8]) -> Result<Assertion, PasskeyError> {
    ClientData::check(rp, "webauthn.get", challenge, client_data_json)?;
    let (flags, count, _) = auth_data(rp, authenticator_data)?;
    let signed = [authenticator_data, &sha256(client_data_json)].concat();
    match &stored.key {
        PublicKey::Es256(k) => {
            use p256::ecdsa::signature::Verifier;
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(k).map_err(|_| PasskeyError::BadStored)?;
            let sig = p256::ecdsa::Signature::from_der(signature).map_err(|_| PasskeyError::BadSignature)?;
            key.verify(&signed, &sig).map_err(|_| PasskeyError::BadSignature)?;
        }
        PublicKey::EdDsa(k) => {
            let key = ed25519_dalek::VerifyingKey::from_bytes(k).map_err(|_| PasskeyError::BadStored)?;
            let sig = ed25519_dalek::Signature::from_slice(signature).map_err(|_| PasskeyError::BadSignature)?;
            key.verify_strict(&signed, &sig).map_err(|_| PasskeyError::BadSignature)?;
        }
    }
    // Counters that stay at zero are legal (many platform authenticators do not count); anything else must climb.
    if (count != 0 || stored.sign_count != 0) && count <= stored.sign_count {
        return Err(PasskeyError::CounterRegression);
    }
    Ok(Assertion { new_sign_count: count, user_verified: flags & UV != 0 })
}

#[cfg(test)]
mod tests;

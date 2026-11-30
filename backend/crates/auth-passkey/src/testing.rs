//! A software ES256 authenticator, for tests of anything that talks to a relying party (the server's
//! own tests and clients' tests). It produces exactly what a platform or roaming authenticator would.

// Test-support code: a failed check here is reported by panicking, which is how a test fails. It is only ever called
// from tests, never from a running server or app.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use cryptiom_crypto_suite::hash::sha256;
use p256::ecdsa::signature::Signer;

fn head(major: u8, n: u64) -> Vec<u8> {
    match n {
        0..=23 => vec![major << 5 | n as u8],
        24..=255 => vec![major << 5 | 24, n as u8],
        _ => [vec![major << 5 | 25], (n as u16).to_be_bytes().to_vec()].concat(),
    }
}

fn int(n: i64) -> Vec<u8> {
    if n >= 0 { head(0, n as u64) } else { head(1, (-1 - n) as u64) }
}

fn bytes(b: &[u8]) -> Vec<u8> {
    [head(2, b.len() as u64), b.to_vec()].concat()
}

fn text(t: &str) -> Vec<u8> {
    [head(3, t.len() as u64), t.as_bytes().to_vec()].concat()
}

fn map(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    pairs.iter().fold(head(5, pairs.len() as u64), |mut out, (k, v)| {
        out.extend_from_slice(k);
        out.extend_from_slice(v);
        out
    })
}

pub struct Authenticator {
    key: p256::ecdsa::SigningKey,
    pub credential_id: Vec<u8>,
}

/// `(clientDataJSON, authenticatorData, DER signature)`.
pub type AssertionParts = (Vec<u8>, Vec<u8>, Vec<u8>);

impl Authenticator {
    pub fn new(seed: u8) -> Self {
        Self { key: p256::ecdsa::SigningKey::from_bytes(&[seed.max(1); 32].into()).expect("valid scalar"), credential_id: vec![seed; 32] }
    }

    fn client_data(ceremony: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
        format!(r#"{{"type":"{ceremony}","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#, B64.encode(challenge)).into_bytes()
    }

    fn auth_data(&self, rp_id: &str, flags: u8, count: u32, attested: bool) -> Vec<u8> {
        let mut ad = [sha256(rp_id.as_bytes()).to_vec(), vec![flags], count.to_be_bytes().to_vec()].concat();
        if attested {
            let p = self.key.verifying_key().to_encoded_point(false);
            let cose = map(&[(int(1), int(2)), (int(3), int(-7)), (int(-1), int(1)), (int(-2), bytes(p.x().expect("x"))), (int(-3), bytes(p.y().expect("y")))]);
            ad.extend_from_slice(&[0u8; 16]);
            ad.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
            ad.extend_from_slice(&self.credential_id);
            ad.extend_from_slice(&cose);
        }
        ad
    }

    /// `(clientDataJSON, attestationObject)` with `fmt: none`. Flags: UP 0x01, UV 0x04 (AT is added).
    pub fn register(&self, rp_id: &str, origin: &str, challenge: &[u8], flags: u8, count: u32) -> (Vec<u8>, Vec<u8>) {
        let ad = self.auth_data(rp_id, flags | 0x40, count, true);
        (Self::client_data("webauthn.create", challenge, origin), map(&[(text("fmt"), text("none")), (text("attStmt"), map(&[])), (text("authData"), bytes(&ad))]))
    }

    pub fn assert(&self, rp_id: &str, origin: &str, challenge: &[u8], flags: u8, count: u32) -> AssertionParts {
        let cd = Self::client_data("webauthn.get", challenge, origin);
        let ad = self.auth_data(rp_id, flags, count, false);
        let sig: p256::ecdsa::Signature = self.key.sign(&[ad.as_slice(), &sha256(&cd)].concat());
        (cd, ad, sig.to_der().as_bytes().to_vec())
    }
}

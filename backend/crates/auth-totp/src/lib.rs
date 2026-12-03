//! TOTP second factor (RFC 6238), optional.
//!
//! Never a sole factor (RFC 0001 section 8.1): it only raises a session to assurance level A2.
//! HOTP (RFC 4226) is the underlying counter algorithm. SHA-1 is the algorithm authenticator apps
//! assume; SHA-256 and SHA-512 are supported for apps that honor them.

use std::collections::HashMap;

use cryptiom_core::AccountRef;
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use thiserror::Error;

pub use cryptiom_constants::backend::auth_totp::DEFAULT_STEP_SECS;
pub use cryptiom_constants::backend::auth_totp::DEFAULT_DIGITS;
pub use cryptiom_constants::backend::auth_totp::DEFAULT_WINDOW;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TotpError {
    #[error("code is wrong or already used")]
    Rejected,
    #[error("secret is not valid base32")]
    BadSecret,
    #[error("a code cannot be computed: {0}")]
    Compute(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

fn hmac_with<M: Mac + KeyInit>(key: &[u8], msg: &[u8]) -> Result<Vec<u8>, TotpError> {
    let mut m = <M as KeyInit>::new_from_slice(key).map_err(|_| TotpError::Compute("the HMAC implementation refused the secret's length"))?;
    m.update(msg);
    Ok(m.finalize().into_bytes().to_vec())
}

/// HOTP (RFC 4226) with dynamic truncation. `digits` is 1 to 9.
pub fn hotp(secret: &[u8], counter: u64, digits: u32, alg: Algorithm) -> Result<u32, TotpError> {
    let msg = counter.to_be_bytes();
    let mac = match alg {
        Algorithm::Sha1 => hmac_with::<Hmac<Sha1>>(secret, &msg)?,
        Algorithm::Sha256 => hmac_with::<Hmac<Sha256>>(secret, &msg)?,
        Algorithm::Sha512 => hmac_with::<Hmac<Sha512>>(secret, &msg)?,
    };
    let modulus = (1..=9).contains(&digits).then(|| 10u32.pow(digits)).ok_or(TotpError::Compute("a code has 1 to 9 digits"))?;
    let off = mac.last().map(|b| usize::from(b & 0x0f)).ok_or(TotpError::Compute("the MAC is empty"))?;
    let window: [u8; 4] = mac.get(off..off + 4).and_then(cryptiom_core::array_of).ok_or(TotpError::Compute("the MAC is too short for dynamic truncation"))?;
    let bin = u32::from_be_bytes(window) & 0x7fff_ffff;
    Ok(bin % modulus)
}

pub fn totp(secret: &[u8], unix_secs: u64, step: u64, digits: u32, alg: Algorithm) -> Result<u32, TotpError> {
    hotp(secret, unix_secs / step.max(1), digits, alg)
}

/// `otpauth://` provisioning URI for authenticator apps. `issuer` and `label` are percent-encoded.
pub fn provisioning_uri(secret: &[u8], issuer: &str, label: &str, alg: Algorithm, digits: u32) -> String {
    fn enc(s: &str) -> String {
        s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
    }
    let a = match alg {
        Algorithm::Sha1 => "SHA1",
        Algorithm::Sha256 => "SHA256",
        Algorithm::Sha512 => "SHA512",
    };
    format!("otpauth://totp/{}:{}?secret={}&issuer={}&algorithm={a}&digits={digits}&period={DEFAULT_STEP_SECS}", enc(issuer), enc(label), BASE32_NOPAD.encode(secret), enc(issuer))
}

pub fn decode_secret(base32: &str) -> Result<Vec<u8>, TotpError> {
    BASE32_NOPAD.decode(base32.trim().replace(' ', "").to_uppercase().as_bytes()).map_err(|_| TotpError::BadSecret)
}

/// Verifies codes and refuses to accept the same time step twice (replay protection).
#[derive(Default)]
pub struct TotpVerifier {
    last_used_step: HashMap<AccountRef, u64>,
}

impl TotpVerifier {
    pub fn verify(&mut self, account: &AccountRef, secret: &[u8], code: u32, unix_secs: u64, alg: Algorithm) -> Result<(), TotpError> {
        let now_step = unix_secs / DEFAULT_STEP_SECS;
        let floor = self.last_used_step.get(account).map_or(0, |s| s.saturating_add(1));
        // Check every step in the window without early exit, so timing does not reveal which matched.
        let mut matched = None;
        for step in now_step.saturating_sub(DEFAULT_WINDOW)..=now_step.saturating_add(DEFAULT_WINDOW) {
            let ok = hotp(secret, step, DEFAULT_DIGITS, alg)? == code && step >= floor;
            if ok && matched.is_none() {
                matched = Some(step);
            }
        }
        match matched {
            Some(step) => {
                self.last_used_step.insert(*account, step);
                Ok(())
            }
            None => Err(TotpError::Rejected),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_core::{IssuerId, SubjectId};

    /// RFC 4226 appendix D (secret "12345678901234567890", 6 digits).
    #[test]
    fn rfc4226_hotp_vectors() {
        let want = [755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(hotp(b"12345678901234567890", i as u64, 6, Algorithm::Sha1).unwrap(), *w, "counter {i}");
        }
    }

    /// RFC 6238 appendix B (8 digits): SHA-1, SHA-256, SHA-512 with their own seeds.
    #[test]
    fn rfc6238_totp_vectors() {
        let k1 = b"12345678901234567890";
        let k256 = b"12345678901234567890123456789012";
        let k512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        for (time, s1, s256, s512) in [
            (59u64, 94287082, 46119246, 90693936),
            (1111111109, 7081804, 68084774, 25091201),
            (1111111111, 14050471, 67062674, 99943326),
            (1234567890, 89005924, 91819424, 93441116),
            (2000000000, 69279037, 90698825, 38618901),
        ] {
            assert_eq!(totp(k1, time, 30, 8, Algorithm::Sha1).unwrap(), s1, "sha1 @{time}");
            assert_eq!(totp(k256, time, 30, 8, Algorithm::Sha256).unwrap(), s256, "sha256 @{time}");
            assert_eq!(totp(k512, time, 30, 8, Algorithm::Sha512).unwrap(), s512, "sha512 @{time}");
        }
    }

    #[test]
    fn verifier_allows_drift_and_blocks_replay() {
        let secret = b"12345678901234567890";
        let a = AccountRef::new(IssuerId::random(), SubjectId::random());
        let mut v = TotpVerifier::default();
        let now = 1_700_000_000u64;
        let code = |t| hotp(secret, t / 30, 6, Algorithm::Sha1).unwrap();
        assert!(v.verify(&a, secret, code(now), now, Algorithm::Sha1).is_ok());
        assert_eq!(v.verify(&a, secret, code(now), now, Algorithm::Sha1), Err(TotpError::Rejected), "the same code cannot be replayed");
        assert_eq!(v.verify(&a, secret, code(now - 30), now, Algorithm::Sha1), Err(TotpError::Rejected), "an older step than the last accepted is refused");
        assert!(v.verify(&a, secret, code(now + 30), now, Algorithm::Sha1).is_ok(), "next step is within drift tolerance");
        assert_eq!(v.verify(&a, secret, code(now + 120), now, Algorithm::Sha1), Err(TotpError::Rejected), "too far ahead");
        assert!(v.verify(&a, secret, 0, now, Algorithm::Sha1).is_err());
        let other = AccountRef::new(IssuerId::random(), SubjectId::random());
        assert!(v.verify(&other, secret, code(now), now, Algorithm::Sha1).is_ok(), "replay state is per account");
    }

    #[test]
    fn provisioning_uri_and_secret_parsing() {
        let uri = provisioning_uri(b"12345678901234567890", "Cryptiom Home", "me@here", Algorithm::Sha1, 6);
        assert_eq!(uri, "otpauth://totp/Cryptiom%20Home:me%40here?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Cryptiom%20Home&algorithm=SHA1&digits=6&period=30");
        assert_eq!(decode_secret("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap(), b"12345678901234567890");
        assert_eq!(decode_secret("1!"), Err(TotpError::BadSecret));
    }
}

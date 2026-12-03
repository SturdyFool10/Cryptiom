//! Recovery kits, code verifiers, and the Account Secret Bundle.
//!
//! RFC 0001 section 7.6. Recovery codes are the only way back into an account that has lost every
//! device. No administrator can reset an account, and the server never sees a code: it stores a
//! lookup tag, a hash of a derived auth value, and the recovery key wrapped under a derived key.

use cryptiom_crypto_suite::aead::{self, AeadKey, NONCE_LEN};
use cryptiom_crypto_suite::{CryptoError, hash, kdf, random};
use cryptiom_wire::{Obj, Reader, cbor};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use cryptiom_constants::shared::auth_recovery::CODES_PER_KIT;
use cryptiom_constants::shared::auth_recovery::CODE_BYTES;
use cryptiom_constants::shared::auth_recovery::CODE_CHARS;
use cryptiom_constants::shared::auth_recovery::HKDF_SALT;
use cryptiom_constants::shared::auth_recovery::ALPHABET;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RecoveryError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("not a valid recovery code")]
    BadCode,
    #[error("malformed account secret bundle")]
    BadBundle,
}

// ---- codes ---------------------------------------------------------------------------------

/// One recovery code: 128 random bits, shown as 26 Crockford base32 characters in groups of 5.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryCode([u8; CODE_BYTES]);

impl RecoveryCode {
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self(random::array()?))
    }

    pub fn from_bytes(b: [u8; CODE_BYTES]) -> Self {
        Self(b)
    }

    /// `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X`
    pub fn display(&self) -> Zeroizing<String> {
        let mut bits = Vec::with_capacity(CODE_CHARS * 5);
        for byte in self.0 {
            (0..8).rev().for_each(|i| bits.push((byte >> i) & 1));
        }
        bits.resize(CODE_CHARS * 5, 0); // 128 bits + 2 zero bits
        let chars: String = bits
            .chunks(5)
            .map(|c| char::from(ALPHABET.get(c.iter().fold(0usize, |acc, &b| (acc << 1) | usize::from(b))).copied().unwrap_or(b'0')))
            .collect();
        let grouped = chars.chars().collect::<Vec<_>>().chunks(5).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join("-");
        Zeroizing::new(grouped)
    }

    /// Parses user input: case-insensitive, ignores spaces and hyphens, and applies Crockford's
    /// forgiving substitutions (I and L read as 1, O as 0).
    pub fn parse(input: &str) -> Result<Self, RecoveryError> {
        let mut bits = Vec::with_capacity(CODE_CHARS * 5);
        let mut count = 0;
        for ch in input.chars().filter(|c| !matches!(c, '-' | ' ')) {
            let c = match ch.to_ascii_uppercase() {
                'I' | 'L' => '1',
                'O' => '0',
                c => c,
            };
            let v = ALPHABET.iter().position(|&a| a as char == c).ok_or(RecoveryError::BadCode)?;
            (0..5).rev().for_each(|i| bits.push(((v >> i) & 1) as u8));
            count += 1;
        }
        if count != CODE_CHARS || bits.get(CODE_BYTES * 8..).is_none_or(|rest| rest.iter().any(|&b| b != 0)) {
            return Err(RecoveryError::BadCode);
        }
        let mut out = [0u8; CODE_BYTES];
        for (byte, eight) in out.iter_mut().zip(bits.chunks_exact(8)) {
            *byte = eight.iter().fold(0, |acc, &b| (acc << 1) | b);
        }
        Ok(Self(out))
    }

    /// `lookup`, `auth`, and `wrap` are independent HKDF outputs of the code.
    pub fn derive(&self) -> Result<Derived, CryptoError> {
        let lookup: [u8; 16] = kdf::derive(HKDF_SALT, &self.0, b"lookup")?;
        Ok(Derived {
            lookup,
            auth: Zeroizing::new(kdf::derive(HKDF_SALT, &self.0, b"auth")?),
            wrap: AeadKey::from_bytes(kdf::derive(HKDF_SALT, &self.0, b"wrap")?),
        })
    }
}

impl std::fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryCode(..)")
    }
}

pub struct Derived {
    pub lookup: [u8; 16],
    pub auth: Zeroizing<[u8; 32]>,
    pub wrap: AeadKey,
}

// ---- kit and server-side verifiers ---------------------------------------------------------

/// The recovery key and the codes that unlock it. Shown to the user once, at enrollment.
pub struct RecoveryKit {
    pub recovery_key: Zeroizing<[u8; 32]>,
    pub codes: Vec<RecoveryCode>,
}

/// What the Identity Server stores per code. It cannot derive the code or the recovery key from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verifier {
    pub lookup: [u8; 16],
    pub auth_hash: [u8; 32],
    /// `nonce || AEAD(wrap, RK)`.
    pub wrapped_rk: Vec<u8>,
}

impl RecoveryKit {
    pub fn generate() -> Result<Self, CryptoError> {
        let codes = (0..CODES_PER_KIT).map(|_| RecoveryCode::generate()).collect::<Result<Vec<_>, _>>()?;
        Ok(Self { recovery_key: Zeroizing::new(random::array()?), codes })
    }

    /// One verifier per code, to upload to the server.
    pub fn verifiers(&self) -> Result<Vec<Verifier>, CryptoError> {
        self.codes.iter().map(|c| verifier_for(c, &self.recovery_key)).collect()
    }
}

fn verifier_for(code: &RecoveryCode, rk: &[u8; 32]) -> Result<Verifier, CryptoError> {
    let d = code.derive()?;
    let nonce: [u8; NONCE_LEN] = random::array()?;
    let mut wrapped = nonce.to_vec();
    wrapped.extend(aead::seal(&d.wrap, &nonce, b"RFC0001 recovery rk", rk)?);
    Ok(Verifier { lookup: d.lookup, auth_hash: hash::sha256(&*d.auth), wrapped_rk: wrapped })
}

impl Verifier {
    /// Server side: does the presented auth value match this verifier? Constant time.
    pub fn check_auth(&self, presented_auth: &[u8; 32]) -> bool {
        kdf::ct_eq(&hash::sha256(presented_auth), &self.auth_hash)
    }
}

/// Client side, after the server returns the wrapped key for a valid lookup + auth.
pub fn unwrap_recovery_key(code: &RecoveryCode, wrapped_rk: &[u8]) -> Result<Zeroizing<[u8; 32]>, RecoveryError> {
    let Some((nonce, ct)) = wrapped_rk.split_first_chunk::<NONCE_LEN>() else {
        return Err(RecoveryError::BadBundle);
    };
    let d = code.derive()?;
    let rk = aead::open(&d.wrap, nonce, b"RFC0001 recovery rk", ct)?;
    Ok(Zeroizing::new(rk.try_into().map_err(|_| RecoveryError::BadBundle)?))
}

// ---- Account Secret Bundle -----------------------------------------------------------------

/// Everything a new device needs from an old one: stored on the server only as `AEAD(RK, ASB)`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct AccountSecretBundle {
    pub ark_secret: [u8; 32],
    pub vault_key: [u8; 32],
    pub backup_key: [u8; 32],
}

impl AccountSecretBundle {
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Obj::new().put(0, 1u64).put(1, self.ark_secret).put(2, self.vault_key).put(3, self.backup_key).build();
        let encoded = Zeroizing::new(cbor::to_bytes(&v));
        wipe_bundle_fields(&mut v);
        encoded
    }

    /// `nonce || AEAD(RK, ASB)`. Any trusted device can re-seal it when a key changes, without the codes.
    pub fn seal(&self, rk: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
        let nonce: [u8; NONCE_LEN] = random::array()?;
        let mut out = nonce.to_vec();
        out.extend(aead::seal(&AeadKey::from_bytes(*rk), &nonce, b"RFC0001 asb", &self.encode())?);
        Ok(out)
    }

    pub fn open(rk: &[u8; 32], sealed: &[u8]) -> Result<Self, RecoveryError> {
        let Some((nonce, ct)) = sealed.split_first_chunk::<NONCE_LEN>() else {
            return Err(RecoveryError::BadBundle);
        };
        let plain = Zeroizing::new(aead::open(&AeadKey::from_bytes(*rk), nonce, b"RFC0001 asb", ct)?);
        let mut v = cbor::decode(&plain, cbor::Limits::new(512)).map_err(|_| RecoveryError::BadBundle)?;
        let (ark_secret, vault_key, backup_key) = {
            let r = Reader::new(&v, &[0, 1, 2, 3]).map_err(|_| RecoveryError::BadBundle)?;
            let f = |k| r.bytes_n::<32>(k).map_err(|_| RecoveryError::BadBundle);
            (f(1)?, f(2)?, f(3)?)
        };
        wipe_bundle_fields(&mut v);
        Ok(Self { ark_secret, vault_key, backup_key })
    }
}

fn wipe_bundle_fields(value: &mut cryptiom_wire::Value) {
    if let cryptiom_wire::Value::Map(entries) = value {
        for (key, value) in entries {
            if matches!(key, cryptiom_wire::Value::Uint(1..=3))
                && let cryptiom_wire::Value::Bytes(bytes) = value
            {
                bytes.zeroize();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_display_parse_round_trip() {
        for _ in 0..50 {
            let c = RecoveryCode::generate().unwrap();
            let shown = c.display();
            assert_eq!(shown.len(), 26 + 5, "26 chars in 6 groups");
            assert_eq!(shown.split('-').map(str::len).collect::<Vec<_>>(), [5, 5, 5, 5, 5, 1]);
            assert_eq!(RecoveryCode::parse(&shown).unwrap(), c);
            assert_eq!(RecoveryCode::parse(&shown.to_lowercase().replace('-', " ")).unwrap(), c);
        }
    }

    #[test]
    fn parsing_is_forgiving_but_strict_about_content() {
        let c = RecoveryCode::from_bytes([0; 16]);
        let shown = c.display();
        assert_eq!(&**shown, "00000-00000-00000-00000-00000-0");
        assert_eq!(RecoveryCode::parse("OOOOO-ooooo-OOOOO-OOOOO-OOOOO-O").unwrap(), c, "O reads as 0");
        assert!(RecoveryCode::parse("00000-00000-00000-00000-00000").is_err(), "too short");
        assert!(RecoveryCode::parse("00000-00000-00000-00000-00000-00").is_err(), "too long");
        assert!(RecoveryCode::parse("00000-00000-00000-00000-00000-U").is_err(), "U is not in the alphabet");
        assert!(RecoveryCode::parse("00000-00000-00000-00000-00000-1").is_err(), "non-zero padding bits");
        assert!(RecoveryCode::parse("").is_err());
    }

    #[test]
    fn derived_values_are_independent_and_deterministic() {
        let c = RecoveryCode::generate().unwrap();
        let (a, b) = (c.derive().unwrap(), c.derive().unwrap());
        assert_eq!((a.lookup, *a.auth), (b.lookup, *b.auth));
        assert_ne!(&a.lookup[..], &a.auth[..16]);
        assert_ne!(*a.auth, *RecoveryCode::generate().unwrap().derive().unwrap().auth);
    }

    #[test]
    fn full_recovery_flow() {
        let kit = RecoveryKit::generate().unwrap();
        assert_eq!(kit.codes.len(), 10);
        let verifiers = kit.verifiers().unwrap();
        let asb = AccountSecretBundle { ark_secret: [1; 32], vault_key: [2; 32], backup_key: [3; 32] };
        let stored_asb = asb.seal(&kit.recovery_key).unwrap();

        // The user types code #4. The client derives lookup + auth; the server finds the verifier and checks auth.
        let typed = RecoveryCode::parse(&kit.codes[4].display()).unwrap();
        let d = typed.derive().unwrap();
        let v = verifiers.iter().find(|v| v.lookup == d.lookup).expect("lookup finds the verifier");
        assert!(v.check_auth(&d.auth));
        assert!(!v.check_auth(&[0; 32]));

        // The server returns the wrapped RK; the client opens it and then the ASB.
        let rk = unwrap_recovery_key(&typed, &v.wrapped_rk).unwrap();
        assert_eq!(*rk, *kit.recovery_key);
        let opened = AccountSecretBundle::open(&rk, &stored_asb).unwrap();
        assert_eq!((opened.ark_secret, opened.vault_key, opened.backup_key), ([1; 32], [2; 32], [3; 32]));
    }

    #[test]
    fn the_server_view_does_not_contain_the_code_or_key() {
        let kit = RecoveryKit::generate().unwrap();
        let v = &kit.verifiers().unwrap()[0];
        let code = &kit.codes[0];
        let blob = [&v.lookup[..], &v.auth_hash[..], &v.wrapped_rk[..]].concat();
        assert!(!blob.windows(16).any(|w| w == code.0));
        assert!(!blob.windows(32).any(|w| w == *kit.recovery_key));
    }

    #[test]
    fn wrong_code_or_tampering_fails() {
        let kit = RecoveryKit::generate().unwrap();
        let v = kit.verifiers().unwrap().remove(0);
        let other = RecoveryCode::generate().unwrap();
        assert!(unwrap_recovery_key(&other, &v.wrapped_rk).is_err());
        let mut bad = v.wrapped_rk.clone();
        bad[20] ^= 1;
        assert!(unwrap_recovery_key(&kit.codes[0], &bad).is_err());
        assert!(unwrap_recovery_key(&kit.codes[0], &[0; 5]).is_err());
        let sealed = AccountSecretBundle { ark_secret: [0; 32], vault_key: [0; 32], backup_key: [0; 32] }.seal(&kit.recovery_key).unwrap();
        assert!(AccountSecretBundle::open(&[9; 32], &sealed).is_err());
    }
}

//! Argon2id (RFC 9106) passphrase key derivation.
//!
//! Used for the last-resort encrypted key file on the client (RFC 0001 section 7.2).

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::CryptoError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

/// Section 7.2: m = 256 MiB, t = 3, p = 1.
pub const KEY_FILE_PARAMS: Argon2Params = Argon2Params { memory_kib: 256 * 1024, iterations: 3, parallelism: 1 };

pub use cryptiom_constants::shared::crypto_suite::passphrase::MIN_SALT_LEN;

pub fn derive_key(passphrase: &[u8], salt: &[u8], params: Argon2Params) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if salt.len() < MIN_SALT_LEN {
        return Err(CryptoError::Parameters("salt must be at least 16 bytes"));
    }
    let p = Params::new(params.memory_kib, params.iterations, params.parallelism, Some(32))
        .map_err(|_| CryptoError::Parameters("invalid Argon2 parameters"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, p)
        .hash_password_into(passphrase, salt, &mut *out)
        .map_err(|_| CryptoError::Parameters("Argon2 failed"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: Argon2Params = Argon2Params { memory_kib: 64, iterations: 1, parallelism: 1 };

    #[test]
    fn deterministic_and_sensitive_to_every_input() {
        let salt = [9u8; 16];
        let a = derive_key(b"pw", &salt, FAST).unwrap();
        assert_eq!(*a, *derive_key(b"pw", &salt, FAST).unwrap());
        assert_ne!(*a, *derive_key(b"pW", &salt, FAST).unwrap());
        assert_ne!(*a, *derive_key(b"pw", &[8u8; 16], FAST).unwrap());
        assert_ne!(*a, *derive_key(b"pw", &salt, Argon2Params { iterations: 2, ..FAST }).unwrap());
    }

    #[test]
    fn rejects_short_salt_and_bad_params() {
        assert!(derive_key(b"pw", &[0u8; 15], FAST).is_err());
        assert!(derive_key(b"pw", &[0u8; 16], Argon2Params { memory_kib: 1, ..FAST }).is_err());
    }

    #[test]
    fn documented_key_file_parameters() {
        assert_eq!(KEY_FILE_PARAMS.memory_kib, 262_144);
    }
}

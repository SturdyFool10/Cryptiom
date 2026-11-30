//! HKDF-SHA256 (RFC 5869) and HMAC-SHA256 (RFC 2104).

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::CryptoError;

/// HKDF-Extract then Expand.
pub fn derive<const N: usize>(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, &mut out).map_err(|_| CryptoError::KdfLength)?;
    Ok(out)
}

/// HKDF-SHA256 (RFC 5869) for exactly one block of output (32 bytes): `T(1) = HMAC(PRK, info || 0x01)`. Written with
/// [`hmac_sha256`] so that it has no failure to report (the length error of [`derive`] cannot occur for one block).
pub fn derive32(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let prk = hmac_sha256(salt, ikm);
    let mut block = info.to_vec();
    block.push(1);
    hmac_sha256(&prk, &block)
}

/// HKDF-Expand with `prk` already a uniformly random secret (for example a channel epoch secret).
pub fn expand<const N: usize>(prk: &[u8], info: &[u8]) -> Result<[u8; N], CryptoError> {
    let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| CryptoError::MalformedKey)?;
    let mut out = [0u8; N];
    hk.expand(info, &mut out).map_err(|_| CryptoError::KdfLength)?;
    Ok(out)
}

/// HMAC-SHA256 (RFC 2104), written out so that it has no error to report: the `hmac` crate's constructor returns a
/// `Result` that is never an error for HMAC (any key length is fine), and there would be no honest value to return
/// for a MAC if it were. Checked against the RFC 4231 vectors below.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let hashed;
    let key = if key.len() > BLOCK {
        hashed = Sha256::digest(key);
        hashed.as_slice()
    } else {
        key
    };
    let (mut ipad, mut opad) = ([0x36u8; BLOCK], [0x5cu8; BLOCK]);
    for ((i, o), k) in ipad.iter_mut().zip(opad.iter_mut()).zip(key) {
        *i ^= k;
        *o ^= k;
    }
    let inner = Sha256::new().chain_update(ipad).chain_update(data).finalize();
    Sha256::new().chain_update(opad).chain_update(inner).finalize().into()
}

/// Constant-time equality for secrets, MACs, and verifier hashes.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        cryptiom_core::hex::decode(s).unwrap()
    }

    /// RFC 5869 appendix A.1.
    #[test]
    fn rfc5869_test_case_1() {
        let ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = hex("000102030405060708090a0b0c");
        let info = hex("f0f1f2f3f4f5f6f7f8f9");
        let okm: [u8; 42] = derive(&salt, &ikm, &info).unwrap();
        assert_eq!(
            okm.to_vec(),
            hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        );
    }

    /// RFC 4231 test case 2.
    #[test]
    fn rfc4231_hmac_case_2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(mac.to_vec(), hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    }

    /// RFC 4231 test case 6: a key longer than the block size is hashed first.
    #[test]
    fn rfc4231_hmac_case_6_long_key() {
        let mac = hmac_sha256(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First");
        assert_eq!(mac.to_vec(), hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
    }

    #[test]
    fn derive32_is_hkdf_for_one_block() {
        let out: [u8; 32] = derive(b"salt", b"input keying material", b"context").unwrap();
        assert_eq!(derive32(b"salt", b"input keying material", b"context"), out);
    }

    #[test]
    fn expand_checks_lengths() {
        assert!(expand::<32>(&[7u8; 32], b"x").is_ok());
        assert_eq!(expand::<{ 255 * 32 + 1 }>(&[7u8; 32], b"x"), Err(CryptoError::KdfLength));
        assert_eq!(expand::<32>(&[7u8; 5], b"x"), Err(CryptoError::MalformedKey));
    }

    #[test]
    fn constant_time_eq() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}

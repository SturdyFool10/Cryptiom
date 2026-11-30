//! Suite registry (RFC 0001 section 5.5).

use crate::CryptoError;

/// Suites that can appear on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u16)]
pub enum SuiteId {
    /// Ed25519, DHKEM(X25519)/HPKE, ChaCha20-Poly1305, SHA-256/HKDF-SHA256,
    /// MLS ciphersuite 0x0003. REQUIRED for v1.
    V1 = 0x0001,
}

impl SuiteId {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Parses a suite id. Suite 0x0002 (Ed25519 + ML-DSA-65, X-Wing) is registered but is not
    /// enabled until a hybrid MLS ciphersuite is an IETF standard and the implementation is
    /// audited, so it is rejected like any unknown id. A peer never silently falls back.
    pub fn from_u16(id: u16) -> Result<Self, CryptoError> {
        match id {
            0x0001 => Ok(Self::V1),
            other => Err(CryptoError::UnsupportedSuite(other)),
        }
    }

    /// RFC 9420 ciphersuite number for MLS groups.
    pub const fn mls_ciphersuite(self) -> u16 {
        match self {
            Self::V1 => 0x0003,
        }
    }
}

/// Static description of a suite, for display and policy.
pub struct Suite;

impl Suite {
    pub const SIGNATURE: &'static str = "Ed25519 (RFC 8032)";
    pub const KEM: &'static str = "DHKEM(X25519, HKDF-SHA256), HPKE (RFC 9180)";
    pub const AEAD: &'static str = "ChaCha20-Poly1305";
    pub const HASH_KDF: &'static str = "SHA-256 / HKDF-SHA256";
}

/// A guild's `min_suite` only rises: reject anything below it, never downgrade.
pub fn ensure_at_least(min: SuiteId, actual: SuiteId) -> Result<(), CryptoError> {
    if actual < min {
        Err(CryptoError::BelowMinSuite { min: min.as_u16(), actual: actual.as_u16() })
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_suite_one_is_accepted_and_two_is_not_enabled() {
        assert_eq!(SuiteId::from_u16(1), Ok(SuiteId::V1));
        assert_eq!(SuiteId::from_u16(2), Err(CryptoError::UnsupportedSuite(2)));
        assert_eq!(SuiteId::from_u16(0), Err(CryptoError::UnsupportedSuite(0)));
        assert_eq!(SuiteId::V1.mls_ciphersuite(), 0x0003);
    }

    #[test]
    fn min_suite_check() {
        assert!(ensure_at_least(SuiteId::V1, SuiteId::V1).is_ok());
    }
}

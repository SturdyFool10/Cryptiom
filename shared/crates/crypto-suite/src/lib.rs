//! Suite registry (0x0001: Ed25519, X25519/HPKE, ChaCha20-Poly1305, SHA-256/HKDF) and the
//! primitive wrappers every other crate uses.
//!
//! RFC 0001 section 5.5. Nothing outside this crate calls a cryptography library directly, so the
//! suite can be audited and, later, extended (suite 0x0002) in one place. All secret types
//! zeroize on drop. All comparisons of secret-derived values are constant time.

pub mod aead;
pub mod hash;
pub mod hpke;
pub mod kdf;
pub mod padding;
pub mod passphrase;
pub mod password;
pub mod pow;
pub mod random;
pub mod sign;
pub mod suite;

pub use suite::{Suite, SuiteId};

use cryptiom_core::ErrorCode;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("malformed key or signature bytes")]
    MalformedKey,
    #[error("AEAD authentication failed")]
    AeadFailure,
    #[error("HPKE operation failed")]
    HpkeFailure,
    #[error("requested KDF output length is too large")]
    KdfLength,
    #[error("suite {0:#06x} is not supported")]
    UnsupportedSuite(u16),
    #[error("suite {actual:#06x} is below the guild minimum {min:#06x}")]
    BelowMinSuite { min: u16, actual: u16 },
    #[error("invalid padding")]
    InvalidPadding,
    #[error("the system random number generator failed")]
    Random,
    #[error("invalid parameters: {0}")]
    Parameters(&'static str),
}

impl CryptoError {
    /// The protocol error code a server reports for this failure.
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidSignature | Self::MalformedKey => ErrorCode::InvalidSignature,
            Self::UnsupportedSuite(_) | Self::BelowMinSuite { .. } => ErrorCode::UnsupportedSuite,
            _ => ErrorCode::Forbidden,
        }
    }
}

use cryptiom_core::ErrorCode;
use cryptiom_crypto_suite::CryptoError;
use cryptiom_group_keys::GroupKeyError;
use cryptiom_wire::WireError;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MessagingError {
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Keys(#[from] GroupKeyError),
    #[error("malformed envelope: {0}")]
    Malformed(&'static str),
    #[error("signature does not verify")]
    BadSignature,
    #[error("signer is not the device named in the header")]
    SignerMismatch,
    #[error("receipt chain is broken: {0}")]
    BrokenChain(&'static str),
    #[error("receipt does not match the envelope")]
    ReceiptMismatch,
}

impl MessagingError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Wire(WireError::Cbor(cryptiom_wire::CborError::UnknownCriticalKey(_))) => ErrorCode::UnsupportedCriticalField,
            Self::BadSignature | Self::SignerMismatch => ErrorCode::InvalidSignature,
            Self::Crypto(c) => c.code(),
            _ => ErrorCode::Forbidden,
        }
    }
}

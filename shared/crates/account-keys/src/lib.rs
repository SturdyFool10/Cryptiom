//! Account Root Key, device certificates, the Account Key Log, head pinning, and safety numbers.
//!
//! RFC 0001 sections 7.1-7.4 and 7.7. Only the ARK can certify a device or write the log, so no
//! server can add a device to an account. Servers store and serve the log; everyone verifies it
//! with this crate.

mod binding;
mod cert;
mod log;
pub mod pairing;
mod safety;

pub use binding::AccountBinding;
pub use cert::{DeviceCert, DeviceKind, MAX_CERT_LIFETIME_MICROS};
pub use log::{AccountKeyLog, DeviceEntry, EventBody, LogEvent, PinCheck, check_pin};
pub use safety::safety_number;

use cryptiom_crypto_suite::CryptoError;
use cryptiom_wire::WireError;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AccountKeyError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("device certificate is invalid: {0}")]
    BadCert(&'static str),
    #[error("device certificate is not valid at this time")]
    CertExpired,
    #[error("log event is invalid: {0}")]
    BadEvent(&'static str),
    #[error("the log is empty")]
    EmptyLog,
    #[error("unknown device")]
    UnknownDevice,
    #[error("device has been revoked")]
    Revoked,
}

//! Deterministic CBOR codec, signature domain separation, wire error object.
//!
//! RFC 0001 sections 5.1, 5.4 and 6.4. This is the single place bytes become objects, so every
//! signed or hashed encoding in the system is produced and checked here.

pub mod cbor;
pub mod domain;
pub mod error;
pub mod obj;

pub use cbor::{CborError, Limits, Value};
pub use domain::{Label, PROTOCOL_VERSION, signing_preimage};
pub use error::WireError;
pub use obj::{Obj, Reader, account_from_value, account_fields, account_to_value, head_from_value, head_to_value};

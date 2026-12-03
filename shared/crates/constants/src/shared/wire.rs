//! Constants of `cryptiom-wire` (shared/crates/wire), by the module they were in.

pub mod cbor {
    /// Critical keys are 0-999, optional keys are 1000 and above (RFC 0001 section 5.1).
    pub const FIRST_OPTIONAL_KEY: u64 = 1000;
}
pub mod domain {
    /// Version 1 is defined by RFC 0001.
    pub const PROTOCOL_VERSION: u16 = 1;
    pub const PREFIX: &[u8] = b"RFC0001";
}
pub mod error {
    /// Maximum size of an encoded `Error` object.
    pub const MAX_ERROR_LEN: usize = 4096;
}

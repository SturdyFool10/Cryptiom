//! Constants of `cryptiom-account-keys` (shared/crates/account-keys), by the module they were in.

pub mod cert {
    /// Certificates expire after at most 180 days.
    pub const MAX_CERT_LIFETIME_MICROS: i64 = 180 * 24 * 3600 * 1_000_000;
    /// Allowed clock difference between the issuing device and a verifier.
    pub const ISSUE_SKEW_MICROS: i64 = 300 * 1_000_000;
    pub const MAX_CERT_LEN: usize = 512;
}
pub mod log {
    pub const MAX_EVENT_LEN: usize = 1024;
}
pub mod pairing {
    pub const C: [u8; 16] = *b"bdfghjklmnprstvz";
    pub const V1: [u8; 4] = *b"aeio";
    pub const V2: [u8; 2] = *b"au";
    pub const WORDS: usize = 4;
    pub const DIGITS: u32 = 4;
}

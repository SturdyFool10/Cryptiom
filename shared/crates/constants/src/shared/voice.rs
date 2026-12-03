//! Constants of `cryptiom-voice` (shared/crates/voice), by the module they were in.

pub mod call_join {
    pub const MAX_LEN: usize = 8 * 1024;
    pub const MAX_KEY_PACKAGE: usize = 4 * 1024;
    /// A call-join is valid for this long after it was signed.
    pub const CALL_JOIN_TTL_MICROS: i64 = 5 * 60 * 1_000_000;
}
pub mod call_key {
    pub const MAX_LEN: usize = 2 * 1024;
    /// A grant older than this is refused (it cannot be held back and replayed much later).
    pub const GRANT_TTL_MICROS: i64 = 15 * 60 * 1_000_000;
}
pub mod relay {
    pub const WIRE_VERSION: u8 = 1;
    /// Largest datagram either side sends: under a typical path MTU after IP and UDP headers.
    pub const MAX_DATAGRAM: usize = 1400;
    pub const HEADER: usize = 14;
    pub const MAX_TICKET: usize = 700;
    pub const HPKE_INFO: &[u8] = b"RFC0001 media-ticket";
    /// The most participants a report names (only the ones losing packets are named).
    pub const MAX_REPORT_ENTRIES: usize = 150;
}
pub mod sframe {
    /// Private-use SFrame cipher suite: ChaCha20-Poly1305 with a 16-byte tag.
    pub const CIPHER_SUITE_CHACHA20_POLY1305: u16 = 0xFF01;
    /// Leaf indices occupy the low 20 bits of a KID (up to 1,048,576 call participants).
    pub const LEAF_BITS: u32 = 20;
    /// Duplicates and reordering beyond this many frames are refused.
    pub const REPLAY_WINDOW: u64 = 128;
}

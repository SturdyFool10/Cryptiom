//! Constants of `cryptiom-dm` (shared/crates/dm), by the module they were in.

/// Largest opaque payload (a Padme-padded ciphertext with its framing).
pub const MAX_PAYLOAD: usize = 64 * 1024;
pub const MAX_ENVELOPE: usize = MAX_PAYLOAD + 1024;
pub const MAX_FRAME: usize = MAX_ENVELOPE + 512;
/// An envelope must be this fresh when its own server first accepts it.
pub const ENVELOPE_TTL_MICROS: i64 = 5 * 60 * 1_000_000;
/// A relay frame is signed again on every delivery attempt, so it can be short-lived.
pub const RELAY_TTL_MICROS: i64 = 10 * 60 * 1_000_000;
pub const SKEW_MICROS: i64 = 60 * 1_000_000;
/// Most members a group DM may have, the sender included. Clients enforce it; servers cannot see groups.
pub const MAX_GROUP_MEMBERS: usize = 10;

//! Constants of `cryptiom-sessions` (shared/crates/sessions), by the module they were in.

pub const ACCESS_TTL_MICROS: i64 = 15 * 60 * 1_000_000;
pub const REFRESH_TTL_MICROS: i64 = 30 * 24 * 3600 * 1_000_000;
pub const ASSERTION_MAX_TTL_MICROS: i64 = 5 * 60 * 1_000_000;

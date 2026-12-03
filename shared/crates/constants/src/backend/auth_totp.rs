//! Constants of `cryptiom-auth-totp` (backend/crates/auth-totp), by the module they were in.

pub const DEFAULT_STEP_SECS: u64 = 30;
pub const DEFAULT_DIGITS: u32 = 6;
/// Accept the previous and next step to tolerate clock drift.
pub const DEFAULT_WINDOW: u64 = 1;

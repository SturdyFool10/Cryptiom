//! Constants of `cryptiom-rate-limit` (backend/crates/rate-limit), by the module they were in.

pub const MICROS: i64 = 1_000_000;
/// Escalation (section 12.1): three violations within 10 minutes impose a cooldown that starts at
/// one minute and doubles on each repeat, up to an hour.
pub const VIOLATION_WINDOW: i64 = 10 * 60 * MICROS;
pub const VIOLATIONS_TO_ESCALATE: usize = 3;
pub const COOLDOWN_START: i64 = 60 * MICROS;
pub const COOLDOWN_MAX: i64 = 3600 * MICROS;

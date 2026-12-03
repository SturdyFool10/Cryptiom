//! Constants of `cryptiom-core` (shared/crates/core), by the module they were in.

pub mod time {
    pub const SECOND: i64 = 1_000_000;
    /// Maximum `client_sent_at` vs `server_received_at` difference before `CLOCK_SKEW` (rule 3).
    pub const MAX_CLIENT_SKEW: i64 = 300 * SECOND;
    /// Maximum age of `client_composed_at` relative to `client_sent_at` (rule 4).
    pub const MAX_COMPOSE_AGE: i64 = 30 * 24 * 3600 * SECOND;
    /// Clients warn when their clock is off by more than this (rule 2).
    pub const CLOCK_OFFSET_WARN: i64 = 60 * SECOND;
    /// Clients show "written offline" beyond this composed-to-sent gap (rule 5).
    pub const WRITTEN_OFFLINE_AFTER: i64 = 5 * 60 * SECOND;
    /// Clients show "delayed" beyond this sent-to-received gap (rule 5).
    pub const DELAYED_AFTER: i64 = 60 * SECOND;
}

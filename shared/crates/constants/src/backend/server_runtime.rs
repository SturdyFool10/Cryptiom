//! Constants of `cryptiom-server-runtime` (backend/crates/server-runtime), by the module they were in.

pub const BACKUP_USAGE: &str = "usage: backup-verify <backup-file> <secret-key-file> <identity|guild>";
pub mod admin {
    pub const HELP: &str = "commands: identity suspend|unsuspend|delete <issuer-hex> <subject-hex> | identity owner <issuer-hex> <subject-hex> (hand the server to another account) | identity invite <code> <days> <uses> | identity pending | identity approve|reject <issuer-hex> <subject-hex> | backup identity|guild <new-file-path>";
}
pub mod relay {
    use std::time::Duration;
    /// How often each call is told how the relay is doing.
    pub const REPORT_EVERY: Duration = Duration::from_secs(2);
    /// The share of its time the relay may spend handling datagrams before it counts as unable to keep up.
    pub const OVERLOADED_AT: f64 = 0.8;
}

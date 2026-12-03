//! Constants of `cryptiom-group-keys` (shared/crates/group-keys), by the module they were in.

pub mod epoch {
    pub const MAX_RECORD_LEN: usize = 512 * 1024;
}
pub mod mls {
    /// A private-use MLS credential type that carries a [`DeviceCert`].
    pub const DEVICE_CREDENTIAL_TYPE: u16 = 0xF0A1;
    pub const EXPORTER_LABEL: &str = "RFC0001 channel epoch";
}
pub mod policy {
    pub const ADD_BATCH_WINDOW_DEFAULT_SECS: u32 = 60;
    pub const ADD_BATCH_WINDOW_MIN_SECS: u32 = 10;
    pub const ADD_BATCH_WINDOW_MAX_SECS: u32 = 300;
    /// Single-shard: an MLS update commit at least this often per device.
    pub const MLS_UPDATE_INTERVAL_SECS: i64 = 7 * 24 * 3600;
    /// Multi-shard: a new CES at least this often.
    pub const CES_ROTATION_SECS: i64 = 24 * 3600;
    /// Multi-shard: a new CES after this many messages in one epoch.
    pub const CES_MAX_MESSAGES: u64 = 1 << 20;
    /// Keep a from_join epoch's secret this long after the epoch ends, for delayed messages.
    pub const FROM_JOIN_GRACE_SECS: i64 = 24 * 3600;
}
pub mod ratchet {
    /// Receivers keep at most this many skipped keys per sender, for at most [`SKIPPED_KEY_TTL_MICROS`].
    pub const MAX_SKIPPED_KEYS: usize = 2000;
    pub const SKIPPED_KEY_TTL_MICROS: i64 = 7 * 24 * 3600 * 1_000_000;
}
pub mod shards {
    /// A channel with at most this many devices is a single MLS group.
    pub const MAX_SHARD_DEVICES: usize = 4096;
}

//! Constants of `cryptiom-gateway` (backend/crates/gateway), by the module they were in.

pub mod api {
    pub const MAX_BODY: usize = 128 * 1024;
    pub const MAX_REPORT_BODY: usize = 4 * 1024 * 1024 + 4096;
    /// Request bodies for attachment uploads may be this large (the service enforces the real limit).
    /// A webhook post is at most 2000 characters; four bytes each, plus slack.
    pub const MAX_WEBHOOK_BODY: usize = 8 * 1024 + 256;
}
pub mod frames {
    pub const SUBPROTOCOL: &str = "rfc0001.v1.cbor";
    pub const MAX_FRAME_LEN: usize = 64 * 1024;
    pub const DEFAULT_HEARTBEAT_MS: u64 = 30_000;
    /// Dispatches are buffered this long per session so a client can resume.
    pub const RESUME_WINDOW_SECS: u64 = 300;
}
pub mod http_client {
    /// The most introductions handled at once. There is no limit on how many realms a server learns.
    pub const MAX_INTRODUCTIONS_AT_ONCE: usize = 4;
}
pub mod identity_api {
    /// Longest a client may be held waiting for mail.
    pub const MAX_WAIT_SECS: u64 = 30;
    /// An envelope or relay frame: a 64 KiB payload plus framing.
    pub const DM_BODY: usize = 72 * 1024;
    /// The largest delivery body: a couple of thousand parcels.
    pub const PING_BODY: usize = 1024 * 1024;
}
pub mod system {
    pub const DAY: i64 = 86_400_000_000;
}
pub mod ws {
    pub const MAX_BUFFERED: usize = 4096;
    pub const MAX_SUBSCRIPTIONS: usize = 512;
}

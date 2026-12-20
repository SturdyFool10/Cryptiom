//! Constants of `cryptiom-guild-service` (backend/crates/guild-service), by the module they were in.

pub mod pings {
    /// A subscription not renewed in this long is dropped.
    pub const SUBSCRIPTION_TTL_MICROS: i64 = 48 * 3600 * 1_000_000;
}
pub mod presence {
    /// A declaration older than this is dropped. Clients refresh about every 30 seconds.
    pub const PRESENCE_TTL_MICROS: i64 = 90 * 1_000_000;
}
pub mod profiles {
    /// Most bytes of a signed card.
    pub const MAX_CARD_BYTES: usize = 4 * 1024 + 64;
    /// Most bytes of an avatar picture.
    pub const MAX_AVATAR_BYTES: usize = 192 * 1024 + 64;
}
pub mod service {
    /// Messages for the previous epoch are still accepted this long after a change, unless a removal closed it.
    pub const PREVIOUS_EPOCH_GRACE_MICROS: i64 = 5 * 60 * 1_000_000;
    /// Largest GroupInfo (with its ratchet tree) the server will store.
    pub const MAX_GROUP_INFO: usize = 512 * 1024;
    /// Largest handshake message.
    pub const MAX_MLS_MESSAGE: usize = 256 * 1024;
    /// Per-account upload volume per hour.
    pub const UPLOAD_BYTES_PER_HOUR: u64 = 4 * 1024 * 1024 * 1024;
    /// Unbound uploads are deleted after this long.
    pub const UNBOUND_UPLOAD_TTL_MICROS: i64 = 24 * 3600 * 1_000_000;
    pub const MAX_REPORT_BYTES: usize = 4 * 1024 * 1024;
    /// The most one emoji or sound file may be. There is no limit on how many a guild has; this only stops one request filling the disk.
    pub const MAX_EXPRESSION_BYTES: usize = 32 * 1024 * 1024;
}
pub mod typing {
    /// The server treats typing as stopped this long after the last start.
    pub const TYPING_TTL_SECS: u64 = 30;
    /// Clients repeat a start this often while the person is still typing (inside the expiry, with room for a slow network).
    pub const TYPING_HEARTBEAT_SECS: u64 = 25;
    pub const TTL_MICROS: i64 = TYPING_TTL_SECS as i64 * 1_000_000;
}
pub mod expiry {
    /// How often the server looks at which channels are due to be looked at (looking at none costs nothing).
    pub const TICK_SECS: u64 = 10;
    /// A channel's expired messages are looked for no more often than this.
    pub const MIN_CHECK_SECS: i64 = 60;
    /// ...and, when nothing in it is due for a long time or it is empty, no less often than this.
    pub const MAX_CHECK_SECS: i64 = 3600;
    /// The most messages one look at one channel deletes (the rest wait for the next).
    pub const MAX_PER_CHECK: usize = 1000;
    /// How many messages are read from storage at a time while looking.
    pub const PAGE: usize = 200;
}
pub mod voice {
    /// How long one relay session lasts before the client renews its ticket (which re-checks it still belongs in the call).
    pub const MEDIA_SESSION_SECS: i64 = 60;
    /// A device in a call tells the server it is still there this often (see `voice_heartbeat`).
    pub const HEARTBEAT_SECS: u64 = 3;
    /// A participant with no sign of life for this long (three heartbeats) is dropped, so a closed or crashed client leaves the call's list within about ten seconds.
    pub const IDLE_TTL_MICROS: i64 = 3 * HEARTBEAT_SECS as i64 * 1_000_000;
    /// How often the server looks for participants past that.
    pub const SWEEP_SECS: u64 = 2;
    /// Most sealed keys held for one device; older ones are dropped (a newer key from the same sender replaces them anyway).
    pub const MAX_MAIL: usize = 64;
    /// Most recipients in one post, and the largest sealed key.
    pub const MAX_RECIPIENTS: usize = 256;
    pub const MAX_SEALED_KEY: usize = 1024;
}
pub mod webhooks {
    /// The longest post, in characters.
    pub const MAX_WEBHOOK_TEXT: usize = 2000;
}
pub mod invites {
    /// How many searches of every guild for an invite no index entry names a server does in one second, for everyone together.
    pub const SCANS_PER_SECOND: u32 = 20;
}
pub mod transfer {
    /// Most messages, handshake messages, epoch records or files in one page of a guild being moved.
    pub const PAGE_ITEMS: usize = 100;
    /// A page is cut once its payload is past this (at least one item is always sent).
    pub const PAGE_BYTES: usize = 2 * 1024 * 1024;
}

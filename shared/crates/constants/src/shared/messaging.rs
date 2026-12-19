//! Constants of `cryptiom-messaging` (shared/crates/messaging), by the module they were in.

/// Plaintext limit for an encrypted message, before padding (RFC 0001 section 11.2).
pub const MAX_ENCRYPTED_PLAINTEXT: usize = 16 * 1024;
/// Envelope limit for an encrypted message.
pub const MAX_ENCRYPTED_ENVELOPE: usize = 24 * 1024;
/// Content limit for a sign-only message (section 11.3).
pub const MAX_SIGN_ONLY_CONTENT: usize = 64 * 1024;
pub const MAX_SIGN_ONLY_ATTACHMENTS: usize = 5;
/// Minimum padded plaintext size (section 11.2).
pub const MIN_PADDED_PLAINTEXT: usize = 256;
pub mod mention {
    /// The most accounts one message can name. For more, use a role or `@everyone`.
    pub const MAX_MENTIONED_ACCOUNTS: usize = 32;
    /// The most roles one message can name.
    pub const MAX_MENTIONED_ROLES: usize = 8;
}
pub mod receipt {
    pub const MAX_RECEIPT_LEN: usize = 512;
}
pub mod transfer {
    /// The most one page of a guild being moved may hold. A page is cut well under this; it is what a reader will take.
    pub const MAX_PAGE_BYTES: usize = 16 * 1024 * 1024;
}

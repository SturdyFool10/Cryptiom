//! Repository contracts for the Identity Server and the Guild Server.
//!
//! RFC 0001 sections 4.3 and 19.2. Every adapter MUST preserve these guarantees and MUST NOT
//! silently weaken them:
//!
//! - durable acceptance before acknowledgement
//! - gapless, atomic `channel_seq` assignment per channel
//! - idempotency on `message_id`
//! - a transactional outbox with at-least-once processing, backoff, and a dead-letter state
//! - explicit failures (never a silent drop)
//! - tenant isolation: every guild-scoped call takes a [`GuildScope`], and every guild-scoped table
//!   carries `guild_id` in its primary key
//!
//! The traits are synchronous. Async servers call them through `spawn_blocking`. The
//! [`conformance`] module is the shared test suite every adapter must pass.

pub mod conformance;
mod blobs;
mod guild;
mod identity;
mod outbox;

pub use blobs::{BlobMeta, BlobWrite, BlobStore, EpochStore, ReportRecord, ReportStore, WebhookPost, WebhookStore};
pub use guild::{AcceptOutcome, GuildStore, MessageLife, MessageStore, NewMessage, ReceiptDraft, StoredMessage};
pub use identity::{AccountRecord, AccountStatus, Credential, CredentialKind, DmItem, GuildNote, DmLimits, DmPolicy, DmRelation, DmStored, IdentityStore, NewDm, OutboundDm, RecoveryUpdate, RealmRecord, TeamRole};
/// A consistent snapshot of a live database, safe to take while the server is running.
pub mod backup_crypt;

pub trait Backup: Send + Sync {
    /// Writes a complete copy to `dest`, which must not exist. The copy is private to its owner.
    fn backup_to(&self, dest: &std::path::Path) -> Result<()>;
}

pub use outbox::{MAX_DELIVERY_ATTEMPTS, Outbox, OutboxItem};

use cryptiom_core::ErrorCode;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    /// A compare-and-swap lost: the head moved, a sequence is not next, or a unique key is taken.
    #[error("conflict: {0}")]
    Conflict(&'static str),
    /// `message_id` already stored with different bytes.
    #[error("message id already used for different content")]
    DuplicateIdConflict,
    #[error("not found")]
    NotFound,
    /// Stored bytes failed to decode or verify: the database was altered or corrupted.
    #[error("stored data is corrupt: {0}")]
    Corrupt(String),
    #[error("storage backend error: {0}")]
    Backend(String),
    /// Another process holds the database (SQLite profile: exactly one process per file).
    #[error("database is locked by another process")]
    Locked,
}

impl StoreError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Conflict(_) => ErrorCode::StateConflict,
            Self::DuplicateIdConflict => ErrorCode::DuplicateIdConflict,
            Self::NotFound => ErrorCode::NotFound,
            _ => ErrorCode::Forbidden,
        }
    }
}

pub type Result<T, E = StoreError> = std::result::Result<T, E>;

/// Everything a Guild Server needs from storage, as one bound.
pub trait GuildBackend: GuildStore + MessageStore + Outbox + BlobStore + ReportStore + EpochStore + WebhookStore {}

impl<T: GuildStore + MessageStore + Outbox + BlobStore + ReportStore + EpochStore + WebhookStore> GuildBackend for T {}

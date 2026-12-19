use cryptiom_core::{AccountRef, ChannelId, GuildScope, MessageId, UtcMicros};

use crate::Result;

/// What the server knows about an uploaded blob. It never knows the file's content, name, or key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobMeta {
    /// SHA-256 of the ciphertext (or of the plaintext for sign-only attachments).
    pub id: [u8; 32],
    pub channel: ChannelId,
    pub uploader: AccountRef,
    pub len: u64,
    /// Set when the client binds the upload to an accepted message.
    pub message: Option<MessageId>,
    pub created_at: UtcMicros,
}

/// How storing an uploaded file went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobWrite {
    Stored,
    /// What arrived does not hash to the id it was uploaded under. Nothing was kept.
    WrongHash,
    /// What arrived is not as long as it was said to be. Nothing was kept.
    WrongLength,
}

/// Attachment bytes and their binding (RFC 0001 section 15.2). Blobs are keyed by `(guild, id)`.
pub trait BlobStore: Send + Sync {
    /// Stores a blob. Re-uploading the same id by the same uploader is a no-op.
    fn put_blob(&self, scope: &GuildScope, meta: &BlobMeta, bytes: &[u8]) -> Result<()>;
    /// Stores a blob that arrives as a stream, too big to hold in memory: it is written to a file on disk as it comes (it is ciphertext), hashed
    /// on the way, and kept only if it is `meta.len` bytes long and hashes to `meta.id`.
    fn put_blob_stream(&self, scope: &GuildScope, meta: &BlobMeta, source: &mut dyn std::io::Read) -> Result<BlobWrite>;
    /// The stored file of a blob made by `put_blob_stream`, to be read from the start. Blobs kept in the database are not files: `blob_bytes`.
    fn open_blob(&self, scope: &GuildScope, id: &[u8; 32]) -> Result<Option<std::fs::File>>;
    fn blob_meta(&self, scope: &GuildScope, id: &[u8; 32]) -> Result<Option<BlobMeta>>;
    fn blob_bytes(&self, scope: &GuildScope, id: &[u8; 32]) -> Result<Option<Vec<u8>>>;
    /// Binds an unbound upload to a message. False if it is unknown or already bound.
    fn bind_blob(&self, scope: &GuildScope, id: &[u8; 32], message: &MessageId) -> Result<bool>;
    /// Deletes every blob bound to a message (when the message is deleted or expires).
    fn delete_blobs_for_message(&self, scope: &GuildScope, message: &MessageId) -> Result<usize>;
    /// Deletes unbound blobs created before `before` (unbound uploads live 24 hours).
    fn sweep_unbound(&self, before: UtcMicros) -> Result<usize>;
    /// The guild's blobs in order of id, those after `after` (or from the start), for moving a guild.
    fn list_blobs(&self, scope: &GuildScope, after: Option<[u8; 32]>, limit: usize) -> Result<Vec<BlobMeta>>;
    /// Total bytes this account uploaded since `since`, for the hourly quota.
    fn uploaded_bytes_since(&self, uploader: &AccountRef, since: UtcMicros) -> Result<u64>;
}

/// A sealed report bundle. The server cannot read it: it is HPKE-sealed to a moderation key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportRecord {
    pub id: [u8; 16],
    /// 0 = guild moderators, 1 = installation operator (matches `moderation::Destination`).
    pub destination: u8,
    pub reporter: AccountRef,
    pub enc: [u8; 32],
    pub ciphertext: Vec<u8>,
    pub created_at: UtcMicros,
}

pub trait ReportStore: Send + Sync {
    fn put_report(&self, scope: &GuildScope, report: &ReportRecord) -> Result<()>;
    fn reports(&self, scope: &GuildScope, destination: u8, limit: usize) -> Result<Vec<ReportRecord>>;
    fn delete_report(&self, scope: &GuildScope, id: &[u8; 16]) -> Result<bool>;
}

/// Persisted channel epoch records (RFC 0001 section 10.3): the signed objects through which members
/// receive each epoch's secret. The server stores them verbatim and orders concurrent ones: the first
/// accepted for an epoch wins.
pub trait EpochStore: Send + Sync {
    /// Stores the record for `epoch`. False if one is already stored (the caller answers `STATE_CONFLICT`).
    fn put_epoch_record(&self, scope: &GuildScope, channel: &ChannelId, epoch: u64, bytes: &[u8]) -> Result<bool>;
    fn epoch_record(&self, scope: &GuildScope, channel: &ChannelId, epoch: u64) -> Result<Option<Vec<u8>>>;
    /// The highest stored epoch for a channel.
    fn latest_epoch(&self, scope: &GuildScope, channel: &ChannelId) -> Result<Option<u64>>;

    /// Stores the MLS GroupInfo a newcomer needs for an external commit, for `epoch`. False if one is
    /// already stored for that epoch. Opaque to the server.
    fn put_group_info(&self, scope: &GuildScope, channel: &ChannelId, epoch: u64, bytes: &[u8]) -> Result<bool>;
    /// The GroupInfo of the highest epoch stored, with that epoch.
    fn latest_group_info(&self, scope: &GuildScope, channel: &ChannelId) -> Result<Option<(u64, Vec<u8>)>>;
    /// Appends an MLS handshake message (a commit) to the channel's ordered log and returns its position,
    /// counting from 1 without gaps. The server only orders them; members decide which apply, and all
    /// of them decide the same way because they see the same order.
    fn append_mls_message(&self, scope: &GuildScope, channel: &ChannelId, bytes: &[u8]) -> Result<u64>;
    /// Handshake messages after position `after`, oldest first.
    fn mls_messages(&self, scope: &GuildScope, channel: &ChannelId, after: u64, limit: usize) -> Result<Vec<(u64, Vec<u8>)>>;
}

/// One plaintext post made through an incoming webhook (RFC 0001 18.2, as amended). Nothing about it is
/// signed or encrypted, so a reader must show it as unverified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookPost {
    /// Counts from 1 per channel, separate from message sequence numbers.
    pub seq: u64,
    pub webhook: [u8; 16],
    pub text: String,
    pub created_at: UtcMicros,
}

pub trait WebhookStore: Send + Sync {
    /// Stores a post and returns its position in the channel's webhook posts.
    fn put_webhook_post(&self, scope: &GuildScope, channel: &ChannelId, webhook: &[u8; 16], text: &str, at: UtcMicros) -> Result<u64>;
    /// Posts after position `after`, oldest first.
    fn webhook_posts(&self, scope: &GuildScope, channel: &ChannelId, after: u64, limit: usize) -> Result<Vec<WebhookPost>>;
}

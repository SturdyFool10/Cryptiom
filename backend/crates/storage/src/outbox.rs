use cryptiom_core::{ChannelId, GuildId, MessageId};

use crate::Result;

/// After this many failed deliveries an item is dead-lettered (RFC 0001 section 19.2).
pub const MAX_DELIVERY_ATTEMPTS: u32 = 10;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxItem {
    pub id: i64,
    pub guild: GuildId,
    pub channel: ChannelId,
    pub channel_seq: u64,
    pub message_id: MessageId,
    /// The guild head when the message was accepted. A worker that sees a newer guild head must
    /// recompute recipients before delivering (section 19.4).
    pub guild_seq: u64,
    pub attempts: u32,
}

/// Transactional outbox: rows are written inside the acceptance transaction, processed at least
/// once, retried with exponential backoff, and dead-lettered after [`MAX_DELIVERY_ATTEMPTS`].
pub trait Outbox: Send + Sync {
    /// Leases up to `limit` due items for `lease_secs`. An item whose lease lapses becomes due again.
    fn claim(&self, limit: usize, now_micros: i64, lease_secs: u32) -> Result<Vec<OutboxItem>>;
    fn complete(&self, id: i64) -> Result<()>;
    /// Records a failed attempt and schedules the retry at `now + 2^attempts` seconds. Returns true if
    /// the item was dead-lettered.
    fn fail(&self, id: i64, now_micros: i64) -> Result<bool>;
    fn dead_letters(&self) -> Result<Vec<OutboxItem>>;
}

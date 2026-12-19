use cryptiom_core::{AccountRef, ChannelId, GuildId, GuildScope, Head, MessageId, UtcMicros};
use cryptiom_guild_state::GuildEvent;
use cryptiom_messaging::{Header, Receipt};

use crate::Result;

/// Guild State Log persistence.
pub trait GuildStore: Send + Sync {
    /// Stores a guild's genesis event. The caller has already validated it with `GuildState::genesis`.
    fn create_guild(&self, genesis: &GuildEvent) -> Result<GuildScope>;

    /// Appends one validated event. Atomic compare-and-swap: fails with `Conflict` unless
    /// `ev.seq == head.seq + 1` and `ev.prev_hash == head.hash` (the author rebuilds on the new head).
    fn append_guild_event(&self, scope: &GuildScope, ev: &GuildEvent) -> Result<()>;

    fn guild_head(&self, scope: &GuildScope) -> Result<Option<Head>>;

    /// Events with `seq > after_seq` (or from the start), in order.
    fn guild_log(&self, scope: &GuildScope, after_seq: Option<u64>, limit: usize) -> Result<Vec<GuildEvent>>;

    fn guilds(&self) -> Result<Vec<GuildId>>;
}

/// What the store hands the signer inside the acceptance transaction: the position and chain input
/// only the store knows, so the receipt can be signed before the transaction commits.
#[derive(Clone, Debug)]
pub struct ReceiptDraft {
    pub message_id: MessageId,
    pub channel_id: ChannelId,
    pub channel_seq: u64,
    pub prev_chain_hash: [u8; 32],
}

pub struct NewMessage<'a> {
    pub header: &'a Header,
    pub envelope: &'a [u8],
    pub received_at: UtcMicros,
    pub accepted_at: UtcMicros,
    /// Guild head sequence when accepted; delivery recomputes recipients if the guild moved on.
    pub guild_seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredMessage {
    pub channel_seq: u64,
    pub message_id: MessageId,
    pub sender: AccountRef,
    /// `None` once tombstoned: the ciphertext is gone but `envelope_hash` and the receipt remain,
    /// so the receipt chain still verifies (RFC 0001 section 11.7).
    pub envelope: Option<Vec<u8>>,
    pub envelope_hash: [u8; 32],
    pub receipt: Receipt,
    pub pinned: bool,
}

#[derive(Clone, Debug)]
pub struct AcceptOutcome {
    pub receipt: Receipt,
    /// True when `message_id` was already stored with identical bytes: the original receipt is returned.
    pub duplicate: bool,
}

pub trait MessageStore: Send + Sync {
    /// Step 9 of the acceptance pipeline, in one transaction: idempotency check, assign the next
    /// gapless `channel_seq`, call `sign` with the draft, persist envelope + receipt, and write the
    /// outbox row. Returns only after the commit is durable.
    fn accept(&self, scope: &GuildScope, msg: &NewMessage<'_>, sign: &dyn Fn(&ReceiptDraft) -> Receipt) -> Result<AcceptOutcome>;

    fn messages(&self, scope: &GuildScope, channel: &ChannelId, after_seq: u64, limit: usize) -> Result<Vec<StoredMessage>>;

    /// `(last channel_seq, chain_hash)`; `(0, zeros)` for an empty channel.
    fn channel_head(&self, scope: &GuildScope, channel: &ChannelId) -> Result<Head>;

    /// Stores a message that came with a guild that moved here, at the place it had (`msg.channel_seq`, which must be the next one in its channel; one already stored
    /// is left as it is and gives `false`). `sign` makes this server's receipt from the chain hash so far. A deleted message (no envelope) is kept as it was. No
    /// delivery is queued: nobody is told about what was already old.
    fn import_message(&self, scope: &GuildScope, channel: &ChannelId, msg: &StoredMessage, sign: &dyn Fn(&[u8; 32]) -> Receipt) -> Result<bool>;

    fn lookup_envelope_hash(&self, scope: &GuildScope, id: &MessageId) -> Result<Option<[u8; 32]>>;

    fn lookup_author(&self, scope: &GuildScope, id: &[u8; 16]) -> Result<Option<AccountRef>>;

    /// Replaces the ciphertext with a tombstone. Returns whether a message was tombstoned.
    fn tombstone(&self, scope: &GuildScope, id: &[u8; 16]) -> Result<bool>;

    fn set_pinned(&self, scope: &GuildScope, id: &[u8; 16], pinned: bool) -> Result<bool>;
}

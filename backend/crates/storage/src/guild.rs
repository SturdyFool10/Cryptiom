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

/// What the server needs to know to decide whether a message has outlived its channel's expiry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageLife {
    pub channel_seq: u64,
    pub message_id: MessageId,
    /// When the server accepted it (its receipt says).
    pub accepted_at: cryptiom_core::UtcMicros,
    pub pinned: bool,
    /// When its timer was last started over (a report does that), if it ever was; else the timer started when it was accepted.
    pub restarted_at: Option<cryptiom_core::UtcMicros>,
    /// How many times the channel's expiry it lives: 1, or 2 once it has been reported.
    pub factor: u32,
}

impl MessageLife {
    /// When it is due to expire in a channel whose messages live `expire_secs`, in microseconds; `None` for one that does not expire.
    pub fn due(&self, expire_secs: u32) -> Option<i64> {
        (expire_secs != 0 && !self.pinned).then(|| self.restarted_at.unwrap_or(self.accepted_at).as_unix_micros().saturating_add(i64::from(expire_secs).saturating_mul(1_000_000).saturating_mul(i64::from(self.factor.max(1)))))
    }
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

    /// A page of history read backwards: at most `limit` messages with `channel_seq < before_seq`, the newest first. `before_seq` 0 means from the newest message of the channel
    /// (positions start at 1, so nothing is before 0). The next page of the same history asks `before_seq` the lowest position this one gave.
    fn messages_before(&self, scope: &GuildScope, channel: &ChannelId, before_seq: u64, limit: usize) -> Result<Vec<StoredMessage>>;

    /// The messages of a channel that still have their ciphertext, from `after_seq` on, oldest first: what the expiry sweep looks at.
    fn live_messages(&self, scope: &GuildScope, channel: &ChannelId, after_seq: u64, limit: usize) -> Result<Vec<MessageLife>>;

    /// The first report of a message starts its timer over and makes it live twice as long as its channel's messages do. Later reports change nothing. Gives how many
    /// times its channel's expiry it lives now (1 or 2), or 0 for a message that is not in that channel or has already lost its ciphertext.
    fn restart_life(&self, scope: &GuildScope, channel: &ChannelId, id: &[u8; 16], now: cryptiom_core::UtcMicros) -> Result<u32>;

    /// Expires a message: tombstones it and notes it in the channel's list of expired messages, in one step. Returns whether there was one to expire.
    fn expire(&self, scope: &GuildScope, channel: &ChannelId, id: &[u8; 16]) -> Result<bool>;

    /// The messages of a channel that expired after the `n`th expiry (as `(n, id)`, oldest first), for devices to take them off their screens.
    fn expired_since(&self, scope: &GuildScope, channel: &ChannelId, after_n: u64, limit: usize) -> Result<Vec<(u64, MessageId)>>;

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

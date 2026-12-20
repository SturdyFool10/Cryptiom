CREATE TABLE IF NOT EXISTS guilds (
    guild_id BLOB PRIMARY KEY, created_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS guild_events (
    guild_id BLOB NOT NULL, seq INTEGER NOT NULL, hash BLOB NOT NULL, bytes BLOB NOT NULL,
    PRIMARY KEY (guild_id, seq)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS channel_state (
    guild_id BLOB NOT NULL, channel_id BLOB NOT NULL, last_seq INTEGER NOT NULL, chain_hash BLOB NOT NULL,
    PRIMARY KEY (guild_id, channel_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS messages (
    guild_id BLOB NOT NULL, channel_id BLOB NOT NULL, channel_seq INTEGER NOT NULL,
    message_id BLOB NOT NULL, sender_issuer BLOB NOT NULL, sender_subject BLOB NOT NULL,
    envelope BLOB, envelope_hash BLOB NOT NULL, receipt BLOB NOT NULL, pinned INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (guild_id, channel_id, channel_seq),
    UNIQUE (guild_id, message_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS message_clock (
    guild_id BLOB NOT NULL, message_id BLOB NOT NULL, started_at INTEGER NOT NULL, factor INTEGER NOT NULL,
    PRIMARY KEY (guild_id, message_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS message_expired (
    guild_id BLOB NOT NULL, channel_id BLOB NOT NULL, n INTEGER NOT NULL, message_id BLOB NOT NULL,
    PRIMARY KEY (guild_id, channel_id, n)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id BLOB NOT NULL, channel_id BLOB NOT NULL, channel_seq INTEGER NOT NULL,
    message_id BLOB NOT NULL, guild_seq INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at INTEGER NOT NULL DEFAULT 0,
    lease_until INTEGER NOT NULL DEFAULT 0, state INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS outbox_due ON outbox (state, next_attempt_at);
CREATE TABLE IF NOT EXISTS blobs (
    guild_id BLOB NOT NULL, id BLOB NOT NULL, channel_id BLOB NOT NULL,
    uploader_issuer BLOB NOT NULL, uploader_subject BLOB NOT NULL, len INTEGER NOT NULL,
    message_id BLOB, created_at INTEGER NOT NULL, bytes BLOB NOT NULL,
    PRIMARY KEY (guild_id, id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS epoch_records (
    guild_id BLOB NOT NULL, channel_id BLOB NOT NULL, epoch INTEGER NOT NULL, bytes BLOB NOT NULL,
    PRIMARY KEY (guild_id, channel_id, epoch)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS mls_group_info (
    guild_id BLOB NOT NULL, channel_id BLOB NOT NULL, epoch INTEGER NOT NULL, bytes BLOB NOT NULL,
    PRIMARY KEY (guild_id, channel_id, epoch)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS mls_messages (
    guild_id BLOB NOT NULL, channel_id BLOB NOT NULL, seq INTEGER NOT NULL, bytes BLOB NOT NULL,
    PRIMARY KEY (guild_id, channel_id, seq)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS reports (
    guild_id BLOB NOT NULL, id BLOB NOT NULL, destination INTEGER NOT NULL,
    reporter_issuer BLOB NOT NULL, reporter_subject BLOB NOT NULL, enc BLOB NOT NULL,
    ciphertext BLOB NOT NULL, created_at INTEGER NOT NULL,
    PRIMARY KEY (guild_id, id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS webhook_posts (
    guild_id BLOB NOT NULL, channel_id BLOB NOT NULL, seq INTEGER NOT NULL, webhook_id BLOB NOT NULL,
    text TEXT NOT NULL, created_at INTEGER NOT NULL,
    PRIMARY KEY (guild_id, channel_id, seq)
) WITHOUT ROWID;

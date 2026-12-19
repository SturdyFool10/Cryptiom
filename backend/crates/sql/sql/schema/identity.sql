CREATE TABLE IF NOT EXISTS realms (issuer BLOB PRIMARY KEY, public_key BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS accounts (
    issuer BLOB NOT NULL, subject BLOB NOT NULL, handle TEXT NOT NULL, status INTEGER NOT NULL,
    created_at INTEGER NOT NULL, binding BLOB NOT NULL,
    PRIMARY KEY (issuer, subject), UNIQUE (issuer, handle)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS account_log (
    issuer BLOB NOT NULL, subject BLOB NOT NULL, seq INTEGER NOT NULL, bytes BLOB NOT NULL,
    PRIMARY KEY (issuer, subject, seq)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS credentials (
    issuer BLOB NOT NULL, subject BLOB NOT NULL, id BLOB NOT NULL, kind INTEGER NOT NULL,
    data BLOB NOT NULL, user_verification INTEGER NOT NULL, created_at INTEGER NOT NULL,
    PRIMARY KEY (issuer, subject, id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS credentials_by_id ON credentials (id);
CREATE TABLE IF NOT EXISTS avatars (
    issuer BLOB NOT NULL, subject BLOB NOT NULL, picture BLOB NOT NULL,
    PRIMARY KEY (issuer, subject)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS vault (
    issuer BLOB NOT NULL, subject BLOB NOT NULL, entry_id BLOB NOT NULL, bytes BLOB NOT NULL, version INTEGER NOT NULL,
    PRIMARY KEY (issuer, subject, entry_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS recovery_kit (
    issuer BLOB NOT NULL, subject BLOB NOT NULL, sealed_asb BLOB NOT NULL,
    PRIMARY KEY (issuer, subject)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS recovery_codes (
    issuer BLOB NOT NULL, subject BLOB NOT NULL, lookup BLOB NOT NULL, auth_hash BLOB NOT NULL,
    wrapped_rk BLOB NOT NULL, used INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (issuer, subject, lookup)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dm_seq (issuer BLOB NOT NULL, subject BLOB NOT NULL, next INTEGER NOT NULL, PRIMARY KEY (issuer, subject)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dm_inbox (
    issuer BLOB NOT NULL, subject BLOB NOT NULL, seq INTEGER NOT NULL, request INTEGER NOT NULL,
    sender_issuer BLOB NOT NULL, sender_subject BLOB NOT NULL, client_msg_id BLOB NOT NULL,
    received_at INTEGER NOT NULL, envelope BLOB NOT NULL,
    PRIMARY KEY (issuer, subject, seq),
    UNIQUE (issuer, subject, sender_issuer, sender_subject, client_msg_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS dm_inbox_received ON dm_inbox (received_at);
CREATE TABLE IF NOT EXISTS dm_policy (issuer BLOB NOT NULL, subject BLOB NOT NULL, policy INTEGER NOT NULL, PRIMARY KEY (issuer, subject)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dm_relation (
    issuer BLOB NOT NULL, subject BLOB NOT NULL, peer_issuer BLOB NOT NULL, peer_subject BLOB NOT NULL, relation INTEGER NOT NULL,
    PRIMARY KEY (issuer, subject, peer_issuer, peer_subject)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dm_outbound (
    id INTEGER PRIMARY KEY AUTOINCREMENT, dest BLOB NOT NULL, envelope BLOB NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt INTEGER NOT NULL, state INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS team_owner (issuer BLOB NOT NULL, subject BLOB NOT NULL, PRIMARY KEY (issuer)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS team_roles (
    id BLOB PRIMARY KEY, name TEXT NOT NULL, permissions INTEGER NOT NULL, position INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS team_members (
    issuer BLOB NOT NULL, subject BLOB NOT NULL, role_id BLOB NOT NULL,
    PRIMARY KEY (issuer, subject, role_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS guild_notes (
    issuer BLOB NOT NULL, subject BLOB NOT NULL, guild BLOB NOT NULL, link TEXT NOT NULL, at INTEGER NOT NULL,
    PRIMARY KEY (issuer, subject, guild, link)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS realm_settings (key TEXT PRIMARY KEY, value BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS realm_invites (
    issuer BLOB NOT NULL, code_hash BLOB NOT NULL, expires_at INTEGER NOT NULL, uses_left INTEGER NOT NULL,
    PRIMARY KEY (issuer, code_hash)
) WITHOUT ROWID;

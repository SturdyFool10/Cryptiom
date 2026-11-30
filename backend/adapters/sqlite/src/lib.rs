//! Bundled SQLite storage (RFC 0001 section 19.1): the default profile for a homelab or a small community.
//!
//! - Statically linked SQLite (`rusqlite` with `bundled`): no system library.
//! - WAL mode with `synchronous=FULL`, so an acknowledged message has been fsynced.
//! - Exactly one process per database file, enforced by an exclusive lock file.
//! - Identity and guild data live in separate database files ([`SqliteStore::open_identity`],
//!   [`SqliteStore::open_guild`]).
//! - Every guild-scoped table carries `guild_id` in its primary key.

mod blobs;
mod guild;
mod identity;

use std::fs::File;
use std::path::Path;
use std::sync::Mutex;

use cryptiom_storage::{Result, StoreError};
use rusqlite::Connection;

const GUILD_SCHEMA: &str = "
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
";

const IDENTITY_SCHEMA: &str = "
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
CREATE TABLE IF NOT EXISTS realm_settings (key TEXT PRIMARY KEY, value BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS realm_invites (
    issuer BLOB NOT NULL, code_hash BLOB NOT NULL, expires_at INTEGER NOT NULL, uses_left INTEGER NOT NULL,
    PRIMARY KEY (issuer, code_hash)
) WITHOUT ROWID;
";

pub struct SqliteStore {
    conn: Mutex<Connection>,
    /// Where uploaded files are kept (ciphertext, one file each). Beside the database file; for an in-memory database a temporary folder.
    blob_dir: std::path::PathBuf,
    _blob_temp: Option<tempfile::TempDir>,
    /// Held for the life of the store; dropping it releases the exclusive lock.
    _lock: Option<File>,
}

pub(crate) fn be(e: rusqlite::Error) -> StoreError {
    match &e {
        rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation => StoreError::Conflict("unique constraint"),
        rusqlite::Error::SqliteFailure(f, _) if matches!(f.code, rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => StoreError::Locked,
        _ => StoreError::Backend(e.to_string()),
    }
}

impl SqliteStore {
    fn init(conn: Connection, schema: &str, lock: Option<File>, blob_dir: Option<std::path::PathBuf>) -> Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL").map_err(be)?;
        // FULL: an acknowledged message has been fsynced.
        conn.pragma_update(None, "synchronous", "FULL").map_err(be)?;
        conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(be)?;
        conn.execute_batch(schema).map_err(be)?;
        let (blob_dir, _blob_temp) = match blob_dir {
            Some(dir) => (dir, None),
            None => {
                let temp = tempfile::tempdir().map_err(|e| StoreError::Backend(e.to_string()))?;
                (temp.path().to_path_buf(), Some(temp))
            }
        };
        Ok(Self { conn: Mutex::new(conn), blob_dir, _blob_temp, _lock: lock })
    }

    fn open_file(path: &Path, schema: &str) -> Result<Self> {
        // Exactly one process per database file.
        let lock_path = path.with_extension("lock");
        let lock = File::options().create(true).truncate(false).write(true).open(&lock_path).map_err(|e| StoreError::Backend(e.to_string()))?;
        lock.try_lock().map_err(|_| StoreError::Locked)?;
        Self::init(Connection::open(path).map_err(be)?, schema, Some(lock), Some(path.with_extension("blobs")))
    }

    /// The Guild Server's database: guild logs, messages, outbox.
    pub fn open_guild(path: &Path) -> Result<Self> {
        Self::open_file(path, GUILD_SCHEMA)
    }

    /// The Identity Server's database: realms, accounts, logs, credentials, vaults, recovery.
    pub fn open_identity(path: &Path) -> Result<Self> {
        Self::open_file(path, IDENTITY_SCHEMA)
    }

    pub fn open_guild_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory().map_err(be)?, GUILD_SCHEMA, None, None)
    }

    pub fn open_identity_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory().map_err(be)?, IDENTITY_SCHEMA, None, None)
    }

    /// The folder uploaded files are kept in (ciphertext).
    pub fn blob_dir(&self) -> &Path {
        &self.blob_dir
    }

    /// For tests: throws away every guild event after `keep_seq`, as if the database had been restored from a backup
    /// taken then.
    #[doc(hidden)]
    pub fn discard_guild_events_after_for_test(&self, guild: &cryptiom_core::GuildId, keep_seq: u64) -> cryptiom_storage::Result<()> {
        self.lock().execute("DELETE FROM guild_events WHERE guild_id = ?1 AND seq > ?2", rusqlite::params![guild.as_bytes(), keep_seq as i64]).map_err(be)?;
        Ok(())
    }

    pub(crate) fn lock_for_backup(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.lock()
    }

    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[cfg(test)]
mod tests;

/// A restore drill on a plain database file: opens it read-only, runs SQLite's integrity check, and
/// confirms it is the kind of database the operator says it is. Returns a one-line summary.
pub fn verify_database_file(path: &Path, kind: &str) -> Result<String> {
    let (tables, count_table): (&[&str], &str) = match kind {
        "identity" => (&["realms", "accounts", "account_log", "credentials", "vault", "recovery_kit"], "accounts"),
        "guild" => (&["guilds", "guild_events", "channel_state", "messages", "outbox"], "messages"),
        _ => return Err(StoreError::Backend("the kind is identity or guild".into())),
    };
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(be)?;
    let report: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0)).map_err(be)?;
    if report != "ok" {
        return Err(StoreError::Corrupt(format!("integrity check: {report}")));
    }
    for t in tables {
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1", [t], |r| r.get(0)).map_err(be)?;
        if n == 0 {
            return Err(StoreError::Corrupt(format!("table {t} is missing: this is not a {kind} database")));
        }
    }
    let rows: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM {count_table}"), [], |r| r.get(0)).map_err(be)?;
    Ok(format!("{kind} database is intact ({rows} rows in {count_table})"))
}

impl cryptiom_storage::Backup for SqliteStore {
    /// `VACUUM INTO` takes a transactionally consistent snapshot under WAL without stopping writers for long.
    /// To restore, stop the server and put the copy where the database file was; the schema is created on open if missing.
    fn backup_to(&self, dest: &Path) -> Result<()> {
        if dest.exists() {
            return Err(StoreError::Conflict("the backup destination already exists"));
        }
        let path = dest.to_str().ok_or_else(|| StoreError::Backend("the destination path is not valid UTF-8".into()))?;
        self.lock_for_backup().execute("VACUUM INTO ?1", [path]).map_err(be)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o600)).map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        Ok(())
    }
}

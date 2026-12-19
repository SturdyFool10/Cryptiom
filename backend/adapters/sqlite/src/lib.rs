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
use cryptiom_sql as sql;
use rusqlite::Connection;

mod encryption;
pub use encryption::{AVAILABLE as DATABASE_ENCRYPTION_AVAILABLE, set_database_key};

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
        conn.execute_batch(schema).map_err(be)?; // sql-static: `schema` is one of the two schema constants, chosen by the caller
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
        Self::init(encryption::open(path)?, schema, Some(lock), Some(path.with_extension("blobs")))
    }

    /// The Guild Server's database: guild logs, messages, outbox.
    pub fn open_guild(path: &Path) -> Result<Self> {
        Self::open_file(path, sql::schema::GUILD)
    }

    /// The Identity Server's database: realms, accounts, logs, credentials, vaults, recovery.
    pub fn open_identity(path: &Path) -> Result<Self> {
        Self::open_file(path, sql::schema::IDENTITY)
    }

    pub fn open_guild_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory().map_err(be)?, sql::schema::GUILD, None, None)
    }

    pub fn open_identity_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory().map_err(be)?, sql::schema::IDENTITY, None, None)
    }

    /// The folder uploaded files are kept in (ciphertext).
    pub fn blob_dir(&self) -> &Path {
        &self.blob_dir
    }

    /// For tests: throws away every guild event after `keep_seq`, as if the database had been restored from a backup
    /// taken then.
    #[doc(hidden)]
    pub fn discard_guild_events_after_for_test(&self, guild: &cryptiom_core::GuildId, keep_seq: u64) -> cryptiom_storage::Result<()> {
        self.lock().execute(sql::store::TRIM_GUILD_EVENTS, rusqlite::params![guild.as_bytes(), keep_seq as i64]).map_err(be)?;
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
    let report: String = conn.query_row(sql::store::INTEGRITY_CHECK, [], |r| r.get(0)).map_err(be)?;
    if report != "ok" {
        return Err(StoreError::Corrupt(format!("integrity check: {report}")));
    }
    for t in tables {
        let n: i64 = conn.query_row(sql::store::TABLE_EXISTS, [t], |r| r.get(0)).map_err(be)?;
        if n == 0 {
            return Err(StoreError::Corrupt(format!("table {t} is missing: this is not a {kind} database")));
        }
    }
    // Two fixed queries, one for each kind: a table name is never put into a query's text.
    let rows: i64 = conn.query_row(if kind == "identity" { sql::store::COUNT_ACCOUNTS } else { sql::store::COUNT_MESSAGES }, [], |r| r.get(0)).map_err(be)?;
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
        self.lock_for_backup().execute(sql::store::VACUUM_INTO, [path]).map_err(be)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o600)).map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        Ok(())
    }
}

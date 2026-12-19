//! Encrypting the database files themselves (SQLCipher), when this build has it and the operator gives a key.
//!
//! Off by default: the `sqlcipher` feature builds SQLCipher with its own OpenSSL, which every other build is spared. With it, a key from `set_database_key` (the server
//! runtime reads it from `CRYPTIOM_DB_KEY` or `CRYPTIOM_DB_KEY_FILE`) opens every database file keyed, makes one that is new encrypted, and encrypts one that exists in
//! place the first time a key is given. Without the feature, a key is refused: a server never carries on unencrypted when it was asked to encrypt.

#[cfg(feature = "sqlcipher")]
use cryptiom_sql as sql;
use std::path::Path;
use std::sync::OnceLock;

use cryptiom_storage::{Result, StoreError};
use rusqlite::Connection;

use crate::be;

static DATABASE_KEY: OnceLock<Vec<u8>> = OnceLock::new();

/// Whether this build can encrypt database files.
pub const AVAILABLE: bool = cfg!(feature = "sqlcipher");

/// From now on, every database file this process opens is encrypted under `key`. Refused (and nothing changes) in a build without SQLCipher.
pub fn set_database_key(key: &[u8]) -> Result<()> {
    if !AVAILABLE {
        return Err(StoreError::Backend("this build cannot encrypt its database files (build with the `sqlcipher` feature, or do not set CRYPTIOM_DB_KEY)".into()));
    }
    DATABASE_KEY.set(key.to_vec()).map_err(|_| StoreError::Backend("the database key was already set".into()))
}

/// Opens a database file the way this process was told to: keyed if a key was given.
pub(crate) fn open(path: &Path) -> Result<Connection> {
    open_with(path, DATABASE_KEY.get().map(Vec::as_slice))
}

#[cfg(not(feature = "sqlcipher"))]
pub(crate) fn open_with(path: &Path, key: Option<&[u8]>) -> Result<Connection> {
    match key {
        None => Connection::open(path).map_err(be),
        Some(_) => Err(StoreError::Backend("this build cannot encrypt its database files".into())),
    }
}

#[cfg(feature = "sqlcipher")]
pub(crate) fn open_with(path: &Path, key: Option<&[u8]>) -> Result<Connection> {
    let Some(key) = key else { return Connection::open(path).map_err(be) };
    let key = String::from_utf8_lossy(key).into_owned();
    let readable = |c: &Connection| c.query_row(sql::encryption::READABLE, [], |r| r.get::<_, i64>(0)).is_ok();
    let conn = Connection::open(path).map_err(be)?;
    conn.pragma_update(None, "key", &key).map_err(be)?;
    if readable(&conn) {
        return Ok(conn);
    }
    drop(conn);
    // Not readable with the key: either a key that is wrong, or a database from before there was one. A plain file (opens without a key) is encrypted in place.
    let plain = Connection::open(path).map_err(be)?;
    if !readable(&plain) || !path.exists() || std::fs::metadata(path).map_or(0, |m| m.len()) == 0 {
        return Err(StoreError::Backend(format!("{} cannot be opened with this key (is it the key it was encrypted with?)", path.display())));
    }
    let target = path.with_extension("encrypting");
    let _ = std::fs::remove_file(&target);
    let target_text = target.to_str().ok_or_else(|| StoreError::Backend("the database path is not valid UTF-8".into()))?;
    plain.execute(sql::encryption::ATTACH_ENCRYPTED, [target_text, key.as_str()]).map_err(be)?;
    plain.query_row(sql::encryption::EXPORT_ENCRYPTED, [], |_| Ok(())).map_err(be)?;
    plain.execute(sql::encryption::DETACH_ENCRYPTED, []).map_err(be)?;
    drop(plain);
    std::fs::rename(&target, path).map_err(|e| StoreError::Backend(e.to_string()))?;
    let conn = Connection::open(path).map_err(be)?;
    conn.pragma_update(None, "key", &key).map_err(be)?;
    if readable(&conn) { Ok(conn) } else { Err(StoreError::Backend("the database was encrypted but cannot be read back".into())) }
}

#[cfg(all(test, feature = "sqlcipher"))]
mod tests {
    use super::*;

    fn fill(c: &Connection) {
        c.execute_batch(sql::encryption::FILL).unwrap();
    }

    #[test]
    fn select_secret() {
        let dir = tempfile::tempdir().unwrap();
        // New: encrypted from the start.
        let p = dir.path().join("a.db");
        fill(&open_with(&p, Some(b"hunter2")).unwrap());
        let raw = std::fs::read(&p).unwrap();
        assert!(!raw.starts_with(b"SQLite format 3") && !raw.windows(9).any(|w| w == b"the plain"), "the file is not a readable database");
        assert!(Connection::open(&p).unwrap().query_row(sql::encryption::READABLE, [], |r| r.get::<_, i64>(0)).is_err(), "no key, no reading");
        assert!(open_with(&p, Some(b"wrong")).is_err());
        assert_eq!(open_with(&p, Some(b"hunter2")).unwrap().query_row(sql::encryption::SELECT_SECRET, [], |r| r.get::<_, String>(0)).unwrap(), "the plain words in the table");
        // A plain one made before: encrypted in place, nothing lost.
        let old = dir.path().join("old.db");
        fill(&Connection::open(&old).unwrap());
        assert!(std::fs::read(&old).unwrap().starts_with(b"SQLite format 3"));
        let c = open_with(&old, Some(b"hunter2")).unwrap();
        assert_eq!(c.query_row(sql::encryption::SELECT_SECRET, [], |r| r.get::<_, String>(0)).unwrap(), "the plain words in the table");
        drop(c);
        assert!(!std::fs::read(&old).unwrap().windows(9).any(|w| w == b"the plain"), "now encrypted on disk");
        assert!(!old.with_extension("encrypting").exists());
    }
}

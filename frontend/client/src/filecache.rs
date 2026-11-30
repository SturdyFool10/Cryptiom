//! Files received from a server, kept on this computer as ciphertext.
//!
//! A file is downloaded once, exactly as the server holds it (encrypted, and named by the hash of what is in it), and checked against that hash
//! as it arrives. It is never stored decrypted: the key is in the message, which only Cryptiom can open, so another program on this computer
//! that looks in this folder finds bytes it cannot read. A picture is decrypted into memory when it is shown; a file the person saves is
//! decrypted into the place they chose.

use std::io::Write;
use std::path::{Path, PathBuf};

use cryptiom_crypto_suite::hash::Sha256Stream;

/// How much the cache may hold before the oldest files are removed (at start-up).
pub const CACHE_LIMIT_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Where the ciphertext of received files is kept: only this account may enter.
pub fn cache_dir() -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache"))).unwrap_or_else(std::env::temp_dir);
    base.join("cryptiom").join("files")
}

/// Makes the folder (private to this account) and returns it.
pub(crate) fn ensure_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// A writer that hashes what passes through it.
pub(crate) struct HashingWriter<W> {
    pub inner: W,
    hash: Sha256Stream,
}

impl<W: Write> HashingWriter<W> {
    pub fn new(inner: W) -> Self {
        Self { inner, hash: Sha256Stream::new() }
    }

    pub fn finish(self) -> (W, [u8; 32]) {
        (self.inner, self.hash.finish())
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        if let Some(done) = buf.get(..n) {
            self.hash.update(done);
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Removes half-downloaded files, then the oldest files until the folder is within `limit` bytes.
pub fn trim(dir: &Path, limit: u64) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let mut files: Vec<(std::time::SystemTime, u64, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "part") {
            let _ = std::fs::remove_file(&path);
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && meta.is_file()
        {
            files.push((meta.modified().unwrap_or(std::time::UNIX_EPOCH), meta.len(), path));
        }
    }
    let mut total: u64 = files.iter().map(|(_, n, _)| n).sum();
    files.sort();
    for (_, n, path) in files {
        if total <= limit {
            break;
        }
        if std::fs::remove_file(&path).is_ok() {
            total -= n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cache_drops_half_downloads_and_then_the_oldest_files_until_it_fits() {
        let dir = std::env::temp_dir().join(format!("cryptiom-cache-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (i, name) in ["a", "b", "c"].iter().enumerate() {
            let path = dir.join(name);
            std::fs::write(&path, vec![0u8; 100]).unwrap();
            let when = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000 + i as u64);
            std::fs::File::options().write(true).open(&path).unwrap().set_modified(when).unwrap();
        }
        std::fs::write(dir.join("d.part"), b"half").unwrap();
        trim(&dir, 250);
        assert!(!dir.join("d.part").exists(), "a half-finished download is not kept");
        assert!(!dir.join("a").exists() && dir.join("b").exists() && dir.join("c").exists(), "the oldest goes first");
        trim(&dir, 0);
        assert!(!dir.join("b").exists() && !dir.join("c").exists());
        std::fs::remove_dir_all(&dir).ok();
    }
}

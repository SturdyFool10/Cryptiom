//! The accounts kept on this computer.
//!
//! Each account is its own encrypted profile file with its own passphrase, so signing in as one never touches another.
//! The first is the profile file itself (`profile.bin`); the rest sit beside it (`profile-2.bin`, `profile-3.bin`, ...).
//! A small plain `.label` file beside each holds the username, so the chooser can name an account before it is unlocked.
//! That is a local file on this computer only, and the username is something the account's own server already knows.

use std::path::{Path, PathBuf};

use cryptiom_client_model::app::AccountEntry;

pub struct Accounts {
    dir: PathBuf,
    stem: String,
    ext: String,
}

impl Accounts {
    pub fn new(first: &Path) -> Self {
        let dir = first.parent().filter(|p| !p.as_os_str().is_empty()).map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let stem = first.file_stem().map_or_else(|| "profile".to_owned(), |s| s.to_string_lossy().into_owned());
        let ext = first.extension().map_or_else(|| "bin".to_owned(), |s| s.to_string_lossy().into_owned());
        Self { dir, stem, ext }
    }

    fn file(&self, n: u32) -> PathBuf {
        if n <= 1 { self.dir.join(format!("{}.{}", self.stem, self.ext)) } else { self.dir.join(format!("{}-{n}.{}", self.stem, self.ext)) }
    }

    /// The numbers of the accounts that exist, always including the first (so a fresh install has one to create).
    fn numbers(&self) -> Vec<u32> {
        let mut found = vec![1];
        if let Ok(read) = std::fs::read_dir(&self.dir) {
            for entry in read.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let suffix = format!(".{}", self.ext);
                let Some(n) = name.strip_prefix(&format!("{}-", self.stem)).and_then(|r| r.strip_suffix(&suffix)).and_then(|n| n.parse::<u32>().ok()) else { continue };
                if n >= 2 && !found.contains(&n) {
                    found.push(n);
                }
            }
        }
        found.sort_unstable();
        found
    }

    fn id_of(&self, n: u32) -> String {
        self.file(n).file_name().map_or_else(String::new, |s| s.to_string_lossy().into_owned())
    }

    /// The profile file for an account id from [`entries`](Self::entries); `None` for anything else.
    pub fn path_of(&self, id: &str) -> Option<PathBuf> {
        self.numbers().into_iter().find(|n| self.id_of(*n) == id).map(|n| self.file(n))
    }

    /// Every account's profile file, and where the first one is.
    pub fn all_paths(&self) -> Vec<PathBuf> {
        self.numbers().into_iter().map(|n| self.file(n)).collect()
    }

    pub fn first_path(&self) -> PathBuf {
        self.file(1)
    }

    /// A profile file for an account that does not exist yet.
    pub fn fresh_path(&self) -> PathBuf {
        let taken = self.numbers();
        let n = (2..).find(|n| !taken.contains(n) && !self.file(*n).exists()).unwrap_or(2);
        self.file(n)
    }

    pub fn id_for(&self, path: &Path) -> String {
        path.file_name().map_or_else(String::new, |s| s.to_string_lossy().into_owned())
    }

    /// Every account, with the one at `current` included even if it is still being created.
    pub fn entries(&self, current: &Path) -> Vec<AccountEntry> {
        let mut numbers = self.numbers();
        let current_id = self.id_for(current);
        if !numbers.iter().any(|n| self.id_of(*n) == current_id)
            && let Some(n) = (2..).find(|n| self.id_of(*n) == current_id)
        {
            numbers.push(n);
        }
        numbers
            .into_iter()
            .map(|n| {
                let path = self.file(n);
                let label = std::fs::read_to_string(label_file(&path)).map(|s| s.trim().to_owned()).ok().filter(|s| !s.is_empty());
                let named = label.is_some();
                let label = label.unwrap_or_else(|| if path.exists() { format!("Account {n}") } else { "New account".to_owned() });
                AccountEntry { id: self.id_of(n), label, named, signed_in: false, news: false }
            })
            .collect()
    }
}

fn label_file(profile: &Path) -> PathBuf {
    profile.with_extension("label")
}

/// Deletes an account's profile and the small files beside it. Whatever is missing is already gone; anything else that
/// cannot be deleted is reported, because a half-removed account must not look removed.
pub fn delete(profile: &Path) -> Result<(), String> {
    for file in [profile.to_path_buf(), label_file(profile), profile.with_extension("passkey")] {
        match std::fs::remove_file(&file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("could not delete {}: {e}", file.display())),
        }
    }
    Ok(())
}

/// Remembers the username of the account at `profile` for the chooser.
pub fn remember(profile: &Path, handle: &str) {
    if handle.is_empty() {
        return;
    }
    if let Err(e) = std::fs::write(label_file(profile), handle) {
        tracing::warn!(error = %e, "could not remember this account's name for the account chooser");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_sit_beside_the_first_profile_and_new_ones_take_the_next_free_slot() {
        let dir = std::env::temp_dir().join(format!("cryptiom-accounts-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = Accounts::new(&dir.join("profile.bin"));
        assert_eq!(a.entries(&dir.join("profile.bin")).len(), 1, "a fresh install has the first account to create");
        std::fs::write(dir.join("profile.bin"), b"x").unwrap();
        remember(&dir.join("profile.bin"), "alice");
        let second = a.fresh_path();
        assert_eq!(second, dir.join("profile-2.bin"));
        // While it is being created it is listed, unlabelled.
        let listed = a.entries(&second);
        assert_eq!(listed.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), ["profile.bin", "profile-2.bin"]);
        assert_eq!(listed.first().map(|e| e.label.as_str()), Some("alice"));
        assert_eq!(listed.get(1).map(|e| e.label.as_str()), Some("New account"));
        std::fs::write(&second, b"y").unwrap();
        remember(&second, "bob");
        assert_eq!(a.fresh_path(), dir.join("profile-3.bin"));
        assert_eq!(a.path_of("profile-2.bin"), Some(second.clone()));
        assert_eq!(a.path_of("../etc/passwd"), None, "only accounts on this computer can be chosen");
        assert_eq!(a.entries(&dir.join("profile.bin")).get(1).map(|e| e.label.as_str()), Some("bob"));
        delete(&second).unwrap();
        assert!(!second.exists() && !label_file(&second).exists());
        assert_eq!(a.fresh_path(), second, "its slot is free again");
        delete(&second).unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }
}

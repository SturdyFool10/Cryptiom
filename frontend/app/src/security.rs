//! The duress password: a passphrase that, typed where the passphrase is asked for, deletes every account kept on this computer on the
//! spot, so the app is a fresh install again.
//!
//! Everything here is local. It needs no server, no network and no signed-in account, because a person being made to unlock the app
//! cannot be assumed to have either. Only a salted, slow hash of the duress password is kept (beside the profiles, so it goes with them),
//! never the password. The check always costs the same whether or not a duress password is set, so the time an unlock takes does not
//! tell anyone whether one exists.

use std::path::{Path, PathBuf};

use cryptiom_crypto_suite::passphrase::{Argon2Params, derive_key};
use cryptiom_crypto_suite::random;

/// What checking the duress password costs: 32 MiB and two passes, about a hundredth of a second on a fast computer and still well under a
/// tenth on a weak one. It is a small fraction of unlocking a profile (which the format sets at 256 MiB and three passes), so the extra
/// check cannot make signing in feel slower. It guards only a word that cannot open anything: whoever recovered it from the file could
/// avoid typing it, and that is all. (Tests use a tiny cost so they run quickly.)
#[cfg(not(test))]
const DURESS_COST: Argon2Params = Argon2Params { memory_kib: 32 * 1024, iterations: 2, parallelism: 1 };
#[cfg(test)]
const DURESS_COST: Argon2Params = Argon2Params { memory_kib: 64, iterations: 1, parallelism: 1 };

fn file(profile: &Path) -> PathBuf {
    profile.with_file_name("duress.key")
}

/// Whether a duress password is set.
pub fn is_set(profile: &Path) -> bool {
    file(profile).exists()
}

/// Sets the duress password, or removes it (`None`).
pub fn set(profile: &Path, duress: Option<&str>) -> Result<(), String> {
    let path = file(profile);
    let Some(duress) = duress else {
        return match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("could not remove the duress password: {e}")),
        };
    };
    let salt: [u8; 16] = random::array().map_err(|e| e.to_string())?;
    let hash = derive_key(duress.as_bytes(), &salt, DURESS_COST).map_err(|e| e.to_string())?;
    let mut bytes = salt.to_vec();
    bytes.extend_from_slice(&*hash);
    std::fs::write(&path, bytes).map_err(|e| format!("could not save the duress password: {e}"))
}

/// Whether `typed` is the duress password. Always does the whole slow hash, so a missing duress password takes as long as a wrong one.
pub fn is_duress(profile: &Path, typed: &str) -> bool {
    let stored = std::fs::read(file(profile)).ok().filter(|b| b.len() == 48);
    let (salt, want) = match stored.as_deref().and_then(|b| b.split_at_checked(16)) {
        Some(parts) => parts,
        None => (&[0u8; 16][..], &[0u8; 32][..]),
    };
    let Ok(got) = derive_key(typed.as_bytes(), salt, DURESS_COST) else { return false };
    let same = got.iter().zip(want).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0;
    same && stored.is_some()
}

/// Overwrites a file with zeros and deletes it. A file that is already gone is fine; one that cannot be deleted is an error.
fn shred(path: &Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::metadata(path)
        && meta.is_file()
        && let Ok(f) = std::fs::OpenOptions::new().write(true).open(path)
    {
        let _ = std::io::Write::write_all(&mut &f, &vec![0u8; usize::try_from(meta.len()).unwrap_or(0)]);
        let _ = f.sync_all();
    }
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("could not delete {}: {e}", path.display())),
    }
}

/// Deletes every account kept beside `profile` (each profile, the name remembered for the chooser, the passkey note, a half-written
/// copy) and the duress password itself. Keeps going past a file that will not delete, and reports what could not be.
pub fn wipe(profile: &Path, others: &[PathBuf]) -> Result<(), String> {
    let mut problems = Vec::new();
    for p in others.iter().map(PathBuf::as_path).chain(std::iter::once(profile)) {
        let mut tmp = p.as_os_str().to_owned();
        tmp.push(".tmp");
        for f in [p.to_path_buf(), p.with_extension("label"), p.with_extension("passkey"), PathBuf::from(tmp)] {
            if let Err(e) = shred(&f) {
                problems.push(e);
            }
        }
    }
    if let Err(e) = shred(&file(profile)) {
        problems.push(e);
    }
    if problems.is_empty() { Ok(()) } else { Err(problems.join("; ")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_duress_password_matches_and_wiping_leaves_nothing() {
        let dir = std::env::temp_dir().join(format!("cryptiom-duress-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (one, two) = (dir.join("profile.bin"), dir.join("profile-2.bin"));
        for p in [&one, &two] {
            std::fs::write(p, b"secret profile bytes").unwrap();
            std::fs::write(p.with_extension("label"), "alice").unwrap();
        }
        assert!(!is_set(&one) && !is_duress(&one, "anything"), "nothing is a duress password until one is set");
        set(&one, Some("the other word")).unwrap();
        assert!(is_set(&one));
        assert!(is_duress(&one, "the other word"));
        assert!(!is_duress(&one, "the real passphrase") && !is_duress(&one, ""));
        set(&one, None).unwrap();
        assert!(!is_set(&one) && !is_duress(&one, "the other word"));

        set(&one, Some("x marks")).unwrap();
        wipe(&one, std::slice::from_ref(&two)).unwrap();
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().collect();
        assert!(left.is_empty(), "everything is gone: {left:?}");
        std::fs::remove_dir_all(&dir).ok();
    }
}

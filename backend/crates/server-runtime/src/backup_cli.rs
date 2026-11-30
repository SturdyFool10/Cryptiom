//! Offline operator commands for backups: `backup-keygen` and `backup-verify` (RFC 0001 section 19.5).
//!
//! The backup *secret* key never needs to be on the server. `backup-verify` is run where the operator
//! keeps it: it decrypts a backup into a scratch file, checks the database inside (SQLite integrity
//! check, expected tables, row count) and deletes the scratch file. A backup you have never restored is
//! not a backup.

use std::path::Path;

use anyhow::{Context, bail};
use cryptiom_configuration::secrets;
use cryptiom_crypto_suite::hpke;

/// Makes a backup key pair: the secret goes to `secret_file` (mode 0600), the public key is printed for
/// the config's `backup_public_key`.
pub fn keygen(secret_file: &str) -> anyhow::Result<()> {
    let path = Path::new(secret_file);
    if path.exists() {
        bail!("{secret_file} already exists; refusing to overwrite a key");
    }
    let seed = secrets::load_or_create(path).context("writing the secret key")?;
    let (_, public) = hpke::derive_keypair(&seed);
    println!("secret key written to {secret_file} (keep it OFF the server)");
    println!("backup_public_key = \"{}\"", public.to_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>());
    Ok(())
}

/// Test-restores `file` into a scratch file beside it and checks it. Returns the summary line.
pub fn restore_and_check(file: &Path, secret_file: &Path, kind: &str) -> anyhow::Result<String> {
    let seed = secrets::load_or_create(secret_file).context("reading the secret key (it must already exist)")?;
    let (secret, _) = hpke::derive_keypair(&seed);
    let mut scratch = file.as_os_str().to_owned();
    scratch.push(".verify-scratch");
    let scratch = std::path::PathBuf::from(scratch);
    let result = (|| -> anyhow::Result<String> {
        let input = std::io::BufReader::new(std::fs::File::open(file).context("opening the backup")?);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let out = std::io::BufWriter::new(opts.open(&scratch).context("creating the scratch file")?);
        cryptiom_storage::backup_crypt::open(input, out, &secret).context("decrypting the backup")?;
        cryptiom_adapter_sqlite::verify_database_file(&scratch, kind).map_err(|e| anyhow::anyhow!(e.to_string()))
    })();
    let _ = std::fs::remove_file(&scratch);
    result
}

pub fn verify(file: &str, secret_file: &str, kind: &str) -> anyhow::Result<()> {
    println!("{}", restore_and_check(Path::new(file), Path::new(secret_file), kind)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::write_backup;
    use cryptiom_adapter_sqlite::SqliteStore;

    #[test]
    fn sealed_backups_restore_verify_and_refuse_the_wrong_key_or_kind() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("identity.db");
        let store = SqliteStore::open_identity(&db).unwrap();

        let key_file = dir.path().join("backup.key");
        keygen(key_file.to_str().unwrap()).unwrap();
        assert!(keygen(key_file.to_str().unwrap()).is_err(), "never overwrites a key");
        let (_, public) = hpke::derive_keypair(&secrets::load_or_create(&key_file).unwrap());

        let dest = dir.path().join("b1.sealed");
        write_backup(&store, &dest, Some(&public)).unwrap();
        assert!(write_backup(&store, &dest, Some(&public)).is_err(), "never overwrites a backup");
        assert!(!dir.path().join("b1.sealed.plain-tmp").exists(), "no plaintext copy is left behind");
        let raw = std::fs::read(&dest).unwrap();
        assert!(!raw.starts_with(b"SQLite format 3"), "the file is sealed");

        let ok = restore_and_check(&dest, &key_file, "identity").unwrap();
        assert!(ok.contains("intact"), "{ok}");
        assert!(restore_and_check(&dest, &key_file, "guild").is_err(), "an identity database is not a guild database");
        assert!(!dir.path().join("b1.sealed.verify-scratch").exists(), "scratch is cleaned up");

        let other = dir.path().join("other.key");
        keygen(other.to_str().unwrap()).unwrap();
        assert!(restore_and_check(&dest, &other, "identity").is_err(), "the wrong key cannot open it");

        let mut damaged = raw.clone();
        let n = damaged.len();
        damaged[n - 3] ^= 1;
        let bad = dir.path().join("damaged.sealed");
        std::fs::write(&bad, damaged).unwrap();
        assert!(restore_and_check(&bad, &key_file, "identity").is_err(), "damage is detected");
    }
}

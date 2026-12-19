//! The operator's local admin channel.
//!
//! One process owns each database file, so administrative actions go through the running server.
//! The channel is a Unix socket inside a mode-0700 directory: filesystem permissions are the
//! authentication, and nothing is exposed on the network. The command set is deliberately small:
//! suspend, unsuspend, delete, and realm invite codes. There is no command that replaces a
//! credential, an ARK, or a recovery kit (RFC 0001 section 7.6).

use std::path::Path;
use std::sync::Arc;

use cryptiom_adapter_sqlite::SqliteStore;
use cryptiom_core::{AccountRef, IssuerId, SubjectId, UtcMicros};
use cryptiom_guild_service::DeviceDirectory;
use cryptiom_identity_service::IdentityService;
// Only the Unix admin socket reads and writes lines; elsewhere `serve` and `send` are stubs.
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub struct AdminCtx {
    pub identity: Option<Arc<IdentityService<SqliteStore>>>,
    /// Present when this process also runs a Guild Server, so a suspension reaches it immediately.
    pub directory: Option<Arc<DeviceDirectory>>,
    /// Databases this process can snapshot, by name (`identity`, `guild`).
    pub backups: Vec<(&'static str, Arc<dyn cryptiom_storage::Backup>)>,
    /// When set, backups are sealed to this key and the plaintext copy is removed.
    pub backup_key: Option<cryptiom_crypto_suite::hpke::HpkePublicKey>,
}

fn id16(s: &str) -> Option<[u8; 16]> {
    cryptiom_core::hex::decode_array(s)
}

fn hex(b: &[u8]) -> String {
    cryptiom_core::hex::encode(b)
}

fn account(issuer: &str, subject: &str) -> Option<AccountRef> {
    Some(AccountRef::new(IssuerId::from_bytes(id16(issuer)?), SubjectId::from_bytes(id16(subject)?)))
}

/// Snapshots a database to `dest`. With a backup key the snapshot goes to a private temporary file next
/// to `dest`, is sealed into `dest`, and the plaintext is deleted; `dest` is never overwritten.
pub fn write_backup(db: &dyn cryptiom_storage::Backup, dest: &Path, key: Option<&cryptiom_crypto_suite::hpke::HpkePublicKey>) -> Result<(), String> {
    let Some(key) = key else { return db.backup_to(dest).map_err(|e| e.to_string()) };
    if dest.exists() {
        return Err("the backup destination already exists".into());
    }
    let mut tmp = dest.as_os_str().to_owned();
    tmp.push(".plain-tmp");
    let tmp = std::path::PathBuf::from(tmp);
    db.backup_to(&tmp).map_err(|e| e.to_string())?;
    let result = (|| -> std::io::Result<()> {
        let input = std::fs::File::open(&tmp)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let out = opts.open(dest)?;
        cryptiom_storage::backup_crypt::seal(std::io::BufReader::new(input), std::io::BufWriter::new(&out), key)?;
        out.sync_all()
    })();
    let _ = std::fs::remove_file(&tmp);
    if result.is_err() {
        let _ = std::fs::remove_file(dest);
    }
    result.map_err(|e| e.to_string())
}

pub use cryptiom_constants::backend::server_runtime::admin::HELP;

/// Runs one command line and returns the reply (`ok ...` or `error ...`).
pub fn handle(ctx: &AdminCtx, line: &str) -> String {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let err = |m: &str| format!("error {m}");
    match parts.as_slice() {
        ["identity", action @ ("suspend" | "unsuspend" | "delete"), issuer, subject] => {
            let (Some(identity), Some(acct)) = (&ctx.identity, account(issuer, subject)) else { return err("no identity server here, or a malformed account id") };
            let result = match *action {
                "suspend" => identity.suspend(&acct),
                "unsuspend" => identity.unsuspend(&acct),
                _ => identity.delete(&acct),
            };
            match result {
                Ok(()) => {
                    if let Some(dir) = &ctx.directory {
                        dir.set_suspended(acct, *action != "unsuspend");
                    }
                    format!("ok {action}")
                }
                Err(e) => err(&e.to_string()),
            }
        }
        ["identity", "owner", issuer, subject] => {
            let (Some(identity), Some(acct)) = (&ctx.identity, account(issuer, subject)) else { return err("no identity server here, or a malformed account id") };
            match identity.operator_transfer_owner(&acct) {
                Ok(()) => "ok the server was handed over".into(),
                Err(e) => err(&e.to_string()),
            }
        }
        ["identity", "pending"] => match ctx.identity.as_ref().map(|i| i.pending_registrations()) {
            None => err("no identity server here"),
            Some(Err(e)) => err(&e.to_string()),
            Some(Ok(list)) if list.is_empty() => "ok no registrations are waiting".into(),
            Some(Ok(list)) => format!("ok {}", list.iter().map(|(a, handle, at)| format!("{handle} {} {} requested={}", hex(a.issuer.as_bytes()), hex(a.subject.as_bytes()), at.as_unix_micros() / 1_000_000)).collect::<Vec<_>>().join("; ")),
        },
        ["identity", action @ ("approve" | "reject"), issuer, subject] => {
            let (Some(identity), Some(acct)) = (&ctx.identity, account(issuer, subject)) else { return err("no identity server here, or a malformed account id") };
            match if *action == "approve" { identity.approve_registration(&acct) } else { identity.reject_registration(&acct) } {
                Ok(()) => format!("ok {action}d"),
                Err(e) => err(&e.to_string()),
            }
        }
        ["identity", "invite", code, days, uses] => {
            let (Some(identity), Ok(days), Ok(uses)) = (&ctx.identity, days.parse::<i64>(), uses.parse::<u32>()) else { return err("usage: identity invite <code> <days> <uses>") };
            if code.len() < 8 {
                return err("invite codes must be at least 8 characters");
            }
            let expires = UtcMicros::from_unix_micros(UtcMicros::now().as_unix_micros() + days * 86_400_000_000);
            match identity.create_realm_invite(code.as_bytes(), expires, uses) {
                Ok(()) => "ok invite created".into(),
                Err(e) => err(&e.to_string()),
            }
        }
        ["backup", which, dest] => match ctx.backups.iter().find(|(n, _)| n == which) {
            None => err("no such database in this process (identity or guild)"),
            Some((_, db)) => match write_backup(db.as_ref(), Path::new(dest), ctx.backup_key.as_ref()) {
                Ok(()) => format!("ok wrote {dest}{}", if ctx.backup_key.is_some() { " (sealed to the backup key)" } else { " (UNENCRYPTED: set backup_public_key)" }),
                Err(e) => err(&e),
            },
        },
        [] => err("empty command"),
        _ => err(HELP),
    }
}

/// Serves the admin socket until the task is dropped.
#[cfg(unix)]
pub async fn serve(socket_path: &Path, ctx: Arc<AdminCtx>) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let dir = socket_path.parent().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("the admin socket path {} has no parent folder to create it in; give an absolute path", socket_path.display())))?;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let _ = std::fs::remove_file(socket_path);
    let listener = tokio::net::UnixListener::bind(socket_path)?;
    loop {
        let (stream, _) = listener.accept().await?;
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let (r, mut w) = stream.into_split();
            let mut line = String::new();
            if BufReader::new(r).read_line(&mut line).await.is_ok() {
                let reply = tokio::task::spawn_blocking(move || handle(&ctx, line.trim())).await.unwrap_or_else(|_| "error internal".into());
                let _ = w.write_all(format!("{reply}\n").as_bytes()).await;
            }
        });
    }
}

#[cfg(not(unix))]
pub async fn serve(_socket_path: &Path, _ctx: Arc<AdminCtx>) -> std::io::Result<()> {
    std::future::pending().await
}

/// Sends one command to a running server and returns its reply.
#[cfg(unix)]
pub async fn send(socket_path: &Path, command: &str) -> std::io::Result<String> {
    let stream = tokio::net::UnixStream::connect(socket_path).await?;
    let (r, mut w) = stream.into_split();
    w.write_all(format!("{command}\n").as_bytes()).await?;
    let mut reply = String::new();
    BufReader::new(r).read_line(&mut reply).await?;
    Ok(reply.trim().to_owned())
}

#[cfg(not(unix))]
pub async fn send(_socket_path: &Path, _command: &str) -> std::io::Result<String> {
    Err(std::io::Error::other("the admin socket needs a Unix platform"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_core::InstallationId;
    use cryptiom_crypto_suite::sign::SigningKey;
    use cryptiom_identity_service::{IdentityConfig, RegistrationPolicy};

    fn ctx() -> (AdminCtx, Arc<IdentityService<SqliteStore>>) {
        let svc = Arc::new(
            IdentityService::new(
                Arc::new(SqliteStore::open_identity_in_memory().unwrap()),
                IdentityConfig { password: Default::default(), realm_address: "realm.test:1".into(), realm_key: SigningKey::generate().unwrap(), installation: InstallationId::from_installation_key(b"x"), policy: RegistrationPolicy::InviteOnly },
                Arc::new(UtcMicros::now),
            )
            .unwrap(),
        );
        (AdminCtx { identity: Some(svc.clone()), directory: None, backups: vec![], backup_key: None }, svc)
    }

    #[test]
    fn the_command_set_is_small_and_validates_its_input() {
        let (c, svc) = ctx();
        assert_eq!(handle(&c, "identity invite welcome-1234 7 3"), "ok invite created");
        assert!(handle(&c, "identity invite short 7 3").starts_with("error"), "weak codes are refused");
        assert!(handle(&c, "identity invite welcome-1234 x 3").starts_with("error"));
        let unknown = format!("identity suspend {} {}", "00".repeat(16), "11".repeat(16));
        assert!(handle(&c, &unknown).starts_with("error"), "suspending an unknown account fails");
        assert!(handle(&c, "identity suspend nothex nothex").starts_with("error"));
        // Nothing resembling a credential reset, recovery override, or email command exists.
        for cmd in ["identity reset-credential a b", "identity replace-ark a b", "identity set-email a b", "identity recover a b", "identity login-as a b", ""] {
            assert!(handle(&c, cmd).starts_with("error"), "{cmd}");
        }
        let _ = (svc, HELP);
        let no_identity = AdminCtx { identity: None, directory: None, backups: vec![], backup_key: None };
        assert!(handle(&no_identity, &unknown).starts_with("error"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_socket_round_trips_and_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("admin").join("sock");
        let (c, _) = ctx();
        let s2 = sock.clone();
        let server = tokio::spawn(async move { serve(&s2, Arc::new(c)).await });
        for _ in 0..50 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(send(&sock, "identity invite another-code 1 1").await.unwrap(), "ok invite created");
        assert!(send(&sock, "bogus").await.unwrap().starts_with("error"));
        let mode = std::fs::metadata(sock.parent().unwrap()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "only the owner can reach the socket");
        server.abort();
    }
}

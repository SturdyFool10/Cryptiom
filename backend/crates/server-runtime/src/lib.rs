//! Process bootstrap shared by the Identity Server, the Guild Server, and the all-in-one binary.
//!
//! Loads keys, opens the (separate) databases, builds the private PKI, starts the TLS request APIs,
//! and runs the delivery worker. The three binaries differ only in which [`Role`] they pass.

pub mod admin;
pub mod backup_cli;
pub mod relay;
mod start;

use std::sync::Arc;

use anyhow::{Context, bail};
use adapter_sqlite::SqliteStore;
use configuration::{Config, GuildSection, IdentitySection, RealmTrust, secrets};
use shared_core::{AccountRef, IssuerId};
use crypto_suite::passphrase::Argon2Params;
use crypto_suite::sign::VerifyingKey;
use delivery::{DeliveryError, Dispatcher};
use gateway::{HttpLogSource, PinnedPeer};
use guild_service::{DeviceDirectory, LogSource, RealmPolicy};
use identity_service::IdentityService;
use storage::OutboxItem;
use tokio::sync::watch;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Identity,
    Guild,
    Both,
    /// The standalone voice media relay.
    Relay,
}

/// Proof-of-work cost for open registration. The RFC targets about ten seconds on a desktop; tune
/// with `pow_bits` in the config.
const POW_PARAMS: Argon2Params = Argon2Params { memory_kib: 64 * 1024, iterations: 2, parallelism: 1 };

struct InProcessLogs(Arc<IdentityService<SqliteStore>>);

impl LogSource for InProcessLogs {
    fn fetch(&self, account: &AccountRef) -> Option<(Vec<u8>, Vec<Vec<u8>>, bool)> {
        self.0.account_log(account).ok()
    }
}

/// Where this guild server's pings go: to the realm of each person pinged. A realm in this same process takes them directly; any other over its
/// pinned connection.
struct RealmPings {
    own: Option<Arc<IdentityService<SqliteStore>>>,
    remote: Arc<HttpLogSource>,
}

impl guild_service::PingSink for RealmPings {
    fn deliver(&self, deliveries: Vec<guild_service::Delivery>) {
        let mut by_realm: std::collections::HashMap<IssuerId, Vec<shared_pings::Parcel>> = std::collections::HashMap::new();
        for d in deliveries {
            by_realm.entry(d.account.issuer).or_default().push(shared_pings::Parcel { subject: d.account.subject, token: d.token, ping: d.ping });
        }
        for (issuer, parcels) in by_realm {
            match &self.own {
                Some(realm) if realm.issuer() == issuer => {
                    let (woken, _refused) = realm.ping_deliver(parcels);
                    for account in woken {
                        realm.wake(&account);
                    }
                }
                _ => self.remote.deliver_pings(&issuer, parcels),
            }
        }
    }
}

/// Clients pull history through the request API, so there are no live sessions to push to yet; the
/// worker still drains the outbox so it does not grow without bound and so the audience is checked.
struct PullOnly;

impl Dispatcher for PullOnly {
    fn deliver(&self, _item: &OutboxItem, _recipients: &[AccountRef]) -> Result<(), DeliveryError> {
        observability::counters::delivery("pull_only");
        Ok(())
    }
}

fn backup_key(cfg: &Config) -> anyhow::Result<Option<crypto_suite::hpke::HpkePublicKey>> {
    let Some(h) = &cfg.backup_public_key else { return Ok(None) };
    let raw: [u8; 32] = hex32(h).and_then(|v| v.try_into().ok()).context("backup_public_key is not 64 hex characters")?;
    Ok(Some(crypto_suite::hpke::HpkePublicKey::from_bytes(&raw).context("backup_public_key is not a valid key")?))
}

/// The realm address used when the operator names none: the first access name with this server's port.
fn default_realm_address(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

fn hex32(s: &str) -> Option<Vec<u8>> {
    shared_core::hex::decode(s)
}

fn realm_policy(g: &GuildSection, own: Option<(IssuerId, VerifyingKey)>) -> anyhow::Result<RealmPolicy> {
    Ok(match &g.realms {
        RealmTrust::Open { denied, .. } => {
            let mut set = std::collections::HashSet::new();
            for d in denied {
                set.insert(IssuerId::from_address(d).map_err(|e| anyhow::anyhow!("denied realm {d:?}: {e}"))?);
            }
            let mut pinned = std::collections::HashMap::new();
            // The co-located realm (all-in-one) is always known.
            if let Some((issuer, key)) = own {
                pinned.insert(issuer, key);
            }
            RealmPolicy::Open { pinned, denied: set }
        }
        RealmTrust::Allowlist { realms } => {
            let mut m = std::collections::HashMap::new();
            for r in realms {
                let issuer = IssuerId::from_address(&r.realm_address).map_err(|e| anyhow::anyhow!("realm {:?}: {e}", r.realm_address))?;
                let key: [u8; 32] = hex32(&r.public_key).and_then(|b| b.try_into().ok()).context("realm public key")?;
                m.insert(issuer, VerifyingKey::from_bytes(&key).context("realm public key is not a valid Ed25519 key")?);
            }
            // The co-located realm (all-in-one) is trusted without a config entry.
            if let Some((issuer, key)) = own {
                m.insert(issuer, key);
            }
            RealmPolicy::Allowlist(m)
        }
    })
}

/// Pins each configured Identity Server: address, root certificate and installation key.
fn pinned_peers(sources: &[configuration::IdentitySource]) -> anyhow::Result<std::collections::HashMap<IssuerId, PinnedPeer>> {
    let mut peers = std::collections::HashMap::new();
    for s in sources {
        let issuer = IssuerId::from_address(&s.realm_address).map_err(|e| anyhow::anyhow!("identity source {:?}: {e}", s.realm_address))?;
        let key: [u8; 32] = hex32(&s.installation_public_key).and_then(|b| b.try_into().ok()).context("identity source installation key")?;
        let root = std::fs::read(&s.root_cert_file).with_context(|| format!("reading {}", s.root_cert_file.display()))?;
        let addr = std::net::ToSocketAddrs::to_socket_addrs(&s.address.as_str())
            .with_context(|| format!("resolving {}", s.address))?
            .next()
            .context("identity source address resolves to nothing")?;
        let host = s.address.rsplit_once(':').map_or(s.address.as_str(), |(h, _)| h).trim_matches(['[', ']']).to_owned();
        let server_name = rustls::pki_types::ServerName::try_from(host).context("identity source host is not a valid DNS name or IP")?;
        let tls = server_pki::client_config(&rustls::pki_types::CertificateDer::from(root))?;
        peers.insert(issuer, PinnedPeer { addr, server_name, tls, installation_key: VerifyingKey::from_bytes(&key).context("installation public key")? });
    }
    Ok(peers)
}

/// Builds the pinned HTTPS log source for a standalone Guild Server from `[[guild.identity_sources]]`.
/// Answers for the co-located realm in process and for every other realm over the network.
struct InProcessThenRemote {
    own: InProcessLogs,
    remote: Arc<HttpLogSource>,
}

impl LogSource for InProcessThenRemote {
    fn fetch(&self, account: &AccountRef) -> Option<(Vec<u8>, Vec<Vec<u8>>, bool)> {
        self.own.fetch(account).or_else(|| self.remote.fetch(account))
    }
}

/// Whether a certificate name points at the local network: a private, loopback or link-local address, a bare name, or
/// one of the usual local suffixes.
fn is_local_name(host: &str) -> bool {
    let h = host.trim_matches(['[', ']']);
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local(),
            std::net::IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
        };
    }
    !h.contains('.') || [".lan", ".local", ".home", ".internal", ".localdomain"].iter().any(|s| h.ends_with(s))
}

fn http_sources(g: &GuildSection) -> anyhow::Result<HttpLogSource> {
    Ok(HttpLogSource::new(pinned_peers(&g.identity_sources)?, tokio::runtime::Handle::current()))
}

use constants::backend::server_runtime::BACKUP_USAGE;

/// Shared `main`: `binary [config.toml]` runs the server; `binary admin <command...>` talks to a
/// running one through its admin socket (config path from `CRYPTIOM_CONFIG`, default `cryptiom.toml`).
pub async fn main_entry(role: Role) -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config_path = |p: Option<&String>| p.cloned().or_else(|| std::env::var("CRYPTIOM_CONFIG").ok()).unwrap_or_else(|| "cryptiom.toml".into());
    match args.first().map(String::as_str) {
        Some("backup-keygen") => return backup_cli::keygen(args.get(1).context("usage: backup-keygen <new-secret-key-file>")?),
        Some("backup-verify") => {
            let (file, key, kind) = (args.get(1), args.get(2), args.get(3));
            return backup_cli::verify(file.context(BACKUP_USAGE)?, key.context(BACKUP_USAGE)?, kind.context(BACKUP_USAGE)?);
        }
        _ => {}
    }
    if args.first().map(String::as_str) == Some("admin") {
        let cfg = Config::parse(&std::fs::read_to_string(config_path(None))?)?;
        let reply = admin::send(&cfg.admin_socket(), &args.get(1..).unwrap_or_default().join(" ")).await.context("is the server running? (the admin socket is unreachable)")?;
        println!("{reply}");
        return if reply.starts_with("ok") { Ok(()) } else { Err(anyhow::anyhow!("command failed")) };
    }
    let cfg = Config::parse(&std::fs::read_to_string(config_path(args.first()))?)?;
    run(cfg, role).await
}

/// Does what every server does before its parts start: its data folder, its logging, and the key its databases are encrypted under.
fn prepare_process(cfg: &Config) -> anyhow::Result<()> {
    std::fs::create_dir_all(&cfg.data_dir).context("creating data_dir")?;
    observability::init_logging(&cfg.logging.level);
    // Database files encrypted under the operator's key, when there is one: and never carried on without it in a build that cannot (see `adapter-sqlite::encryption`).
    if let Some(key) = secrets::database_key_from_env().context("reading the database key")? {
        adapter_sqlite::set_database_key(&key).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    Ok(())
}

/// The parts of the configuration this role runs: its identity section and/or its guild section, which must be there.
fn sections_for(cfg: &Config, role: Role) -> anyhow::Result<(Option<IdentitySection>, Option<GuildSection>)> {
    let want_identity = matches!(role, Role::Identity | Role::Both);
    let want_guild = matches!(role, Role::Guild | Role::Both);
    let identity_cfg = cfg.identity.clone().filter(|_| want_identity);
    let guild_cfg = cfg.guild.clone().filter(|_| want_guild);
    if (want_identity && identity_cfg.is_none()) || (want_guild && guild_cfg.is_none()) {
        bail!("this binary needs its section ([identity] and/or [guild]) in the config");
    }
    Ok((identity_cfg, guild_cfg))
}

pub async fn run(cfg: Config, role: Role) -> anyhow::Result<()> {
    prepare_process(&cfg)?;
    if matches!(role, Role::Relay) {
        return relay::run(cfg).await;
    }
    let (identity_cfg, guild_cfg) = sections_for(&cfg, role)?;
    let inst = start::Installation::prepare(&cfg)?;
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut tasks = start::Tasks::new();
    let mut backups: start::Backups = vec![];
    let mut identity_svc = None;
    let mut directory: Option<Arc<DeviceDirectory>> = None;
    if let Some(section) = identity_cfg {
        identity_svc = Some(start::identity::start(&cfg, &inst, section, &mut tasks, &stop_rx, &mut backups).await?);
    }
    if let Some(section) = guild_cfg {
        directory = Some(start::guild::start(&cfg, &inst, section, &identity_svc, &mut tasks, &stop_rx, &mut backups).await?);
    }
    start::renew_certificate(&mut tasks, &stop_rx, &inst);
    // The operator's admin socket.
    {
        let ctx = Arc::new(admin::AdminCtx { identity: identity_svc.clone(), directory, backups, backup_key: backup_key(&cfg)? });
        let path = cfg.admin_socket();
        tasks.spawn(async move { admin::serve(&path, ctx).await });
    }

    tracing::info!("ready; press Ctrl-C to stop");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        done = tasks.join_next() => { if let Some(r) = done { r.context("a server task stopped")??; } }
    }
    let _ = stop_tx.send(true);
    while tasks.join_next().await.is_some() {}
    Ok(())
}

#[cfg(test)]
mod lan_tests {
    use super::is_local_name;

    #[test]
    fn local_names_are_recognised() {
        for h in ["192.168.1.10", "10.0.0.5", "172.16.3.4", "127.0.0.1", "fd00::1", "chat", "nas.lan", "box.local", "[fe80::1]"] {
            assert!(is_local_name(h), "{h}");
        }
        for h in ["203.0.113.7", "chat.example.org", "me.duckdns.org", "2001:db8::1"] {
            assert!(!is_local_name(h), "{h}");
        }
    }
}

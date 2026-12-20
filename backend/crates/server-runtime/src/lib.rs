//! Process bootstrap shared by the Identity Server, the Guild Server, and the all-in-one binary.
//!
//! Loads keys, opens the (separate) databases, builds the private PKI, starts the TLS request APIs,
//! and runs the delivery worker. The three binaries differ only in which [`Role`] they pass.

pub mod admin;
pub mod backup_cli;
pub mod relay;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use cryptiom_adapter_local_eventing::LocalBus;
use cryptiom_adapter_sqlite::SqliteStore;
use cryptiom_configuration::{Config, GuildSection, IdentitySection, RealmTrust, Registration, Tls, secrets};
use cryptiom_core::{AccountRef, IssuerId, UtcMicros};
use cryptiom_crypto_suite::passphrase::Argon2Params;
use cryptiom_crypto_suite::sign::{SigningKey, VerifyingKey};
use cryptiom_delivery::{DeliveryError, DeliveryWorker, Dispatcher};
use cryptiom_gateway::{GatewayState, HttpFederation, HttpLogSource, IdentityState, PinnedPeer, PolicyInfo, identity_router, policy_document, serve, serve_router};
use cryptiom_guild_service::{DeviceDirectory, GuildService, GuildServiceConfig, LogSource, RealmPolicy};
use cryptiom_identity_service::{IdentityConfig, IdentityService, RegistrationPolicy};
use cryptiom_server_pki::{PrivateCa, SwappableCert, load_public_leaf, server_config_swappable};
use cryptiom_server_trust::{InstallationKey, fingerprint};
use cryptiom_storage::{Outbox, OutboxItem};
use tokio::net::TcpListener;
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

impl cryptiom_guild_service::PingSink for RealmPings {
    fn deliver(&self, deliveries: Vec<cryptiom_guild_service::Delivery>) {
        let mut by_realm: std::collections::HashMap<IssuerId, Vec<cryptiom_pings::Parcel>> = std::collections::HashMap::new();
        for d in deliveries {
            by_realm.entry(d.account.issuer).or_default().push(cryptiom_pings::Parcel { subject: d.account.subject, token: d.token, ping: d.ping });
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
        cryptiom_observability::counters::delivery("pull_only");
        Ok(())
    }
}

fn backup_key(cfg: &Config) -> anyhow::Result<Option<cryptiom_crypto_suite::hpke::HpkePublicKey>> {
    let Some(h) = &cfg.backup_public_key else { return Ok(None) };
    let raw: [u8; 32] = hex32(h).and_then(|v| v.try_into().ok()).context("backup_public_key is not 64 hex characters")?;
    Ok(Some(cryptiom_crypto_suite::hpke::HpkePublicKey::from_bytes(&raw).context("backup_public_key is not a valid key")?))
}

/// The realm address used when the operator names none: the first access name with this server's port.
fn default_realm_address(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

fn hex32(s: &str) -> Option<Vec<u8>> {
    cryptiom_core::hex::decode(s)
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
fn pinned_peers(sources: &[cryptiom_configuration::IdentitySource]) -> anyhow::Result<std::collections::HashMap<IssuerId, PinnedPeer>> {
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
        let tls = cryptiom_server_pki::client_config(&rustls::pki_types::CertificateDer::from(root))?;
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

use cryptiom_constants::backend::server_runtime::BACKUP_USAGE;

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

pub async fn run(cfg: Config, role: Role) -> anyhow::Result<()> {
    std::fs::create_dir_all(&cfg.data_dir).context("creating data_dir")?;
    cryptiom_observability::init_logging(&cfg.logging.level);
    // Database files encrypted under the operator's key, when there is one: and never carried on without it in a build that cannot (see `adapter-sqlite::encryption`).
    if let Some(key) = secrets::database_key_from_env().context("reading the database key")? {
        cryptiom_adapter_sqlite::set_database_key(&key).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    if matches!(role, Role::Relay) {
        return relay::run(cfg).await;
    }
    let tls_cfg = cfg.tls.clone();
    let want_identity = matches!(role, Role::Identity | Role::Both);
    let want_guild = matches!(role, Role::Guild | Role::Both);
    let identity_cfg = cfg.identity.clone().filter(|_| want_identity);
    let guild_cfg = cfg.guild.clone().filter(|_| want_guild);
    if (want_identity && identity_cfg.is_none()) || (want_guild && guild_cfg.is_none()) {
        bail!("this binary needs its section ([identity] and/or [guild]) in the config");
    }

    // One Installation Key per installation; the CA root is derived from it, so a restart keeps every pin valid.
    let key_bytes = secrets::load_or_create(&cfg.installation_key_file())?;
    let installation = InstallationKey::from_bytes(&key_bytes);
    let ca = PrivateCa::new(&installation)?;
    // One certificate for both servers, swapped in place on renewal so nothing restarts.
    let cert = match &tls_cfg {
        Tls::Private { hosts } => {
            let refs: Vec<&str> = hosts.iter().map(String::as_str).collect();
            SwappableCert::new(ca.issue_leaf(&refs, 30)?)?
        }
        Tls::Public { cert_file, key_file, .. } => SwappableCert::new(load_public_leaf(cert_file, key_file)?)?,
    };
    let tls = server_config_swappable(cert.clone())?;
    let (stop_tx, stop_rx) = watch::channel(false);
    let ip_secret: [u8; 32] = cryptiom_crypto_suite::random::array()?;
    if matches!(&cfg.tls, Tls::Private { .. }) {
        std::fs::write(cfg.data_dir.join("root.der"), ca.root_der().as_ref())?;
    }
    println!("installation id : {}", installation.installation_id());
    println!("fingerprint     : {}", fingerprint(&installation.public()));
    match &cfg.tls {
        Tls::Private { .. } => println!("pin this root   : {}", cfg.data_dir.join("root.der").display()),
        Tls::Public { .. } => println!("TLS trust       : public certificate and operating-system trust roots"),
    }
    // Every name the certificate covers is advertised, in the order listed: put the local address first and the public
    // one after it, and a person on the home network and a person outside both get in with the same link.
    let enroll_hosts: Vec<String> = match &cfg.tls {
        Tls::Private { hosts } | Tls::Public { hosts, .. } if !hosts.is_empty() => hosts.clone(),
        _ => vec!["localhost".into()],
    };
    let with_port = |port: u16| enroll_hosts.iter().map(|h| if h.contains(':') && !h.starts_with('[') { format!("[{h}]:{port}") } else { format!("{h}:{port}") }).collect::<Vec<_>>().join(",");
    let enroll = |addr: std::net::SocketAddr| cryptiom_pinned_tls::enroll::Enrollment {
        address: with_port(addr.port()),
        installation_key: installation.public().to_bytes(),
        root_der: if matches!(&cfg.tls, Tls::Public { .. }) { vec![] } else { ca.root_der().as_ref().to_vec() },
    }.to_link();

    let mut tasks = tokio::task::JoinSet::new();
    let mut identity_svc = None;
    let mut backups: Vec<(&'static str, Arc<dyn cryptiom_storage::Backup>)> = vec![];
    let mut directory: Option<Arc<DeviceDirectory>> = None;

    if let Some(IdentitySection { listen, realm_address, registration, peers, passkeys }) = identity_cfg {
        let realm_key = SigningKey::from_bytes(&secrets::load_or_create(&cfg.realm_key_file())?);
        let policy = match registration {
            Registration::InviteOnly => RegistrationPolicy::InviteOnly,
            Registration::Open { pow_bits, per_prefix_per_day } => RegistrationPolicy::Open { pow_bits, pow_params: POW_PARAMS, per_prefix_per_day },
            Registration::Approval { pow_bits, per_prefix_per_day, max_pending } => RegistrationPolicy::Approval { pow_bits, pow_params: POW_PARAMS, per_prefix_per_day, max_pending },
        };
        let registration_info = match &policy {
            RegistrationPolicy::InviteOnly => cryptiom_gateway::RegistrationInfo { mode: "invite-only", pow_bits: 0, pow_memory_kib: 0, pow_iterations: 0, pow_parallelism: 0 },
            RegistrationPolicy::Open { pow_bits, pow_params, .. } => cryptiom_gateway::RegistrationInfo { mode: "open", pow_bits: *pow_bits, pow_memory_kib: pow_params.memory_kib, pow_iterations: pow_params.iterations, pow_parallelism: pow_params.parallelism },
            RegistrationPolicy::Approval { pow_bits, pow_params, .. } => cryptiom_gateway::RegistrationInfo { mode: "approval", pow_bits: *pow_bits, pow_memory_kib: pow_params.memory_kib, pow_iterations: pow_params.iterations, pow_parallelism: pow_params.parallelism },
        };
        let identity_store = Arc::new(SqliteStore::open_identity(&cfg.identity_db())?);
        backups.push(("identity", identity_store.clone()));
        let svc = Arc::new(IdentityService::new(
            identity_store,
            IdentityConfig { password: Default::default(), realm_address: realm_address.unwrap_or_else(|| default_realm_address(enroll_hosts.first().map_or("localhost", String::as_str), listen.port())), realm_key, installation: installation.installation_id(), policy },
            Arc::new(UtcMicros::now),
        ).map_err(|e| anyhow::anyhow!("{e}"))?);
        // Every identity console says who runs the server, and a brand-new server hands out its one-time setup code.
        println!("admin           : the first user to register on this identity server is given admin rights over it");
        match svc.arm_setup_code().map_err(|e| anyhow::anyhow!("{e}"))? {
            Some(code) => {
                println!("setup code      : {code}");
                println!("                  (give this to the person who will run the server; it is needed to make the first account, and stops working once");
                println!("                  that account exists. After that, only codes the admin makes let anyone else register on an invite-only server.)");
            }
            None => println!("setup code      : not needed (this server already has accounts)"),
        }
        println!("realm address   : {} (the name this realm is known by; accounts are numbers @ this address)", svc.realm_address());
        println!("realm issuer    : {}", svc.issuer());
        println!("realm public key: {}", svc.realm_public_key().to_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>());
        let listener = TcpListener::bind(listen).await.with_context(|| format!("binding identity listener {listen}"))?;
        println!("identity server : https://{}", listener.local_addr()?);
        println!("port forward    : tcp {} (identity)", listener.local_addr()?.port());
        println!("enroll (identity): {}", enroll(listener.local_addr()?));
        // Everything a standalone Guild Server needs to trust this realm, ready to copy (public values only).
        let guild_conf = format!(
            "# Generated by the Identity Server at {data}.\n# A Guild Server for the people of this realm, on this machine or any machine that can reach it. Copy this file to\n# that machine, adjust the two marked values, and start `guild-server guild-server.toml`. The link below carries the\n# realm's addresses, key and certificate, so nothing else needs copying, and the two servers can start in any order.\nprofile = \"{profile}\"\ndata_dir = \"./guild-data\"   # ADJUST: where the guild server keeps its data (a different folder from this realm's)\n\n[tls]\nmode = \"private\"\n# ADJUST: the names or IPs people use to reach the guild server, the local one first. On this same machine these\n# are the same as the realm's.\nhosts = [{hosts}]\n\n[guild]\nlisten = \"0.0.0.0:7443\"\n# Every realm is welcome except the ones listed here (by realm address).\nrealms = {{ policy = \"open\", denied = [] }}\n# This realm, learned by the link its Identity Server prints. Add other realms you want known from the start.\nrealm_links = [\"{link}\"]\n",
            data = cfg.data_dir.display(),
            profile = match cfg.profile { cryptiom_configuration::Profile::Personal => "personal", _ => "small-community" },
            hosts = enroll_hosts.iter().map(|h| format!("\"{h}\"")).collect::<Vec<_>>().join(", "),
            link = enroll(listener.local_addr()?),
        );
        std::fs::write(cfg.data_dir.join("guild-server.toml"), guild_conf).context("writing guild-server.toml")?;
        println!("guild setup     : {} (copy it and root.der to the guild server)", cfg.data_dir.join("guild-server.toml").display());
        let state = Arc::new(IdentityState::new(svc.clone(), InstallationKey::from_bytes(&key_bytes), Arc::new(policy_document(&PolicyInfo { log_ip_prefixes: cfg.logging.log_ip_prefixes, registration: Some(registration_info), ..Default::default() }))));
        tasks.spawn(serve_router(listener, tls.clone(), identity_router(state), Arc::new(InstallationKey::from_bytes(&key_bytes)), ip_secret, Arc::new(|_| {}), stop_rx.clone()));
        // What the team chose in Settings last time wins over the file; until they choose, the file stands.
        svc.init_passkeys(passkeys.map(|p| cryptiom_auth_passkey::RelyingParty { rp_id: p.rp_id, origins: p.origins })).map_err(|e| anyhow::anyhow!("{e}"))?;
        match svc.passkey_relying_party() {
            Some(rp) => println!("passkeys        : on, for {} (the admin can change this in Settings, Identity Server)", rp.rp_id),
            None => println!("passkeys        : off (the admin can turn them on in Settings, Identity Server, or with [identity.passkeys] in the configuration file)"),
        }
        // Direct messages to and from other realms.
        if !peers.is_empty() {
            let fed = Arc::new(HttpFederation::new(pinned_peers(&peers)?, tokio::runtime::Handle::current()));
            svc.enable_federation(cryptiom_identity_service::dm::Federation { installation_key: InstallationKey::from_bytes(&key_bytes), peers: fed.clone(), out: fed });
            println!("dm federation  : {} peer realm(s)", peers.len());
        }
        // Relay retries every few seconds; expired mail is swept hourly.
        {
            let (svc, mut stop) = (svc.clone(), stop_rx.clone());
            tasks.spawn(async move {
                let mut sweeps = 0u32;
                loop {
                    tokio::select! {
                        _ = stop.changed() => return Ok(()),
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {
                            let s = svc.clone();
                            if let Ok(stats) = tokio::task::spawn_blocking(move || s.pump_outbound()).await
                                && stats.dead > 0
                            {
                                tracing::error!(dead = stats.dead, "direct messages could not be relayed and were parked");
                            }
                            sweeps += 1;
                            if sweeps.is_multiple_of(720) {
                                let s = svc.clone();
                                let _ = tokio::task::spawn_blocking(move || s.dm_sweep()).await;
                            }
                        }
                    }
                }
            });
        }
        identity_svc = Some(svc);
    }

    if let Some(g) = guild_cfg {
        let dir = Arc::new(DeviceDirectory::new(realm_policy(&g, identity_svc.as_ref().map(|i| (i.issuer(), i.realm_public_key())))?, Arc::new(UtcMicros::now)));
        let store = Arc::new(SqliteStore::open_guild(&cfg.guild_db())?);
        backups.push(("guild", store.clone()));
        let bus = LocalBus::new(1024);
        let bus_for_ws = bus.clone();
        let svc = Arc::new(GuildService::new(store.clone(), Arc::new(bus), dir, GuildServiceConfig { installation_key: InstallationKey::from_bytes(&key_bytes) }));
        // Anyone in a call who has stopped sending heartbeats (a closed or crashed app) is dropped from it, and everyone watching is told.
        {
            let (svc, mut stop) = (svc.clone(), stop_rx.clone());
            tasks.spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop.changed() => return Ok(()),
                        _ = tokio::time::sleep(Duration::from_secs(cryptiom_constants::backend::guild_service::voice::SWEEP_SECS)) => {
                            let s = svc.clone();
                            if let Ok(dropped) = tokio::task::spawn_blocking(move || s.sweep_voice()).await
                                && dropped > 0
                            {
                                tracing::info!(dropped, "people with no heartbeat were taken out of their calls");
                            }
                        }
                    }
                }
            });
        }
        // Messages in channels that expire are looked for, now and then (see `GuildService::sweep_expired`: it decides which channels are due, so this only has to ask).
        {
            let (svc, mut stop) = (svc.clone(), stop_rx.clone());
            tasks.spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop.changed() => return Ok(()),
                        _ = tokio::time::sleep(Duration::from_secs(cryptiom_constants::backend::guild_service::expiry::TICK_SECS)) => {
                            let s = svc.clone();
                            if let Ok(removed) = tokio::task::spawn_blocking(move || s.sweep_expired()).await
                                && removed > 0
                            {
                                tracing::info!(removed, "messages expired and were deleted");
                            }
                        }
                    }
                }
            });
        }
        if g.recovery_minutes > 0 {
            svc.enter_recovery(std::time::Duration::from_secs(u64::from(g.recovery_minutes) * 60));
            println!("recovery        : accepting only events signed before now, and no new messages, for {} minutes (restored from a backup)", g.recovery_minutes);
        }
        if let Some(m) = &g.media_relay {
            let raw: [u8; 32] = hex32(&m.public_key).and_then(|v| v.try_into().ok()).context("guild.media_relay.public_key is not 64 hex characters")?;
            let public_key = cryptiom_crypto_suite::hpke::HpkePublicKey::from_bytes(&raw).context("guild.media_relay.public_key is not a valid key")?;
            svc.enable_media_relay(cryptiom_guild_service::MediaRelayInfo { address: m.address.clone(), public_key });
        }
        // One process, one config: run the media relay here too, and point this server at it.
        if g.media_relay.is_none() && cfg.relay.is_some() {
            let own = InstallationKey::from_bytes(&key_bytes).public();
            let (relay_core, listen) = relay::build_with(&cfg, &[own])?;
            let socket = tokio::net::UdpSocket::bind(listen).await.with_context(|| format!("binding relay socket {listen}"))?;
            let port = socket.local_addr()?.port();
            svc.enable_media_relay(cryptiom_guild_service::MediaRelayInfo { address: with_port(port), public_key: relay_core.public_key() });
            println!("voice relay     : udp://{} (in this process)", socket.local_addr()?);
            println!("port forward    : udp {port} (voice)");
            let mut stop = stop_rx.clone();
            tasks.spawn(async move { relay::serve(socket, relay_core, async move { let _ = stop.changed().await; }).await.map_err(std::io::Error::other) });
        }
        let mut state = GatewayState::new(svc.clone(), InstallationKey::from_bytes(&key_bytes)).with_events(Arc::new(move || bus_for_ws.subscribe()));
        let open_realms = match &g.realms {
            RealmTrust::Open { allow_private_addresses, .. } => Some(allow_private_addresses.unwrap_or_else(|| enroll_hosts.iter().all(|h| is_local_name(h)))),
            RealmTrust::Allowlist { .. } => None,
        };
        let remote = Arc::new(http_sources(&g)?.allow_private_addresses(open_realms == Some(true)));
        if open_realms == Some(true) {
            println!("realms          : this server will also learn realms on private networks");
        }
        for link in g.realm_links.clone() {
            let (source, dir, mut stop) = (remote.clone(), svc.directory_arc(), stop_rx.clone());
            // Detached: it ends when it succeeds, and a finished task in `tasks` would stop the whole server.
            tokio::spawn(async move {
                loop {
                    let (s, d, l) = (source.clone(), dir.clone(), link.clone());
                    match tokio::task::spawn_blocking(move || s.introduce(&l, |address, key| d.introduce_realm(address, key).is_ok())).await {
                        Ok(Ok(issuer)) => {
                            tracing::info!(realm = %issuer, "learned a realm from its link");
                            return;
                        }
                        Ok(Err(e)) => tracing::warn!(error = %e, "could not learn a realm from its link yet; retrying"),
                        Err(_) => {}
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                        _ = stop.changed() => return,
                    }
                }
            });
        }
        svc.set_ping_sink(Arc::new(RealmPings { own: identity_svc.clone(), remote: remote.clone() }));
        match &identity_svc {
            // The co-located realm answers in process; any other realm over the network.
            Some(i) if open_realms.is_some() => state = state.with_log_source(Arc::new(InProcessThenRemote { own: InProcessLogs(i.clone()), remote: remote.clone() })),
            Some(i) => state = state.with_log_source(Arc::new(InProcessLogs(i.clone()))),
            None => state = state.with_log_source(remote.clone()),
        }
        if open_realms.is_some() {
            state = state.with_introductions(remote);
        }
        let realm_kind = if matches!(g.realms, RealmTrust::Open { .. }) { "open" } else { "allowlist" };
        state = state.with_policy(policy_document(&PolicyInfo { log_ip_prefixes: cfg.logging.log_ip_prefixes, realm_policy: realm_kind, ..Default::default() }));
        directory = Some(svc.directory_arc());
        let listener = TcpListener::bind(g.listen).await.with_context(|| format!("binding guild listener {}", g.listen))?;
        println!("guild server    : https://{}", listener.local_addr()?);
        println!("port forward    : tcp {} (guild)", listener.local_addr()?.port());
        let own_key: String = installation.public().to_bytes().iter().map(|x| format!("{x:02x}")).collect();
        println!("guild public key: {own_key}   (a standalone voice relay lists this in trusted_guilds)");
        let relay_conf = format!(
            "# Generated by the Guild Server at {data}.\n# A standalone voice relay for this guild server: copy to the relay host, adjust, and start `voice-relay relay.toml`.\nprofile = \"personal\"\ndata_dir = \"./relay-data\"   # ADJUST\n\n[tls]\nmode = \"private\"\nhosts = [\"RELAY-HOST\"]   # ADJUST (unused by the relay itself, required by the config format)\n\n[relay]\nlisten = \"0.0.0.0:7444\"   # UDP\ntrusted_guilds = [\"{own_key}\"]\n",
            data = cfg.data_dir.display(),
        );
        std::fs::write(cfg.data_dir.join("relay.toml"), relay_conf).context("writing relay.toml")?;
        println!("enroll (guild)   : {}", enroll(listener.local_addr()?));
        tasks.spawn(serve(listener, tls.clone(), Arc::new(state), Arc::new(InstallationKey::from_bytes(&key_bytes)), ip_secret, stop_rx.clone()));

        // Delivery worker: claims outbox items, rechecks who may read, and retries or dead-letters failures.
        let mut stop = stop_rx.clone();
        tasks.spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.changed() => return Ok(()),
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {
                        let (store, svc) = (store.clone(), svc.clone());
                        let report = tokio::task::spawn_blocking(move || {
                            DeliveryWorker { outbox: &*store as &dyn Outbox, audience: &*svc, dispatcher: &PullOnly, lease_secs: 30 }.run_once(UtcMicros::now().as_unix_micros(), 100)
                        })
                        .await;
                        if let Ok(Ok(r)) = report
                            && r.dead_lettered > 0
                        {
                            tracing::error!(dead_lettered = r.dead_lettered, "messages were dead-lettered");
                        }
                    }
                }
            }
        });
    }

    // Certificate renewal: private leaves are reissued daily (they live 30 days); public certificates are re-read hourly.
    {
        let (cert, tls_cfg, mut stop) = (cert.clone(), tls_cfg.clone(), stop_rx.clone());
        tasks.spawn(async move {
            let period = if matches!(tls_cfg, Tls::Private { .. }) { Duration::from_secs(24 * 3600) } else { Duration::from_secs(3600) };
            loop {
                tokio::select! {
                    _ = stop.changed() => return Ok(()),
                    _ = tokio::time::sleep(period) => {
                        let leaf = match &tls_cfg {
                            Tls::Private { hosts } => ca.issue_leaf(&hosts.iter().map(String::as_str).collect::<Vec<_>>(), 30),
                            Tls::Public { cert_file, key_file, .. } => load_public_leaf(cert_file, key_file),
                        };
                        match leaf.and_then(|l| cert.replace(l)) {
                            Ok(()) => tracing::info!("TLS certificate renewed"),
                            Err(e) => tracing::error!(error = %e, "TLS certificate renewal failed; keeping the current one"),
                        }
                    }
                }
            }
        });
    }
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

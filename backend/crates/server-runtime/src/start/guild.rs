//! The Guild Server's part of a running server: its database and service, the jobs beside it, the media relay, the gateway and its listener.

use std::sync::Arc;
use std::time::Duration;

use adapter_local_eventing::LocalBus;
use adapter_sqlite::SqliteStore;
use anyhow::Context;
use configuration::{Config, GuildSection, RealmTrust};
use delivery::DeliveryWorker;
use gateway::{GatewayState, HttpLogSource, PolicyInfo, policy_document, serve};
use guild_service::{DeviceDirectory, GuildService, GuildServiceConfig};
use identity_service::IdentityService;
use server_trust::InstallationKey;
use shared_core::UtcMicros;
use storage::Outbox;
use tokio::net::TcpListener;
use tokio::sync::watch;

use super::{Backups, Installation, Tasks, every};
use crate::{InProcessLogs, InProcessThenRemote, PullOnly, RealmPings, hex32, http_sources, is_local_name, realm_policy, relay};

type Identity = Option<Arc<IdentityService<SqliteStore>>>;

/// The guild service over its own database (which is listed for backup), and the bus its events travel on.
fn open_service(cfg: &Config, inst: &Installation, g: &GuildSection, identity_svc: &Identity, backups: &mut Backups) -> anyhow::Result<(Arc<GuildService<SqliteStore>>, Arc<SqliteStore>, LocalBus)> {
    let key_bytes = inst.key_bytes;
    let dir = Arc::new(DeviceDirectory::new(realm_policy(&g, identity_svc.as_ref().map(|i| (i.issuer(), i.realm_public_key())))?, Arc::new(UtcMicros::now)));
    let store = Arc::new(SqliteStore::open_guild(&cfg.guild_db())?);
    backups.push(("guild", store.clone()));
    let bus = LocalBus::new(1024);
    let bus_for_ws = bus.clone();
    let svc = Arc::new(GuildService::new(store.clone(), Arc::new(bus), dir, GuildServiceConfig { installation_key: InstallationKey::from_bytes(&key_bytes) }));
    Ok((svc, store, bus_for_ws))
}

/// Anyone in a call who has stopped sending heartbeats (a closed or crashed app) is dropped from it, and everyone watching is told.
fn spawn_voice_sweep(tasks: &mut Tasks, stop: &watch::Receiver<bool>, svc: Arc<GuildService<SqliteStore>>) {
    every(tasks, stop.clone(), Duration::from_secs(constants::backend::guild_service::voice::SWEEP_SECS), move || {
        let s = svc.clone();
        async move {
            if let Ok(dropped) = tokio::task::spawn_blocking(move || s.sweep_voice()).await
                && dropped > 0
            {
                tracing::info!(dropped, "people with no heartbeat were taken out of their calls");
            }
        }
    });
}

/// Messages in channels that expire are looked for, now and then (see `GuildService::sweep_expired`: it decides which channels are due, so this only has to ask).
fn spawn_expiry_sweep(tasks: &mut Tasks, stop: &watch::Receiver<bool>, svc: Arc<GuildService<SqliteStore>>) {
    every(tasks, stop.clone(), Duration::from_secs(constants::backend::guild_service::expiry::TICK_SECS), move || {
        let s = svc.clone();
        async move {
            if let Ok(removed) = tokio::task::spawn_blocking(move || s.sweep_expired()).await
                && removed > 0
            {
                tracing::info!(removed, "messages expired and were deleted");
            }
        }
    });
}

/// Delivery worker: claims outbox items, rechecks who may read, and retries or dead-letters failures.
fn spawn_delivery(tasks: &mut Tasks, stop: &watch::Receiver<bool>, store: Arc<SqliteStore>, svc: Arc<GuildService<SqliteStore>>) {
    every(tasks, stop.clone(), Duration::from_millis(500), move || {
        let (store, svc) = (store.clone(), svc.clone());
        async move {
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
    });
}

/// A restored server takes no new messages for a while.
fn enter_recovery(svc: &GuildService<SqliteStore>, g: &GuildSection) {
    if g.recovery_minutes > 0 {
        svc.enter_recovery(std::time::Duration::from_secs(u64::from(g.recovery_minutes) * 60));
        println!("recovery        : accepting only events signed before now, and no new messages, for {} minutes (restored from a backup)", g.recovery_minutes);
    }
}

/// The voice media relay: the one the operator named, or (one process, one config) one run here too and this server pointed at it.
async fn set_up_media_relay(cfg: &Config, inst: &Installation, g: &GuildSection, svc: &GuildService<SqliteStore>, tasks: &mut Tasks, stop: &watch::Receiver<bool>) -> anyhow::Result<()> {
    let (key_bytes, stop_rx) = (inst.key_bytes, stop.clone());
    let with_port = |port: u16| inst.with_port(port);
    if let Some(m) = &g.media_relay {
        let raw: [u8; 32] = hex32(&m.public_key).and_then(|v| v.try_into().ok()).context("guild.media_relay.public_key is not 64 hex characters")?;
        let public_key = crypto_suite::hpke::HpkePublicKey::from_bytes(&raw).context("guild.media_relay.public_key is not a valid key")?;
        svc.enable_media_relay(guild_service::MediaRelayInfo { address: m.address.clone(), public_key });
    }
    // One process, one config: run the media relay here too, and point this server at it.
    if g.media_relay.is_none() && cfg.relay.is_some() {
        let own = InstallationKey::from_bytes(&key_bytes).public();
        let (relay_core, listen) = relay::build_with(&cfg, &[own])?;
        let socket = tokio::net::UdpSocket::bind(listen).await.with_context(|| format!("binding relay socket {listen}"))?;
        let port = socket.local_addr()?.port();
        svc.enable_media_relay(guild_service::MediaRelayInfo { address: with_port(port), public_key: relay_core.public_key() });
        println!("voice relay     : udp://{} (in this process)", socket.local_addr()?);
        println!("port forward    : udp {port} (voice)");
        let mut stop = stop_rx.clone();
        tasks.spawn(async move { relay::serve(socket, relay_core, async move { let _ = stop.changed().await; }).await.map_err(std::io::Error::other) });
    }
    Ok(())
}

/// Learns each realm named by a link in the configuration, retrying until it has.
fn learn_realms(g: &GuildSection, remote: &Arc<HttpLogSource>, svc: &GuildService<SqliteStore>, stop: &watch::Receiver<bool>) {
    let stop_rx = stop;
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
}

/// The gateway over the guild service: which realms it learns logs from (the one in this process answers directly), and the policy it publishes.
fn gateway_state(cfg: &Config, inst: &Installation, g: &GuildSection, svc: &Arc<GuildService<SqliteStore>>, bus_for_ws: LocalBus, identity_svc: &Identity, stop: &watch::Receiver<bool>) -> anyhow::Result<GatewayState<SqliteStore>> {
    let (key_bytes, enroll_hosts) = (inst.key_bytes, &inst.enroll_hosts);
    let mut state = GatewayState::new(svc.clone(), InstallationKey::from_bytes(&key_bytes)).with_events(Arc::new(move || bus_for_ws.subscribe()));
    let open_realms = match &g.realms {
        RealmTrust::Open { allow_private_addresses, .. } => Some(allow_private_addresses.unwrap_or_else(|| enroll_hosts.iter().all(|h| is_local_name(h)))),
        RealmTrust::Allowlist { .. } => None,
    };
    let remote = Arc::new(http_sources(&g)?.allow_private_addresses(open_realms == Some(true)));
    if open_realms == Some(true) {
        println!("realms          : this server will also learn realms on private networks");
    }
    learn_realms(g, &remote, svc, stop);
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
    Ok(state)
}

/// What a standalone voice relay for this guild server needs, ready to copy.
fn write_relay_setup(cfg: &Config, inst: &Installation) -> anyhow::Result<()> {
    let installation = &inst.installation;
    let own_key: String = installation.public().to_bytes().iter().map(|x| format!("{x:02x}")).collect();
    println!("guild public key: {own_key}   (a standalone voice relay lists this in trusted_guilds)");
    let relay_conf = format!(
        "# Generated by the Guild Server at {data}.\n# A standalone voice relay for this guild server: copy to the relay host, adjust, and start `voice-relay relay.toml`.\nprofile = \"personal\"\ndata_dir = \"./relay-data\"   # ADJUST\n\n[tls]\nmode = \"private\"\nhosts = [\"RELAY-HOST\"]   # ADJUST (unused by the relay itself, required by the config format)\n\n[relay]\nlisten = \"0.0.0.0:7444\"   # UDP\ntrusted_guilds = [\"{own_key}\"]\n",
        data = cfg.data_dir.display(),
    );
    std::fs::write(cfg.data_dir.join("relay.toml"), relay_conf).context("writing relay.toml")?;
    Ok(())
}

/// Starts the Guild Server: its service, the jobs beside it, the media relay, the gateway and its listener. Returns the device directory.
pub(crate) async fn start(cfg: &Config, inst: &Installation, g: GuildSection, identity_svc: &Identity, tasks: &mut Tasks, stop: &watch::Receiver<bool>, backups: &mut Backups) -> anyhow::Result<Arc<DeviceDirectory>> {
    let (svc, store, bus_for_ws) = open_service(cfg, inst, &g, identity_svc, backups)?;
    spawn_voice_sweep(tasks, stop, svc.clone());
    spawn_expiry_sweep(tasks, stop, svc.clone());
    enter_recovery(&svc, &g);
    set_up_media_relay(cfg, inst, &g, &svc, tasks, stop).await?;
    let state = gateway_state(cfg, inst, &g, &svc, bus_for_ws, identity_svc, stop)?;
    let listener = TcpListener::bind(g.listen).await.with_context(|| format!("binding guild listener {}", g.listen))?;
    let addr = listener.local_addr()?;
    println!("guild server    : https://{addr}");
    println!("port forward    : tcp {} (guild)", addr.port());
    write_relay_setup(cfg, inst)?;
    println!("enroll (guild)   : {}", inst.enroll(addr));
    tasks.spawn(serve(listener, inst.tls.clone(), Arc::new(state), Arc::new(inst.key()), inst.ip_secret, stop.clone()));
    spawn_delivery(tasks, stop, store, svc.clone());
    Ok(svc.directory_arc())
}

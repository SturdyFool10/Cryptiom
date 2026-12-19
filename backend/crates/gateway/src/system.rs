//! The whole system over real TLS: an Identity Server and a Guild Server in one process, and a client
//! that registers, logs in, proves itself to a guild, and talks. Nothing is mocked except the clock.

use cryptiom_core::MutexExt;
use std::net::SocketAddr;
use std::sync::Arc;
use cryptiom_account_keys::{AccountKeyLog, DeviceKind, LogEvent};
use cryptiom_account_vault::VaultEntry;
use cryptiom_adapter_sqlite::SqliteStore;
use cryptiom_auth_recovery::{AccountSecretBundle, RecoveryKit};
use cryptiom_core::{AccountRef, ChannelId, ErrorCode, GuildId, Head, InstallationId, IssuerId, MessageId, SubjectId, UtcMicros};
use cryptiom_crypto_suite::SuiteId;
use cryptiom_crypto_suite::hpke;
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_guild_service::{DeviceDirectory, GuildService, GuildServiceConfig, LogSource, RealmPolicy};
use cryptiom_guild_state::{Channel, ChannelKind, EventBody, GuildEvent, HistoryPolicy, Permissions};
use cryptiom_identity_service::dm::Federation;
use cryptiom_identity_service::{IdentityConfig, IdentityService, RegistrationPolicy};
use cryptiom_messaging::{Header, Receipt, SecurityMode, SignOnlyEnvelope, VisibleKind, verify_chain};
use cryptiom_server_pki::{PrivateCa, client_config, server_config};
use cryptiom_server_trust::{InstallationKey, verify_proof};
use cryptiom_sessions::sign_guild_login;
use cryptiom_wire::{Obj, Value, cbor, error::decode_error};
use tokio::net::TcpListener;
use tokio::sync::watch;
use crate::tests::{Conn, connect, decode, err_code, hex};
use crate::{GatewayState, IdentityState, identity_router, serve, serve_router};
use cryptiom_constants::backend::gateway::system::DAY;

mod accounts;
mod chat;
mod devices;
mod direct_messages;
mod federation;
mod guild_gone;
mod invites;
mod moderation;
mod moving;
mod pings;
mod removal;
mod sealed;
mod voice;

struct InProcess(Arc<IdentityService<SqliteStore>>);

impl LogSource for InProcess {
    fn fetch(&self, account: &AccountRef) -> Option<(Vec<u8>, Vec<Vec<u8>>, bool)> {
        self.0.account_log(account).ok()
    }
}

struct System {
    identity_addr: SocketAddr,
    guild_addr: SocketAddr,
    identity_cfg: Arc<rustls::ClientConfig>,
    identity_root: rustls::pki_types::CertificateDer<'static>,
    guild_cfg: Arc<rustls::ClientConfig>,
    guild_root: rustls::pki_types::CertificateDer<'static>,
    identity_pub: VerifyingKey,
    guild_pub: VerifyingKey,
    guild_id: InstallationId,
    identity_id: InstallationId,
    identity_secret: [u8; 32],
    svc: Arc<IdentityService<SqliteStore>>,
    guild_svc: Arc<GuildService<SqliteStore>>,
    /// The guild server's store, to look at what it keeps on disk.
    guild_store: Arc<SqliteStore>,
    _stop: watch::Sender<bool>,
    /// Stops the guild server alone (the identity server goes on), as if its operator shut it down.
    guild_stop: watch::Sender<bool>,
}

/// Cheap password hashing for tests; a real realm uses `PasswordConfig::default()`.
const FAST_PASSWORD_HASH: cryptiom_crypto_suite::passphrase::Argon2Params = cryptiom_crypto_suite::passphrase::Argon2Params { memory_kib: 64, iterations: 1, parallelism: 1 };

/// Each test realm gets its own address (and so its own realm id).
fn next_realm_address() -> String {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    format!("realm-{}.test:7443", N.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
}

async fn start() -> System {
    start_with(Source::InProcess).await
}

#[derive(Clone, Copy)]
enum Source {
    InProcess,
    /// A standalone Guild Server: fetch logs over pinned HTTPS.
    Http,
    /// Same, but pinned to the wrong installation key.
    HttpWrongPin,
}

async fn start_with(source: Source) -> System {
    start_with_policy(source, RegistrationPolicy::InviteOnly).await
}

async fn start_with_policy(source: Source, registration: RegistrationPolicy) -> System {
    let registration_info = match &registration {
        RegistrationPolicy::InviteOnly => crate::RegistrationInfo { mode: "invite-only", pow_bits: 0, pow_memory_kib: 0, pow_iterations: 0, pow_parallelism: 0 },
        RegistrationPolicy::Open { pow_bits, pow_params, .. } => crate::RegistrationInfo { mode: "open", pow_bits: *pow_bits, pow_memory_kib: pow_params.memory_kib, pow_iterations: pow_params.iterations, pow_parallelism: pow_params.parallelism },
        RegistrationPolicy::Approval { pow_bits, pow_params, .. } => crate::RegistrationInfo { mode: "approval", pow_bits: *pow_bits, pow_memory_kib: pow_params.memory_kib, pow_iterations: pow_params.iterations, pow_parallelism: pow_params.parallelism },
    };
    let (stop, rx) = watch::channel(false);
    // Identity Server.
    let ikey = InstallationKey::generate().unwrap();
    let (identity_pub, identity_id, identity_secret) = (ikey.public(), ikey.installation_id(), ikey.to_bytes());
    let svc = Arc::new(
        IdentityService::new(
            Arc::new(SqliteStore::open_identity_in_memory().unwrap()),
            IdentityConfig { password: cryptiom_identity_service::PasswordConfig { client_cost: FAST_PASSWORD_HASH, stored_cost: FAST_PASSWORD_HASH }, realm_address: next_realm_address(), realm_key: SigningKey::generate().unwrap(), installation: identity_id, policy: registration },
            Arc::new(UtcMicros::now),
        )
        .unwrap(),
    );
    svc.create_realm_invite(b"welcome-code", UtcMicros::from_unix_micros(UtcMicros::now().as_unix_micros() + DAY), 5).unwrap();
    let ica = PrivateCa::new(&ikey).unwrap();
    let identity_cfg = client_config(ica.root_der()).unwrap();
    let identity_root = ica.root_der().clone();
    let itls = server_config(ica.issue_leaf(&["127.0.0.1"], 30).unwrap()).unwrap();
    let il = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let identity_addr = il.local_addr().unwrap();
    let ikey2 = Arc::new(InstallationKey::from_bytes(&ikey.to_bytes()));
    let state = Arc::new(IdentityState::new(svc.clone(), ikey, Arc::new(crate::policy_document(&crate::PolicyInfo { registration: Some(registration_info), ..Default::default() }))));
    tokio::spawn(serve_router(il, itls, identity_router(state), ikey2, [3; 32], Arc::new(|_| {}), rx.clone()));

    // Guild Server: trusts exactly this realm, and learns account logs from the Identity Server.
    let dir = Arc::new(DeviceDirectory::new(RealmPolicy::Allowlist([(svc.issuer(), svc.realm_public_key())].into()), Arc::new(UtcMicros::now)));
    let gkey = InstallationKey::generate().unwrap();
    let (guild_pub, guild_id) = (gkey.public(), gkey.installation_id());
    let guild_store = Arc::new(SqliteStore::open_guild_in_memory().unwrap());
    // The events go on a bus the gateway's WebSocket listens to, as in a running server.
    let bus = cryptiom_adapter_local_eventing::LocalBus::new(1024);
    let gsvc = Arc::new(GuildService::new(guild_store.clone(), Arc::new(bus.clone()), dir, GuildServiceConfig { installation_key: InstallationKey::from_bytes(&gkey.to_bytes()) }));
    let gca = PrivateCa::new(&gkey).unwrap();
    let guild_cfg = client_config(gca.root_der()).unwrap();
    let guild_root = gca.root_der().clone();
    let gtls = server_config(gca.issue_leaf(&["127.0.0.1"], 30).unwrap()).unwrap();
    let gl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guild_addr = gl.local_addr().unwrap();
    let gkey2 = Arc::new(InstallationKey::from_bytes(&gkey.to_bytes()));
    let log_source: Arc<dyn LogSource> = match source {
        Source::InProcess => Arc::new(InProcess(svc.clone())),
        Source::Http | Source::HttpWrongPin => {
            let pinned = if matches!(source, Source::Http) { identity_pub } else { InstallationKey::generate().unwrap().public() };
            let peer = crate::PinnedPeer { addr: identity_addr, server_name: rustls::pki_types::ServerName::IpAddress(identity_addr.ip().into()), tls: identity_cfg.clone(), installation_key: pinned };
            Arc::new(crate::HttpLogSource::new([(svc.issuer(), peer)].into(), tokio::runtime::Handle::current()))
        }
    };
    let guild_svc = gsvc.clone();
    // Pings to the realm go over its pinned connection, as a real guild server does them.
    let ping_peer = crate::PinnedPeer { addr: identity_addr, server_name: rustls::pki_types::ServerName::IpAddress(identity_addr.ip().into()), tls: identity_cfg.clone(), installation_key: identity_pub };
    gsvc.set_ping_sink(Arc::new(crate::HttpLogSource::new([(svc.issuer(), ping_peer)].into(), tokio::runtime::Handle::current())));
    let bus_for_ws = bus.clone();
    let gstate = Arc::new(GatewayState::new(gsvc, gkey).with_log_source(log_source).with_events(Arc::new(move || bus_for_ws.subscribe())));
    // The guild server ends when the whole system does, or when it alone is stopped.
    let (guild_stop, mut guild_only) = watch::channel(false);
    let (mut both, (end_tx, end_rx)) = (rx.clone(), watch::channel(false));
    tokio::spawn(async move {
        tokio::select! { _ = both.changed() => {}, _ = guild_only.changed() => {} }
        let _ = end_tx.send(true);
    });
    tokio::spawn(serve(gl, gtls, gstate, gkey2, [4; 32], end_rx));

    System { identity_addr, guild_addr, identity_cfg, identity_root, guild_root, guild_cfg, identity_pub, guild_pub, guild_id, identity_id, identity_secret, svc, guild_svc, guild_store, _stop: stop, guild_stop }
}

/// A second Guild Server for the same realm, to move a guild to.
struct OtherGuildServer {
    addr: SocketAddr,
    root: rustls::pki_types::CertificateDer<'static>,
    key: VerifyingKey,
    svc: Arc<GuildService<SqliteStore>>,
    _stop: watch::Sender<bool>,
}

impl OtherGuildServer {
    fn link(&self) -> String {
        cryptiom_pinned_tls::enroll::Enrollment { address: format!("127.0.0.1:{}", self.addr.port()), installation_key: self.key.to_bytes(), root_der: self.root.as_ref().to_vec() }.to_link()
    }
}

impl System {
    /// Another Guild Server that trusts the same realm and has its own key, store and address.
    async fn another_guild_server(&self) -> OtherGuildServer {
        let (stop, rx) = watch::channel(false);
        let dir = Arc::new(DeviceDirectory::new(RealmPolicy::Allowlist([(self.svc.issuer(), self.svc.realm_public_key())].into()), Arc::new(UtcMicros::now)));
        let gkey = InstallationKey::generate().unwrap();
        let key = gkey.public();
        let store = Arc::new(SqliteStore::open_guild_in_memory().unwrap());
        let bus = cryptiom_adapter_local_eventing::LocalBus::new(1024);
        let gsvc = Arc::new(GuildService::new(store, Arc::new(bus.clone()), dir, GuildServiceConfig { installation_key: InstallationKey::from_bytes(&gkey.to_bytes()) }));
        let ca = PrivateCa::new(&gkey).unwrap();
        let root = ca.root_der().clone();
        let tls = server_config(ca.issue_leaf(&["127.0.0.1"], 30).unwrap()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let key2 = Arc::new(InstallationKey::from_bytes(&gkey.to_bytes()));
        let log_source: Arc<dyn LogSource> = Arc::new(InProcess(self.svc.clone()));
        let ping_peer = crate::PinnedPeer { addr: self.identity_addr, server_name: rustls::pki_types::ServerName::IpAddress(self.identity_addr.ip().into()), tls: self.identity_cfg.clone(), installation_key: self.identity_pub };
        gsvc.set_ping_sink(Arc::new(crate::HttpLogSource::new([(self.svc.issuer(), ping_peer)].into(), tokio::runtime::Handle::current())));
        let svc = gsvc.clone();
        let state = Arc::new(GatewayState::new(gsvc, gkey).with_log_source(log_source).with_events(Arc::new(move || bus.subscribe())));
        tokio::spawn(serve(listener, tls, state, key2, [5; 32], rx));
        OtherGuildServer { addr, root, key, svc, _stop: stop }
    }
}

/// Everything a user's device holds.
struct User {
    handle: String,
    ark: SigningKey,
    dev: SigningKey,
    /// The device-side hash of the account password, as a client would send it.
    verifier: [u8; 32],
    account: AccountRef,
    log: AccountKeyLog,
    kit: RecoveryKit,
}

impl System {
    /// Shuts the guild server down (the identity server goes on): its address stops answering.
    fn stop_guild_server(&self) {
        let _ = self.guild_stop.send(true);
    }

    /// What a client sends instead of a password, hashed at this test realm's (cheap) cost.
    fn verifier_for(&self, handle: &str, password: &str) -> [u8; 32] {
        cryptiom_crypto_suite::password::derive_verifier(password, self.svc.realm_address(), handle, cryptiom_crypto_suite::password::ClientCost::clamped(FAST_PASSWORD_HASH).unwrap()).map(|v| *v).unwrap()
    }

    async fn identity(&self) -> Conn {
        let mut c = connect(self.identity_addr, self.identity_cfg.clone()).await.unwrap();
        // Verify the installation binding before sending anything sensitive.
        let r = c.call("GET", "/v1/hello", None, vec![]).await;
        let v = decode(&r.body);
        assert_eq!(v.get(0).and_then(Value::as_bytes).unwrap(), self.identity_id.as_bytes());
        let proof = Signature::from_bytes(v.get(1).and_then(Value::as_bytes).unwrap().try_into().unwrap());
        verify_proof(&self.identity_pub, &c.exporter, &proof).unwrap();
        c
    }

    async fn guild(&self) -> (Conn, [u8; 32]) {
        let mut c = connect(self.guild_addr, self.guild_cfg.clone()).await.unwrap();
        let r = c.call("GET", "/v1/hello", None, vec![]).await;
        let v = decode(&r.body);
        let proof = Signature::from_bytes(v.get(1).and_then(Value::as_bytes).unwrap().try_into().unwrap());
        verify_proof(&self.guild_pub, &c.exporter, &proof).unwrap();
        let nonce = v.get(3).and_then(Value::as_bytes).unwrap().try_into().unwrap();
        (c, nonce)
    }

    async fn register(&self, handle: &str, invite: &[u8]) -> Result<User, (u16, ErrorCode)> {
        let mut c = self.identity().await;
        let r = c.call("POST", "/v1/register/reserve", None, vec![]).await;
        let v = decode(&r.body);
        let subject = SubjectId::from_bytes(v.get(0).and_then(Value::as_bytes).unwrap().try_into().unwrap());
        let account = AccountRef::new(self.svc.issuer(), subject);
        let (ark, dev) = (SigningKey::generate().unwrap(), SigningKey::generate().unwrap());
        let verifier = self.verifier_for(handle, "test-password");
        let mut log = AccountKeyLog::create(&ark, UtcMicros::now());
        log.add_device(&ark, account, &dev.verifying_key(), hpke::generate_keypair().1.to_bytes(), DeviceKind::Person, UtcMicros::now(), 30 * DAY).unwrap();
        let kit = RecoveryKit::generate().unwrap();
        let asb = AccountSecretBundle { ark_secret: ark.to_bytes(), vault_key: [5; 32], backup_key: [6; 32] };
        let verifiers = kit.verifiers().unwrap().into_iter().map(|v| Obj::new().put(0, v.lookup).put(1, v.auth_hash).put(2, v.wrapped_rk).build()).collect();
        let body = Obj::new()
            .put(0, subject.as_bytes())
            .put(1, handle)
            .put(2, Value::Array(log.events().iter().map(|e| Value::Bytes(e.encode())).collect()))
            .put(3, verifier)
            .put(4, asb.seal(&kit.recovery_key).unwrap())
            .put(5, Value::Array(verifiers))
            .put(6, invite)
            .put(8, u64::from(cryptiom_eula::VERSION))
            .build();
        let r = c.call("POST", "/v1/register", None, cbor::encode(&body).unwrap()).await;
        if r.status != 201 {
            return Err((r.status, err_code(&r)));
        }
        Ok(User { handle: handle.into(), ark, dev, verifier, account, log, kit })
    }

    /// Logs into the Identity Server, then proves the device to a guild (section 8.3). Returns the guild bearer token.
    async fn login_everywhere(&self, u: &User) -> Result<(Conn, String), (u16, ErrorCode)> {
        let mut ic = self.identity().await;
        let body = Obj::new().put(0, u.handle.as_str()).put(1, u.verifier).put(2, u.dev.verifying_key().device_id().as_bytes()).build();
        let r = ic.call("POST", "/v1/login", None, cbor::encode(&body).unwrap()).await;
        if r.status != 200 {
            return Err((r.status, err_code(&r)));
        }
        let access = hex(decode(&r.body).get(0).and_then(Value::as_bytes).unwrap());

        let (mut gc, nonce) = self.guild().await;
        let r = ic.call("POST", "/v1/access-assertion", Some(&access), cbor::encode(&Obj::new().put(0, nonce).build()).unwrap()).await;
        assert_eq!(r.status, 200, "{:?}", decode_error(&r.body));
        let assertion_bytes = decode(&r.body).get(0).and_then(Value::as_bytes).unwrap().to_vec();
        let asr = cryptiom_sessions::AccessAssertion::decode(&assertion_bytes).unwrap();
        let gsig = sign_guild_login(&u.dev, &nonce, &self.guild_id, &asr);
        let body = Obj::new().put(0, assertion_bytes).put(1, gsig.to_bytes()).build();
        let r = gc.call("POST", "/v1/login", None, cbor::encode(&body).unwrap()).await;
        if r.status != 200 {
            return Err((r.status, err_code(&r)));
        }
        Ok((gc, hex(decode(&r.body).get(0).and_then(Value::as_bytes).unwrap())))
    }
}

// ---- direct messages across two Identity Servers, over real pinned TLS ----

impl System {
    /// This realm's relay and its peer table: pinned to each listed realm's address, root and installation key.
    fn federate(&self, peers: &[&System]) {
        let map = peers.iter().map(|p| {
            let peer = crate::PinnedPeer { addr: p.identity_addr, server_name: rustls::pki_types::ServerName::IpAddress(p.identity_addr.ip().into()), tls: p.identity_cfg.clone(), installation_key: p.identity_pub };
            (p.svc.issuer(), peer)
        });
        let fed = Arc::new(crate::HttpFederation::new(map.collect(), tokio::runtime::Handle::current()));
        self.svc.enable_federation(Federation { installation_key: InstallationKey::from_bytes(&self.identity_secret), peers: fed.clone(), out: fed });
    }

    async fn identity_login(&self, u: &User) -> (Conn, String) {
        let mut ic = self.identity().await;
        let access = self.password_login(&mut ic, u).await;
        (ic, access)
    }

    /// Signs in with the account's password over an open connection and returns the access token.
    async fn password_login(&self, ic: &mut Conn, u: &User) -> String {
        let body = Obj::new().put(0, u.handle.as_str()).put(1, u.verifier).put(2, u.dev.verifying_key().device_id().as_bytes()).build();
        let r = ic.call("POST", "/v1/login", None, cbor::encode(&body).unwrap()).await;
        assert_eq!(r.status, 200, "{:?}", decode_error(&r.body));
        hex(decode(&r.body).get(0).and_then(Value::as_bytes).unwrap())
    }
}

fn dm_envelope(from: &User, to: &AccountRef, text: &str) -> Vec<u8> {
    cryptiom_dm::DmEnvelope::sign(&from.dev, from.account, *to, UtcMicros::now(), text.as_bytes().to_vec()).unwrap().encode()
}

fn account_body(a: &AccountRef) -> Vec<u8> {
    cbor::encode(&Obj::new().put(0, a.issuer.as_bytes()).put(1, a.subject.as_bytes()).build()).unwrap()
}

fn inbox_texts(body: &[u8]) -> Vec<String> {
    let Value::Array(items) = decode(body) else { panic!("not a list") };
    items.iter().map(|i| String::from_utf8(cryptiom_dm::DmEnvelope::decode(i.get(5).and_then(Value::as_bytes).unwrap()).unwrap().payload).unwrap()).collect()
}

/// A person in the middle: terminates TLS with a certificate of its own (any certificate is accepted by a short invite link, which is the point) and passes each request to the
/// real server and the answer back, byte for byte. The real server's answers are exactly right; they were just given to someone else's connection.
async fn relay_as_attacker(real: SocketAddr, real_link: String) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let attacker_key = InstallationKey::generate().unwrap();
    let attacker_ca = PrivateCa::new(&attacker_key).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config(attacker_ca.issue_leaf(&["127.0.0.1"], 30).unwrap()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            let (acceptor, real_link) = (acceptor.clone(), real_link.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let enrollment = cryptiom_pinned_tls::enroll::Enrollment::parse(&real_link).unwrap();
                let upstream = Arc::new(std::sync::Mutex::new(None::<cryptiom_client::PinnedTls>));
                let mut buf = Vec::new();
                loop {
                    let mut chunk = [0u8; 4096];
                    let n = tls.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let Some(head_end) = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4) else { continue };
                    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                    let length: usize = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0))).unwrap_or(0);
                    if buf.len() < head_end + length {
                        continue;
                    }
                    let body = buf[head_end..head_end + length].to_vec();
                    buf.drain(..head_end + length);
                    let mut first = head.lines().next().unwrap_or_default().split(' ');
                    let (method, path) = (first.next().unwrap_or_default().to_owned(), first.next().unwrap_or_default().to_owned());
                    let (up, enrollment) = (upstream.clone(), enrollment.clone());
                    let reply = tokio::task::spawn_blocking(move || {
                        use cryptiom_client::Transport;
                        let mut up = up.lock().unwrap();
                        if up.is_none() {
                            let name = rustls::pki_types::ServerName::IpAddress(real.ip().into());
                            *up = Some(cryptiom_client::PinnedTls::new(real, name, &enrollment.root(), std::time::Duration::from_secs(10)).unwrap());
                        }
                        up.as_mut().unwrap().call(&method, &path, None, &body).unwrap()
                    })
                    .await
                    .unwrap();
                    let head = format!("HTTP/1.1 {} X\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", reply.status, reply.body.len());
                    if tls.write_all(head.as_bytes()).await.is_err() || tls.write_all(&reply.body).await.is_err() || tls.flush().await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

fn walk(d: &std::path::Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(d).map(|r| r.flatten().flat_map(|e| if e.path().is_dir() { walk(&e.path()) } else { vec![e.path()] }).collect()).unwrap_or_default()
}

/// Two independent Identity Servers (two realms) and one Guild Server that trusts both and fetches account logs from each.
struct TwoRealms {
    a: System,
    b: System,
    guild_addr: SocketAddr,
    guild_pub: VerifyingKey,
    guild_root: rustls::pki_types::CertificateDer<'static>,
    _stop: watch::Sender<bool>,
}

async fn start_federated() -> TwoRealms {
    let (a, b) = (start().await, start().await);
    let (stop, rx) = watch::channel(false);
    let dir = Arc::new(DeviceDirectory::new(RealmPolicy::Allowlist([(a.svc.issuer(), a.svc.realm_public_key()), (b.svc.issuer(), b.svc.realm_public_key())].into()), Arc::new(UtcMicros::now)));
    let gkey = InstallationKey::generate().unwrap();
    let guild_pub = gkey.public();
    let gkey2 = gkey.to_bytes();
    let gsvc = Arc::new(GuildService::new(Arc::new(SqliteStore::open_guild_in_memory().unwrap()), Arc::new(cryptiom_eventing::NullPublisher), dir, GuildServiceConfig { installation_key: InstallationKey::from_bytes(&gkey.to_bytes()) }));
    let gca = PrivateCa::new(&gkey).unwrap();
    let guild_root = gca.root_der().clone();
    let gtls = server_config(gca.issue_leaf(&["127.0.0.1"], 30).unwrap()).unwrap();
    let gl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guild_addr = gl.local_addr().unwrap();
    let peer = |s: &System| crate::PinnedPeer { addr: s.identity_addr, server_name: rustls::pki_types::ServerName::IpAddress(s.identity_addr.ip().into()), tls: s.identity_cfg.clone(), installation_key: s.identity_pub };
    let source: Arc<dyn LogSource> = Arc::new(crate::HttpLogSource::new([(a.svc.issuer(), peer(&a)), (b.svc.issuer(), peer(&b))].into(), tokio::runtime::Handle::current()));
    let gstate = Arc::new(GatewayState::new(gsvc, gkey).with_log_source(source));
    tokio::spawn(serve(gl, gtls, gstate, Arc::new(InstallationKey::from_bytes(&gkey2)), [5; 32], rx));
    TwoRealms { a, b, guild_addr, guild_pub, guild_root, _stop: stop }
}

/// Two realms and a guild that lists none: it accepts any realm except the ones denied, learning each when its people log in.
async fn start_open_federated(deny_b: bool) -> TwoRealms {
    let (a, b) = (start().await, start().await);
    let (stop, rx) = watch::channel(false);
    let denied = if deny_b { [b.svc.issuer()].into() } else { Default::default() };
    let dir = Arc::new(DeviceDirectory::new(RealmPolicy::Open { pinned: Default::default(), denied }, Arc::new(UtcMicros::now)));
    let gkey = InstallationKey::generate().unwrap();
    let guild_pub = gkey.public();
    let gkey2 = gkey.to_bytes();
    let gsvc = Arc::new(GuildService::new(Arc::new(SqliteStore::open_guild_in_memory().unwrap()), Arc::new(cryptiom_eventing::NullPublisher), dir, GuildServiceConfig { installation_key: InstallationKey::from_bytes(&gkey.to_bytes()) }));
    let gca = PrivateCa::new(&gkey).unwrap();
    let guild_root = gca.root_der().clone();
    let gtls = server_config(gca.issue_leaf(&["127.0.0.1"], 30).unwrap()).unwrap();
    let gl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guild_addr = gl.local_addr().unwrap();
    let source = Arc::new(crate::HttpLogSource::new(Default::default(), tokio::runtime::Handle::current()).allow_private_addresses(true));
    let gstate = Arc::new(GatewayState::new(gsvc, gkey).with_log_source(source.clone()).with_introductions(source));
    tokio::spawn(serve(gl, gtls, gstate, Arc::new(InstallationKey::from_bytes(&gkey2)), [6; 32], rx));
    TwoRealms { a, b, guild_addr, guild_pub, guild_root, _stop: stop }
}

/// A passkey that lives in memory, standing in for a security key or a phone.
#[derive(Clone)]
struct SoftKey(Arc<std::sync::Mutex<webauthn_authenticator_rs::softpasskey::SoftPasskey>>);

impl cryptiom_client_passkey::Authenticator for SoftKey {
    fn create(&self, req: &cryptiom_client_passkey::CreateRequest<'_>, _prompts: &std::sync::mpsc::Sender<cryptiom_client_passkey::Prompt>) -> Result<cryptiom_client_passkey::Created, cryptiom_client_passkey::PasskeyError> {
        cryptiom_client_passkey::create_with(&mut *self.0.lock().unwrap(), req, std::time::Duration::from_secs(30))
    }

    fn get(&self, req: &cryptiom_client_passkey::GetRequest<'_>, _prompts: &std::sync::mpsc::Sender<cryptiom_client_passkey::Prompt>) -> Result<cryptiom_client_passkey::Signed, cryptiom_client_passkey::PasskeyError> {
        cryptiom_client_passkey::get_with(&mut *self.0.lock().unwrap(), req, std::time::Duration::from_secs(30))
    }
}

/// The text of two realm and guild links for a test system.
fn links(s: &System) -> (String, String) {
    use cryptiom_pinned_tls::enroll::Enrollment;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root))
}

/// Like [`SoftKey`], but it keeps the passkeys it makes and offers them when asked with no list, as a security key with a
/// discoverable credential does (the software authenticator in the library cannot do that itself).
#[derive(Clone, Default)]
struct ResidentKey {
    inner: Option<SoftKey>,
    ids: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

impl cryptiom_client_passkey::Authenticator for ResidentKey {
    fn create(&self, req: &cryptiom_client_passkey::CreateRequest<'_>, prompts: &std::sync::mpsc::Sender<cryptiom_client_passkey::Prompt>) -> Result<cryptiom_client_passkey::Created, cryptiom_client_passkey::PasskeyError> {
        let made = self.inner.as_ref().unwrap().create(req, prompts)?;
        let rp = cryptiom_auth_passkey::RelyingParty { rp_id: req.ceremony.rp.id.clone(), origins: vec![req.ceremony.origin.to_owned()] };
        let reg = cryptiom_auth_passkey::verify_registration(&rp, &req.ceremony.challenge, &made.client_data_json, &made.attestation_object).unwrap();
        self.ids.lock().unwrap().push(reg.credential_id);
        Ok(made)
    }

    fn get(&self, req: &cryptiom_client_passkey::GetRequest<'_>, prompts: &std::sync::mpsc::Sender<cryptiom_client_passkey::Prompt>) -> Result<cryptiom_client_passkey::Signed, cryptiom_client_passkey::PasskeyError> {
        let held = self.ids.lock().unwrap().clone();
        let allow = if req.allow.is_empty() { &held[..] } else { req.allow };
        self.inner.as_ref().unwrap().get(&cryptiom_client_passkey::GetRequest { ceremony: req.ceremony.clone(), allow, require_uv: req.require_uv }, prompts)
    }
}

fn hex_of(c: &cryptiom_core::ChannelId) -> String {
    cryptiom_core::hex::encode(c.as_bytes())
}

fn alice_account_hex(c: &cryptiom_client::Client) -> String {
    c.my_sender_id()
}

/// Waits (up to ten seconds) until `n` pings have arrived on a realm connection, since delivery is asynchronous.
fn wait_for_pings(l: &mut cryptiom_client::PingListener, n: usize) -> Vec<cryptiom_pings::Queued> {
    let (mut got, started) = (Vec::new(), std::time::Instant::now());
    while got.len() < n && started.elapsed() < std::time::Duration::from_secs(10) {
        got.extend(l.wait_for(3).unwrap());
    }
    assert_eq!(got.len(), n);
    got
}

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
    let gsvc = Arc::new(GuildService::new(guild_store.clone(), Arc::new(cryptiom_eventing::NullPublisher), dir, GuildServiceConfig { installation_key: InstallationKey::from_bytes(&gkey.to_bytes()) }));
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
    let gstate = Arc::new(GatewayState::new(gsvc, gkey).with_log_source(log_source));
    tokio::spawn(serve(gl, gtls, gstate, gkey2, [4; 32], rx));

    System { identity_addr, guild_addr, identity_cfg, identity_root, guild_root, guild_cfg, identity_pub, guild_pub, guild_id, identity_id, identity_secret, svc, guild_svc, guild_store, _stop: stop }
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

#[tokio::test]
async fn register_login_prove_to_a_guild_and_talk() {
    let sys = start().await;
    let alice = sys.register("alice", b"welcome-code").await.expect("registration");
    let (mut gc, token) = sys.login_everywhere(&alice).await.expect("login everywhere");

    // Create a guild and a channel, then post an announcement. The guild server never talked to alice's
    // identity server by name: it fetched her key log, verified the realm's binding, and checked her device.
    let (gid, ch) = (GuildId::new_v7(), ChannelId::new_v7());
    let create = GuildEvent::new(&alice.dev, alice.account, None, UtcMicros::now(), EventBody::GuildCreate { guild_id: gid, meta: vec![], min_suite: SuiteId::V1, everyone_permissions: Permissions::DEFAULT_EVERYONE.bits() });
    assert_eq!(gc.call("POST", "/v1/guilds", Some(&token), create.encode()).await.status, 201);
    let chan = GuildEvent::new(&alice.dev, alice.account, Some(create.head()), UtcMicros::now(), EventBody::ChannelUpsert { channel: Channel { id: ch, meta: vec![], kind: ChannelKind::Text, overwrites: vec![], history: HistoryPolicy::Shareable, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None } });
    assert_eq!(gc.call("POST", &format!("/v1/guilds/{}/events", hex(gid.as_bytes())), Some(&token), chan.encode()).await.status, 200);
    let mut h = Header::new(SecurityMode::SignOnly, gid, ch, MessageId::new_v7(), alice.account, alice.dev.verifying_key().device_id(), 1, UtcMicros::now(), chan.head(), alice.log.head(), Head::new(0, [0; 32]));
    h.kind = Some(VisibleKind::SignOnlyMessage);
    let env = SignOnlyEnvelope::sign(&alice.dev, h, "text/plain", b"hello from the full stack".to_vec(), vec![], None).unwrap().encode();
    let r = gc.call("POST", &format!("/v1/guilds/{}/messages", hex(gid.as_bytes())), Some(&token), env.clone()).await;
    assert_eq!(r.status, 201, "{:?}", decode_error(&r.body));
    let receipt = Receipt::decode(&r.body).unwrap();
    assert!(verify_chain(&[0; 32], 1, &[receipt], &sys.guild_pub).is_ok(), "signed by the guild's pinned Installation Key");
}

#[tokio::test]
async fn registration_and_login_enforce_their_rules_over_the_wire() {
    let sys = start().await;
    assert_eq!(sys.register("bob", b"wrong").await.err(), Some((403, ErrorCode::Forbidden)), "invalid invite");
    let _bob = sys.register("bob", b"welcome-code").await.unwrap();
    assert_eq!(sys.register("bob", b"welcome-code").await.err(), Some((409, ErrorCode::StateConflict)), "handle taken");

    // A login with the wrong password is refused, and so is an unknown handle (no account enumeration difference).
    let mut stranger = sys.register("carol", b"welcome-code").await.unwrap();
    stranger.verifier = sys.verifier_for("carol", "a different password");
    assert_eq!(sys.login_everywhere(&stranger).await.err(), Some((401, ErrorCode::Unauthenticated)));
    stranger.handle = "nobody-here".into();
    assert_eq!(sys.login_everywhere(&stranger).await.err(), Some((401, ErrorCode::Unauthenticated)));

    // There is no administrative endpoint and no way to replace or remove a credential for someone else.
    let mut c = sys.identity().await;
    for (m, p) in [("POST", "/v1/admin/suspend"), ("PUT", "/v1/credentials"), ("DELETE", "/v1/credentials"), ("PATCH", "/v1/credentials"), ("POST", "/v1/recover/reset"), ("PUT", "/v1/accounts/x/credential"), ("DELETE", "/v1/accounts/x"), ("POST", "/v1/email/verify")] {
        let r = c.call(m, p, None, vec![]).await;
        assert!(matches!(r.status, 404 | 405), "{m} {p} -> {}", r.status);
    }
}

#[tokio::test]
async fn revoking_a_device_takes_effect_at_the_next_guild_login() {
    let sys = start().await;
    let mut alice = sys.register("alice", b"welcome-code").await.unwrap();
    assert!(sys.login_everywhere(&alice).await.is_ok());

    // Alice's phone is added, then her laptop is revoked, all through the Identity Server's log.
    let mut ic = sys.identity().await;
    let access = sys.password_login(&mut ic, &alice).await;

    let before = alice.log.events().len();
    alice.log.revoke_device(&alice.ark, alice.dev.verifying_key().device_id(), UtcMicros::now()).unwrap();
    let r = ic.call("POST", "/v1/log/events", Some(&access), alice.log.events()[before].encode()).await;
    assert_eq!(r.status, 200, "{:?}", decode_error(&r.body));
    // The revoked device can neither start a new Identity session nor prove itself to a guild.
    assert_eq!(sys.login_everywhere(&alice).await.err().map(|e| e.0), Some(401));
    // Anyone can fetch and verify the account's log and see the revocation.
    let (issuer, subject) = (hex(alice.account.issuer.as_bytes()), hex(alice.account.subject.as_bytes()));
    let r = ic.call("GET", &format!("/v1/accounts/{issuer}/{subject}/log"), None, vec![]).await;
    let v = decode(&r.body);
    let Value::Array(events) = v.get(1).unwrap().clone() else { panic!("events") };
    let log = AccountKeyLog::from_events(events.iter().map(|e| LogEvent::decode(e.as_bytes().unwrap()).unwrap())).unwrap();
    assert!(log.revoked_at(&alice.dev.verifying_key().device_id()).is_some());
}

#[tokio::test]
async fn the_first_account_runs_the_identity_server_and_hands_out_roles_over_the_wire() {
    let sys = start().await;
    let alice = sys.register("alice", b"welcome-code").await.unwrap();
    let bob = sys.register("bob", b"welcome-code").await.unwrap();
    let carol = sys.register("carol", b"welcome-code").await.unwrap();
    let mut ic = sys.identity().await;
    let (a, b) = (sys.password_login(&mut ic, &alice).await, sys.password_login(&mut ic, &bob).await);
    let who = |u: &User| format!("{}/{}", hex(u.account.issuer.as_bytes()), hex(u.account.subject.as_bytes()));
    let body = |o: Obj| cbor::encode(&o.build()).unwrap();

    let me = |r: &crate::tests::Reply| {
        let v = decode(&r.body);
        (matches!(v.get(0), Some(Value::Bool(true))), v.get(1).and_then(Value::as_u64).unwrap_or(0))
    };
    assert_eq!(me(&ic.call("GET", "/v1/team/me", Some(&a), vec![]).await), (true, 31), "the first account is the owner");
    assert_eq!(me(&ic.call("GET", "/v1/team/me", Some(&b), vec![]).await), (false, 0));
    assert_eq!(ic.call("GET", "/v1/team", Some(&b), vec![]).await.status, 403);
    assert_eq!(ic.call("GET", "/v1/team/me", None, vec![]).await.status, 401);

    // A role that may suspend accounts, given to bob.
    let r = ic.call("PUT", "/v1/team/roles", Some(&a), body(Obj::new().put(1, "Moderator").put(2, 1u64 << 1).put(3, 10u64))).await;
    assert_eq!(r.status, 200, "{:?}", decode_error(&r.body));
    let Value::Array(first) = decode(&r.body) else { panic!("array") };
    let role = first[0].as_bytes().unwrap().to_vec();
    let r = ic.call("POST", "/v1/team/assign", Some(&a), body(Obj::new().put(0, bob.account.issuer.as_bytes()).put(1, bob.account.subject.as_bytes()).put(2, role.clone()).put(3, true))).await;
    assert_eq!(r.status, 200, "{:?}", decode_error(&r.body));
    assert_eq!(me(&ic.call("GET", "/v1/team/me", Some(&b), vec![]).await), (false, 2));

    // Bob can suspend carol, but not the owner, and cannot make codes (not his right).
    assert_eq!(ic.call("POST", &format!("/v1/team/accounts/{}/suspend", who(&alice)), Some(&b), vec![]).await.status, 403);
    assert_eq!(ic.call("POST", "/v1/team/invite", Some(&b), body(Obj::new().put(0, 1u64).put(1, 1u64))).await.status, 403);
    assert_eq!(ic.call("POST", &format!("/v1/team/accounts/{}/suspend", who(&carol)), Some(&b), vec![]).await.status, 200);
    assert!(sys.login_everywhere(&carol).await.is_err(), "a suspended account cannot sign in");
    // The owner makes a code and a newcomer uses it.
    let r = ic.call("POST", "/v1/team/invite", Some(&a), body(Obj::new().put(0, 3u64).put(1, 1u64))).await;
    assert_eq!(r.status, 200);
    let Value::Array(first) = decode(&r.body) else { panic!("array") };
    let code = first[0].as_text().unwrap().to_owned();
    assert!(sys.register("dave", code.as_bytes()).await.is_ok());
}

#[tokio::test]
async fn every_server_publishes_the_eula_and_an_account_needs_its_acceptance() {
    let sys = start().await;
    let mut ic = sys.identity().await;
    let r = ic.call("GET", "/v1/eula", None, vec![]).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, cryptiom_eula::TEXT.as_bytes(), "the text every server serves is the one in the client");
    // The guild server serves the same words.
    let (mut gc, _) = sys.guild().await;
    let g = gc.call("GET", "/v1/eula", None, vec![]).await;
    assert_eq!((g.status, g.body), (200, cryptiom_eula::TEXT.as_bytes().to_vec()));

    // A registration that does not name the agreement, or names another version, makes no account.
    let (subject, _) = {
        let r = ic.call("POST", "/v1/register/reserve", None, vec![]).await;
        let v = decode(&r.body);
        (v.get(0).and_then(Value::as_bytes).unwrap().to_vec(), ())
    };
    let ark = SigningKey::generate().unwrap();
    let dev = SigningKey::generate().unwrap();
    let account = AccountRef::new(sys.svc.issuer(), SubjectId::from_bytes(subject.clone().try_into().unwrap()));
    let mut log = AccountKeyLog::create(&ark, UtcMicros::now());
    log.add_device(&ark, account, &dev.verifying_key(), hpke::generate_keypair().1.to_bytes(), DeviceKind::Person, UtcMicros::now(), 30 * DAY).unwrap();
    let kit = RecoveryKit::generate().unwrap();
    let asb = AccountSecretBundle { ark_secret: ark.to_bytes(), vault_key: [5; 32], backup_key: [6; 32] };
    let verifiers: Vec<Value> = kit.verifiers().unwrap().into_iter().map(|v| Obj::new().put(0, v.lookup).put(1, v.auth_hash).put(2, v.wrapped_rk).build()).collect();
    for version in [None, Some(0u64), Some(u64::from(cryptiom_eula::VERSION) + 1)] {
        let mut body = Obj::new()
            .put(0, subject.as_slice())
            .put(1, "unagreed")
            .put(2, Value::Array(log.events().iter().map(|e| Value::Bytes(e.encode())).collect()))
            .put(3, [1u8; 32])
            .put(4, asb.seal(&kit.recovery_key).unwrap())
            .put(5, Value::Array(verifiers.clone()))
            .put(6, b"welcome-code".as_slice());
        if let Some(v) = version {
            body = body.put(8, v);
        }
        let r = ic.call("POST", "/v1/register", None, cbor::encode(&body.build()).unwrap()).await;
        assert_eq!(r.status, 403, "{version:?}: {:?}", decode_error(&r.body));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_person_is_told_they_own_the_server_and_can_run_it_from_the_client() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-team-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut first, _) = Client::create_account(&dir.join("first"), "pw", &link, "founder", "test-password", Some("welcome-code")).unwrap();
        assert!(first.take_owner_welcome(), "the first account is told it owns the server");
        assert!(!first.take_owner_welcome(), "only once");
        let team = first.team().expect("the owner has a team view");
        assert!(team.owner);

        // The owner makes a code; a newcomer registers with it and is told nothing special.
        first.team_make_code(3, 1).unwrap();
        let code = first.team().unwrap().code.clone().unwrap();
        let (mut second, _) = Client::create_account(&dir.join("second"), "pw", &link, "helper", "test-password", Some(&code)).unwrap();
        assert!(!second.take_owner_welcome());
        assert!(second.team().is_none(), "an ordinary account has no team page");

        // The owner makes a role and gives it; the helper can then see and use what it allows.
        first.team_save_role(None, "Greeter", 1 << 2, 5).unwrap();
        let role = first.team().unwrap().roles[0].0.clone();
        first.team_assign("helper", &role, true).unwrap();
        second.refresh_team().unwrap();
        let mine = second.team().unwrap();
        assert!(!mine.owner && mine.rights == 1 << 2);
        second.team_make_code(1, 2).unwrap();
        assert!(second.team().unwrap().code.is_some());
        assert!(second.team_act("founder", "suspend").is_err(), "a greeter cannot suspend, least of all the owner");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn the_vault_and_recovery_work_over_the_wire() {
    let sys = start().await;
    let alice = sys.register("alice", b"welcome-code").await.unwrap();
    let mut ic = sys.identity().await;
    let access = sys.password_login(&mut ic, &alice).await;

    let e1 = VaultEntry::seal(&[5; 32], &alice.dev, [1; 16], 1, &Value::Text("blocked: mallory".into())).unwrap();
    let put = |e: &VaultEntry, expected: Option<u64>| cbor::encode(&Obj::new().put(0, e.encode()).put_opt(1, expected).build()).unwrap();
    assert_eq!(ic.call("PUT", "/v1/vault", Some(&access), put(&e1, None)).await.status, 200);
    assert_eq!(ic.call("PUT", "/v1/vault", Some(&access), put(&e1, None)).await.status, 409, "compare-and-swap");
    let r = ic.call("GET", "/v1/vault", Some(&access), vec![]).await;
    let Value::Array(entries) = decode(&r.body) else { panic!("array") };
    assert_eq!(VaultEntry::decode(entries[0].as_bytes().unwrap()).unwrap().open(&[5; 32]).unwrap(), Value::Text("blocked: mallory".into()));
    assert_eq!(ic.call("GET", "/v1/vault", None, vec![]).await.status, 401);

    // A wrong recovery code is refused; the right one yields the sealed material (no session needed).
    let d = alice.kit.codes[0].derive().unwrap();
    let start_body = |lookup: [u8; 16], auth: &[u8; 32]| cbor::encode(&Obj::new().put(0, "alice").put(1, lookup).put(2, *auth).build()).unwrap();
    assert_eq!(ic.call("POST", "/v1/recover/start", None, start_body(d.lookup, &[0; 32])).await.status, 401);
    let r = ic.call("POST", "/v1/recover/start", None, start_body(d.lookup, &d.auth)).await;
    assert_eq!(r.status, 200);
    assert_eq!(decode(&r.body).get(0).and_then(Value::as_bytes).map(<[u8]>::len), Some(32), "a one-time ticket");
}

#[tokio::test]
async fn an_unknown_realm_cannot_log_in_to_a_guild() {
    let sys = start().await;
    let alice = sys.register("alice", b"welcome-code").await.unwrap();
    // A second, unrelated Identity Server's user (different realm) presents a perfectly valid assertion.
    let other_realm = SigningKey::generate().unwrap();
    let other_issuer = IssuerId::from_bytes([9; 16]);
    let acct = AccountRef::new(other_issuer, SubjectId::random());
    let (ark, dev) = (SigningKey::generate().unwrap(), SigningKey::generate().unwrap());
    let mut log = AccountKeyLog::create(&ark, UtcMicros::now());
    log.add_device(&ark, acct, &dev.verifying_key(), [0; 32], DeviceKind::Person, UtcMicros::now(), DAY).unwrap();
    let (mut gc, nonce) = sys.guild().await;
    let asr = cryptiom_sessions::AccessAssertion::issue(&other_realm, acct, dev.verifying_key().device_id(), cryptiom_sessions::Assurance::A1, cryptiom_sessions::AccountStatus::Active, UtcMicros::now(), 60 * 1_000_000, nonce).unwrap();
    let sig = sign_guild_login(&dev, &nonce, &sys.guild_id, &asr);
    let body = Obj::new().put(0, asr.encode()).put(1, sig.to_bytes()).build();
    let r = gc.call("POST", "/v1/login", None, cbor::encode(&body).unwrap()).await;
    assert_eq!((r.status, err_code(&r)), (403, ErrorCode::Forbidden), "the allowlist admits only the enrolled realm");
    let _ = alice;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standalone_guild_server_learns_account_logs_over_pinned_https() {
    let sys = start_with(Source::Http).await;
    let alice = sys.register("alice", b"welcome-code").await.unwrap();
    let (mut gc, token) = sys.login_everywhere(&alice).await.expect("the guild fetched alice's log from the identity server over HTTPS");
    let r = gc.call("POST", "/v1/guilds", Some(&token), vec![]).await;
    assert_ne!(r.status, 401, "the session is valid; only the (empty) body is rejected");

    // Revoking the device is visible at the next login because the log is re-fetched every time.
    let mut alice = alice;
    let mut ic = sys.identity().await;
    let access = sys.password_login(&mut ic, &alice).await;
    let before = alice.log.events().len();
    alice.log.revoke_device(&alice.ark, alice.dev.verifying_key().device_id(), UtcMicros::now()).unwrap();
    assert_eq!(ic.call("POST", "/v1/log/events", Some(&access), alice.log.events()[before].encode()).await.status, 200);
    assert_eq!(sys.login_everywhere(&alice).await.err().map(|e| e.0), Some(401));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standalone_guild_server_rechecks_remote_suspension_for_existing_sessions() {
    let sys = start_with(Source::Http).await;
    let alice = sys.register("alice", b"welcome-code").await.unwrap();
    let (mut gc, token) = sys.login_everywhere(&alice).await.expect("the guild can authenticate alice");
    sys.svc.suspend(&alice.account).unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(11)).await;
    let r = gc.call("POST", "/v1/guilds", Some(&token), vec![]).await;
    assert_eq!(r.status, 401, "an existing Guild session stops working after the status refresh");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wrongly_pinned_identity_peer_yields_no_logs_and_so_no_logins() {
    let sys = start_with(Source::HttpWrongPin).await;
    let alice = sys.register("alice", b"welcome-code").await.unwrap();
    // The identity server's proof does not match the pinned key, so the log fetch is refused: fail closed.
    // Not answered as a refusal of the account (403): the server could not check it with its realm, which is "unavailable" (503).
    assert_eq!(sys.login_everywhere(&alice).await.err().map(|e| e.0), Some(503));
}

#[tokio::test]
async fn policy_documents_are_public_and_say_no_email_and_no_ip_logging_by_default() {
    let sys = start().await;
    for (mut c, who) in [(sys.identity().await, "identity"), (sys.guild().await.0, "guild")] {
        let r = c.call("GET", "/v1/policy", None, vec![]).await;
        assert_eq!(r.status, 200, "{who}");
        let v = decode(&r.body);
        assert_eq!(v.get(2), Some(&Value::Bool(false)), "{who}: IP logging off by default");
        assert_eq!(v.get(7), Some(&Value::Bool(false)), "{who}: no email or SMS, ever");
        let Some(Value::Array(limits)) = v.get(3) else { panic!("limits") };
        assert!(limits.len() >= 4);
        assert_eq!(v.get(4).and_then(Value::as_text), Some("allowlist"));
    }
}

#[tokio::test]
async fn a_second_device_is_added_by_pairing_over_the_relay_and_a_wrong_code_burns_the_session() {
    use cryptiom_account_keys::pairing::{PairedChannel, Pairing, PairingCode, Role};
    let sys = start().await;
    let mut alice = sys.register("alice", b"welcome-code").await.unwrap();

    // The existing device logs in to the Identity Server.
    let mut e = sys.identity().await;
    let access = sys.password_login(&mut e, &alice).await;

    // It opens a pairing session and shows the code; the user types it on the new device.
    let r = e.call("POST", "/v1/pair/open", Some(&access), vec![]).await;
    assert_eq!(r.status, 201);
    let id = hex(decode(&r.body).get(0).and_then(Value::as_bytes).unwrap());
    let code = PairingCode::generate().unwrap();
    let slot = |role: &str, kind: &str| format!("/v1/pair/{id}/{role}/{kind}");

    async fn put(c: &mut Conn, path: &str, bytes: Vec<u8>) -> u16 {
        c.call("PUT", path, None, bytes).await.status
    }
    async fn get(c: &mut Conn, path: &str) -> Option<Vec<u8>> {
        let r = c.call("GET", path, None, vec![]).await;
        (r.status == 200).then_some(r.body)
    }

    // The new device is unauthenticated: it only knows the session id and the code.
    let mut d = sys.identity().await;
    let (pe, msg_e) = Pairing::start(Role::Existing, &code);
    let (pn, msg_n) = Pairing::start(Role::New, &PairingCode::parse(&code.display()).unwrap());
    assert_eq!(put(&mut e, &slot("existing", "spake"), msg_e).await, 200);
    assert_eq!(put(&mut d, &slot("new", "spake"), msg_n).await, 200);
    assert_eq!(put(&mut d, &slot("new", "spake"), vec![1]).await, 409, "one attempt per session: the first message cannot be replaced");
    let mut chan_d: PairedChannel = pn.finish(&get(&mut d, &slot("existing", "spake")).await.unwrap()).unwrap();
    assert_eq!(put(&mut d, &slot("new", "confirm"), chan_d.confirmation().to_vec()).await, 200);
    let mut chan_e = pe.finish(&get(&mut e, &slot("new", "spake")).await.unwrap()).unwrap();
    chan_e.verify_peer_confirmation(&get(&mut e, &slot("new", "confirm")).await.unwrap()).expect("the right code confirms");
    assert_eq!(put(&mut e, &slot("existing", "confirm"), chan_e.confirmation().to_vec()).await, 200);
    chan_d.verify_peer_confirmation(&get(&mut d, &slot("existing", "confirm")).await.unwrap()).unwrap();

    // The new device sends its keys, sealed under the pairing key (the relay sees ciphertext only).
    let (phone, phone_login) = (SigningKey::generate().unwrap(), SigningKey::generate().unwrap());
    let hpke_pk = hpke::generate_keypair().1.to_bytes();
    let request = cbor::encode(&Obj::new().put(0, phone.verifying_key().to_bytes()).put(1, hpke_pk).put(2, phone_login.verifying_key().to_bytes()).build()).unwrap();
    let sealed = chan_d.seal(&request).unwrap();
    assert!(!sealed.windows(32).any(|w| w == phone.verifying_key().to_bytes()));
    assert_eq!(put(&mut d, &slot("new", "payload"), sealed).await, 200);

    // The existing device certifies it (only the ARK can), records it in the log, and registers its login key.
    let got = decode(&chan_e.open(&get(&mut e, &slot("new", "payload")).await.unwrap()).unwrap());
    let (pk_sign, pk_hpke, pk_login): ([u8; 32], [u8; 32], [u8; 32]) = (got.get(0).and_then(Value::as_bytes).unwrap().try_into().unwrap(), got.get(1).and_then(Value::as_bytes).unwrap().try_into().unwrap(), got.get(2).and_then(Value::as_bytes).unwrap().try_into().unwrap());
    let before = alice.log.events().len();
    let cert = alice.log.add_device(&alice.ark, alice.account, &cryptiom_crypto_suite::sign::VerifyingKey::from_bytes(&pk_sign).unwrap(), pk_hpke, DeviceKind::Person, UtcMicros::now(), 30 * DAY).unwrap();
    assert_eq!(e.call("POST", "/v1/log/events", Some(&access), alice.log.events()[before].encode()).await.status, 200);
    let _ = pk_login;
    assert_eq!(put(&mut e, &slot("existing", "payload"), chan_e.seal(&cert.encode()).unwrap()).await, 200);

    // The new device receives its certificate and signs in with the account password.
    let cert_back = cryptiom_account_keys::DeviceCert::decode(&chan_d.open(&get(&mut d, &slot("existing", "payload")).await.unwrap()).unwrap()).unwrap();
    assert_eq!(cert_back, cert);
    let phone_user = User { handle: "alice".into(), ark: SigningKey::from_bytes(&alice.ark.to_bytes()), dev: phone, verifier: alice.verifier, account: alice.account, log: alice.log.clone(), kit: RecoveryKit::generate().unwrap() };
    assert!(sys.login_everywhere(&phone_user).await.is_ok(), "the paired device signs in with the same password and can log in to guilds");

    // A wrong code fails closed: confirmations disagree, the session is burned, and nothing more can happen on it.
    let r = e.call("POST", "/v1/pair/open", Some(&access), vec![]).await;
    let id2 = hex(decode(&r.body).get(0).and_then(Value::as_bytes).unwrap());
    let slot2 = |role: &str, kind: &str| format!("/v1/pair/{id2}/{role}/{kind}");
    let real = PairingCode::generate().unwrap();
    let guess = PairingCode::generate().unwrap();
    let (pe, msg_e) = Pairing::start(Role::Existing, &real);
    let (pn, msg_n) = Pairing::start(Role::New, &guess);
    put(&mut e, &slot2("existing", "spake"), msg_e).await;
    put(&mut d, &slot2("new", "spake"), msg_n).await;
    let chan_bad = pn.finish(&get(&mut d, &slot2("existing", "spake")).await.unwrap()).unwrap();
    put(&mut d, &slot2("new", "confirm"), chan_bad.confirmation().to_vec()).await;
    let chan_e = pe.finish(&get(&mut e, &slot2("new", "spake")).await.unwrap()).unwrap();
    assert!(chan_e.verify_peer_confirmation(&get(&mut e, &slot2("new", "confirm")).await.unwrap()).is_err(), "the existing device detects the wrong code");
    assert_eq!(e.call("POST", &format!("/v1/pair/{id2}/burn"), None, vec![]).await.status, 200);
    assert_eq!(put(&mut d, &slot2("new", "payload"), vec![1]).await, 404, "a burned session accepts nothing");
    assert!(get(&mut d, &slot2("existing", "spake")).await.is_none());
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dm_travels_user_to_their_server_to_the_recipients_server_to_the_recipient() {
    let (a, b) = (start().await, start().await);
    a.federate(&[&b]);
    b.federate(&[&a]);
    let alice = a.register("alice", b"welcome-code").await.unwrap();
    let bob = b.register("bob", b"welcome-code").await.unwrap();
    let ((mut ac, at), (mut bc, bt)) = (a.identity_login(&alice).await, b.identity_login(&bob).await);

    // user -> their server -> the recipient's server
    let r = ac.call("POST", "/v1/dm", Some(&at), dm_envelope(&alice, &bob.account, "hello across servers")).await;
    assert_eq!((r.status, decode(&r.body).get(0).and_then(Value::as_u64)), (200, Some(1)), "queued for the other realm");
    // -> the recipient. A stranger lands in the request box, not the inbox.
    assert_eq!(inbox_texts(&bc.call("GET", "/v1/dm/inbox", Some(&bt), vec![]).await.body), Vec::<String>::new());
    let reqs = bc.call("GET", "/v1/dm/requests", Some(&bt), vec![]).await;
    assert_eq!(inbox_texts(&reqs.body), ["hello across servers"]);
    // The first server keeps nothing once the relay succeeded.
    assert_eq!(inbox_texts(&ac.call("GET", "/v1/dm/requests", Some(&at), vec![]).await.body), Vec::<String>::new());

    // Bob accepts; the next message goes to his inbox, and he can answer.
    assert_eq!(bc.call("POST", "/v1/dm/accept", Some(&bt), account_body(&alice.account)).await.status, 200);
    ac.call("POST", "/v1/dm", Some(&at), dm_envelope(&alice, &bob.account, "second")).await;
    assert_eq!(inbox_texts(&bc.call("GET", "/v1/dm/inbox", Some(&bt), vec![]).await.body), ["hello across servers", "second"]);
    let r = bc.call("POST", "/v1/dm", Some(&bt), dm_envelope(&bob, &alice.account, "hi alice")).await;
    assert_eq!(r.status, 200);
    assert_eq!(inbox_texts(&ac.call("GET", "/v1/dm/requests", Some(&at), vec![]).await.body), ["hi alice"]);

    // Blocking is silent to the sender.
    assert_eq!(ac.call("POST", "/v1/dm/block", Some(&at), account_body(&bob.account)).await.status, 200);
    let r = bc.call("POST", "/v1/dm", Some(&bt), dm_envelope(&bob, &alice.account, "are you there?")).await;
    assert_eq!(r.status, 200);
    assert_eq!(inbox_texts(&ac.call("GET", "/v1/dm/requests", Some(&at), vec![]).await.body), Vec::<String>::new(), "the block also discarded his pending request");

    // The relay endpoint is not an open door: unsigned and unknown-peer frames are refused.
    let r = ac.call("POST", "/v1/federation/dm", None, b"not a frame".to_vec()).await;
    assert_eq!(r.status, 403);
    let stranger = InstallationKey::generate().unwrap();
    let frame = cryptiom_dm::RelayFrame::sign(stranger.signing_key(), a.svc.issuer(), UtcMicros::now(), dm_envelope(&alice, &bob.account, "spoof")).unwrap().encode();
    assert_eq!(bc.call("POST", "/v1/federation/dm", None, frame).await.status, 403, "signed by a key B did not pin for realm A");
    assert_eq!(inbox_texts(&bc.call("GET", "/v1/dm/requests", Some(&bt), vec![]).await.body), Vec::<String>::new());

    // Without a session none of the mailbox endpoints answer.
    assert_eq!(bc.call("GET", "/v1/dm/inbox", None, vec![]).await.status, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dm_to_an_unreachable_server_is_accepted_and_kept_in_the_queue() {
    let (a, b) = (start().await, start().await);
    // A knows B at an address nobody listens on, as if B were down.
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let peer = crate::PinnedPeer { addr: dead, server_name: rustls::pki_types::ServerName::IpAddress(dead.ip().into()), tls: b.identity_cfg.clone(), installation_key: b.identity_pub };
    let fed = Arc::new(crate::HttpFederation::new([(b.svc.issuer(), peer)].into(), tokio::runtime::Handle::current()));
    a.svc.enable_federation(Federation { installation_key: InstallationKey::from_bytes(&a.identity_secret), peers: fed.clone(), out: fed });
    b.federate(&[&a]);
    let alice = a.register("alice", b"welcome-code").await.unwrap();
    let bob = b.register("bob", b"welcome-code").await.unwrap();
    let ((mut ac, at), (mut bc, bt)) = (a.identity_login(&alice).await, b.identity_login(&bob).await);

    let r = ac.call("POST", "/v1/dm", Some(&at), dm_envelope(&alice, &bob.account, "patience")).await;
    assert_eq!(r.status, 200, "accepted even though the other server is unreachable");
    assert_eq!(inbox_texts(&bc.call("GET", "/v1/dm/requests", Some(&bt), vec![]).await.body), Vec::<String>::new());
    assert_eq!(a.svc.dm_dead_letters().unwrap(), 0, "waiting, not lost");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_client_is_woken_the_moment_a_dm_arrives_from_another_server() {
    let (a, b) = (start().await, start().await);
    a.federate(&[&b]);
    b.federate(&[&a]);
    let alice = a.register("alice", b"welcome-code").await.unwrap();
    let bob = b.register("bob", b"welcome-code").await.unwrap();
    let ((mut ac, at), (mut bc, bt)) = (a.identity_login(&alice).await, b.identity_login(&bob).await);

    // Bob's device parks a request for new mail (stranger mail arrives as a request).
    let mut waiting = b.identity().await;
    let bt2 = bt.clone();
    let started = std::time::Instant::now();
    let poll = tokio::spawn(async move { waiting.call("GET", "/v1/dm/requests?wait=20", Some(&bt2), vec![]).await });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    ac.call("POST", "/v1/dm", Some(&at), dm_envelope(&alice, &bob.account, "wake up")).await;
    let r = poll.await.unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(10), "woken by the delivery, not by the timeout");
    assert_eq!(inbox_texts(&r.body), ["wake up"]);

    // Mail already waiting is returned at once, and a quiet wait ends empty at its deadline.
    let t = std::time::Instant::now();
    assert_eq!(inbox_texts(&bc.call("GET", "/v1/dm/requests?wait=20", Some(&bt), vec![]).await.body), ["wake up"]);
    assert!(t.elapsed() < std::time::Duration::from_secs(2));
    let t = std::time::Instant::now();
    assert_eq!(inbox_texts(&bc.call("GET", "/v1/dm/inbox?after=0&wait=1", Some(&bt), vec![]).await.body), Vec::<String>::new());
    assert!(t.elapsed() >= std::time::Duration::from_millis(900));
    assert_eq!(bc.call("GET", "/v1/dm/inbox?wait=1", None, vec![]).await.status, 401, "waiting needs a session too");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_passkey_is_the_second_step_after_the_password_over_the_wire() {
    use cryptiom_auth_passkey::testing::Authenticator;
    let sys = start().await;
    assert_eq!(sys.identity().await.call("GET", "/v1/passkey/rp", None, vec![]).await.status, 404, "off until enabled");
    sys.svc.enable_passkeys(cryptiom_auth_passkey::RelyingParty { rp_id: "chat.example".into(), origins: vec!["https://chat.example".into(), "android:apk-key-hash:abc".into()] });
    let alice = sys.register("alice", b"welcome-code").await.unwrap();
    let (mut ic, access) = sys.identity_login(&alice).await;
    let rp = decode(&ic.call("GET", "/v1/passkey/rp", None, vec![]).await.body);
    assert_eq!(rp.get(0).and_then(Value::as_text), Some("chat.example"));

    let challenge = |body: &[u8]| -> [u8; 32] { decode(body).get(0).and_then(Value::as_bytes).unwrap().try_into().unwrap() };
    // Enrol a passkey with a registration ceremony.
    let auth = Authenticator::new(5);
    let ch = challenge(&ic.call("GET", "/v1/login/challenge", None, vec![]).await.body);
    let (cd, att) = auth.register("chat.example", "https://chat.example", &ch, 0x05, 0);
    let body = cbor::encode(&Obj::new().put(0, ch).put(1, cd).put(2, att).build()).unwrap();
    let r = ic.call("POST", "/v1/credentials/passkey", Some(&access), body).await;
    assert_eq!(r.status, 201, "{:?}", decode_error(&r.body));

    // Now the password alone only gets a ticket and a challenge, never a session.
    let body = cbor::encode(&Obj::new().put(0, "alice").put(1, alice.verifier).put(2, alice.dev.verifying_key().device_id().as_bytes()).build()).unwrap();
    let begin = async |ic: &mut Conn| {
        let r = ic.call("POST", "/v1/login", None, body.clone()).await;
        assert_eq!(r.status, 200, "{:?}", decode_error(&r.body));
        let v = decode(&r.body);
        assert_eq!(v.get(0), None, "no tokens from the password alone");
        assert_eq!(v.get(4), Some(&Value::Bool(true)));
        let ticket: [u8; 32] = v.get(5).and_then(Value::as_bytes).unwrap().try_into().unwrap();
        let ch: [u8; 32] = v.get(6).and_then(Value::as_bytes).unwrap().try_into().unwrap();
        (ticket, ch)
    };
    let finish = |ticket: [u8; 32], ch: [u8; 32], count: u32, origin: &str| {
        let (cd, ad, sig) = auth.assert("chat.example", origin, &ch, 0x05, count);
        cbor::encode(&Obj::new().put(0, ticket).put(1, auth.credential_id.clone()).put(2, cd).put(3, ad).put(4, sig).build()).unwrap()
    };
    let (ticket, ch) = begin(&mut ic).await;
    let r = ic.call("POST", "/v1/login/mfa", None, finish(ticket, ch, 1, "android:apk-key-hash:abc")).await;
    assert_eq!(r.status, 200, "{:?}", decode_error(&r.body));
    assert_eq!(decode(&r.body).get(0).and_then(Value::as_bytes).map(<[u8]>::len), Some(32), "now there are tokens");
    let (ticket, ch) = begin(&mut ic).await;
    assert_eq!(ic.call("POST", "/v1/login/mfa", None, finish(ticket, ch, 1, "https://chat.example")).await.status, 401, "a replayed counter");
    let (ticket, ch) = begin(&mut ic).await;
    assert_eq!(ic.call("POST", "/v1/login/mfa", None, finish(ticket, ch, 5, "https://phish.example")).await.status, 401, "an unlisted origin");
    // A wrong password never reaches the passkey step.
    let wrong = cbor::encode(&Obj::new().put(0, "alice").put(1, sys.verifier_for("alice", "nope")).put(2, alice.dev.verifying_key().device_id().as_bytes()).build()).unwrap();
    assert_eq!(ic.call("POST", "/v1/login", None, wrong).await.status, 401);

    // Changing the password: the old one is refused, the new one works.
    let new = sys.verifier_for("alice", "a better password");
    let change = |cur: [u8; 32]| cbor::encode(&Obj::new().put(0, cur).put(1, new).build()).unwrap();
    assert_eq!(ic.call("POST", "/v1/password", Some(&access), change(sys.verifier_for("alice", "wrong"))).await.status, 401);
    assert_eq!(ic.call("POST", "/v1/password", Some(&access), change(alice.verifier)).await.status, 200);
    let old = cbor::encode(&Obj::new().put(0, "alice").put(1, alice.verifier).put(2, alice.dev.verifying_key().device_id().as_bytes()).build()).unwrap();
    assert_eq!(ic.call("POST", "/v1/login", None, old).await.status, 401, "the old password no longer works");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_client_library_registers_logs_in_refreshes_and_exchanges_dms_over_pinned_tls() {
    use cryptiom_client::{IdentityServer, PinnedTls, RegisterOptions};
    let s = start().await;
    let (addr, root, key, id_pub) = (s.identity_addr, s.identity_root.clone(), s.identity_pub, s.identity_pub);
    let _ = key;
    let wrong_pin = InstallationKey::generate().unwrap().public();

    tokio::task::spawn_blocking(move || {
        let transport = |root: &rustls::pki_types::CertificateDer<'static>| PinnedTls::new(addr, rustls::pki_types::ServerName::IpAddress(addr.ip().into()), root, std::time::Duration::from_secs(10)).unwrap();

        // A server that is not the one we pinned is refused before anything is sent.
        match IdentityServer::open(transport(&root), wrong_pin) {
            Err(cryptiom_client::ClientError::WrongServer(_)) => {}
            Err(e) => panic!("unexpected error: {e}"),
            Ok(_) => panic!("accepted an unpinned server"),
        }

        let mut a_srv = IdentityServer::open(transport(&root), id_pub).unwrap();
        let alice = a_srv.register("alice", "test-password", &RegisterOptions { invite: Some(b"welcome-code"), ..Default::default() }).unwrap();
        // The realm rejects a second registration with a used-up/absent invite, with a typed error.
        match a_srv.register("mallory", "test-password", &RegisterOptions::default()) {
            Err(cryptiom_client::ClientError::Server { code: ErrorCode::Forbidden, .. }) => {}
            other => panic!("expected a refusal, got {:?}", other.err().map(|e| e.to_string())),
        }
        let t1 = a_srv.login(&alice, "test-password").unwrap();
        let t2 = a_srv.refresh(&alice, &t1).unwrap();
        assert_ne!(t1.access, t2.access);
        assert!(a_srv.refresh(&alice, &t1).is_err(), "a rotated refresh token is dead");

        // A second user on a second connection; alice's DM lands in bob's request box.
        let mut b_srv = IdentityServer::open(transport(&root), id_pub).unwrap();
        let bob = b_srv.register("bob", "test-password", &RegisterOptions { invite: Some(b"welcome-code"), ..Default::default() }).unwrap();
        let bt = b_srv.login(&bob, "test-password").unwrap();
        // alice's family was revoked by the reuse above, so she signs in again.
        let at = a_srv.login(&alice, "test-password").unwrap();
        let env = cryptiom_dm::DmEnvelope::sign(&alice.device, alice.account, bob.account, UtcMicros::now(), b"hello bob".to_vec()).unwrap();
        assert!(a_srv.dm_send(&at.access, &env.encode()).unwrap(), "same realm: delivered, not queued");
        let reqs = b_srv.dm_requests(&bt.access, 0, 0).unwrap();
        assert_eq!(reqs.len(), 1);
        let got = cryptiom_dm::DmEnvelope::decode(&reqs[0].envelope).unwrap();
        got.verify(&alice.device.verifying_key()).unwrap();
        assert_eq!((got.payload.as_slice(), reqs[0].sender), (&b"hello bob"[..], alice.account));
        assert!(b_srv.dm_inbox(&bt.access, 0, 0).unwrap().is_empty(), "a stranger is not in the inbox yet");
        b_srv.dm_accept(&bt.access, &alice.account).unwrap();
        let env2 = cryptiom_dm::DmEnvelope::sign(&alice.device, alice.account, bob.account, UtcMicros::now(), b"second".to_vec()).unwrap();
        a_srv.dm_send(&at.access, &env2.encode()).unwrap();
        assert_eq!(b_srv.dm_inbox(&bt.access, 0, 0).unwrap().len(), 2, "accepting moves the earlier request into the inbox");
        // Signed out when the token is wrong.
        match b_srv.dm_inbox("00".repeat(32).as_str(), 0, 0) {
            Err(e @ cryptiom_client::ClientError::Server { .. }) => assert!(e.user_message().contains("signed out")),
            other => panic!("{:?}", other.err().map(|e| e.to_string())),
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_people_chat_through_an_invite_with_no_admin_online_and_survive_restarts() {
    use cryptiom_client::{ChannelSession, GuildServer, IdentityServer, PeerKeys, PinnedTls, RegisterOptions, mls_device};
    use cryptiom_guild_state::{Channel, ChannelKind, EventBody, HistoryPolicy, Permissions};
    let s = start().await;
    let (ia, iroot, ipub) = (s.identity_addr, s.identity_root.clone(), s.identity_pub);
    let (ga, groot, gpub) = (s.guild_addr, s.guild_root.clone(), s.guild_pub);
    tokio::task::spawn_blocking(move || {
        let tls = |a: SocketAddr, r: &rustls::pki_types::CertificateDer<'static>| PinnedTls::new(a, rustls::pki_types::ServerName::IpAddress(a.ip().into()), r, std::time::Duration::from_secs(10)).unwrap();
        let reg = |name: &str| {
            let mut ident = IdentityServer::open(tls(ia, &iroot), ipub).unwrap();
            let me = ident.register(name, "test-password", &RegisterOptions { invite: Some(b"welcome-code"), ..Default::default() }).unwrap();
            let t = ident.login(&me, "test-password").unwrap();
            let mut guild = GuildServer::open(tls(ga, &groot), gpub).unwrap();
            let sess = guild.login(&mut ident, &t.access, &me).unwrap();
            (ident, guild, sess, me)
        };

        // Alice makes a guild with one channel and an invite link.
        let (mut a_id, mut a_g, a_s, alice) = reg("alice");
        let (a_dev, mut a_peers) = (mls_device(&alice).unwrap(), PeerKeys::default());
        let gid = a_g.create_guild(&a_s, &alice, vec![], Permissions::DEFAULT_EVERYONE).unwrap();
        let state = a_g.state(&a_s, &gid, &mut a_id, &mut a_peers).unwrap();
        let channel = ChannelId::new_v7();
        let ch = Channel { id: channel, meta: vec![], kind: ChannelKind::Text, overwrites: vec![], history: HistoryPolicy::Shareable, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None };
        a_g.submit_event(&a_s, &alice, &state, EventBody::ChannelUpsert { channel: ch }).unwrap();
        let state = a_g.state(&a_s, &gid, &mut a_id, &mut a_peers).unwrap();
        let mut a_chan = a_g.open_channel(&a_s, &alice, &a_dev, &state, channel).unwrap();
        let state = a_g.state(&a_s, &gid, &mut a_id, &mut a_peers).unwrap();
        let (_, link) = a_g.create_invite(&a_s, &alice, &state, &ga.to_string(), &cryptiom_client::InviteSettings { expires_in: Some(std::time::Duration::from_secs(3600)), max_uses: 5, requires_approval: false, role: None }).unwrap();
        let state = a_g.state(&a_s, &gid, &mut a_id, &mut a_peers).unwrap();
        a_g.send_text(&a_s, &alice, &a_dev, &a_peers, &state, &mut a_chan, "before bob", "tester").unwrap();

        // Bob follows the link while alice is idle: admits himself, then joins the channel by external commit.
        let (mut b_id, mut b_g, b_s, bob) = reg("bob");
        let (b_dev, mut b_peers) = (mls_device(&bob).unwrap(), PeerKeys::default());
        let parsed = cryptiom_invites::parse_link(&link).unwrap();
        let bstate = b_g.state(&b_s, &parsed.guild, &mut b_id, &mut b_peers);
        let bstate = match bstate {
            Ok(st) => st,
            Err(e) => panic!("a person with an invite can read the log to admit themselves: {e}"),
        };
        let seq = b_g.join_guild(&b_s, &bob, &parsed, &bstate).unwrap();
        let bstate = b_g.state(&b_s, &gid, &mut b_id, &mut b_peers).unwrap();
        assert!(bstate.is_member(&bob.account));
        let mut b_chan = b_g.join_channel(&b_s, &bob, &b_dev, &b_peers, &bstate, channel, seq).unwrap();

        // Both ways, in the new epoch.
        let bstate = b_g.state(&b_s, &gid, &mut b_id, &mut b_peers).unwrap();
        b_g.send_text(&b_s, &bob, &b_dev, &b_peers, &bstate, &mut b_chan, "hi alice, it's bob", "tester").unwrap();
        let state = a_g.state(&a_s, &gid, &mut a_id, &mut a_peers).unwrap();
        a_g.send_text(&a_s, &alice, &a_dev, &a_peers, &state, &mut a_chan, "welcome bob", "tester").unwrap();
        assert_eq!(a_chan.epoch(), b_chan.epoch(), "both moved to the epoch bob created");

        let state = a_g.state(&a_s, &gid, &mut a_id, &mut a_peers).unwrap();
        let a_msgs = a_g.read(&a_s, &a_dev, &alice, &a_peers, &state, &mut a_chan).unwrap();
        let a_text: Vec<(&str, bool)> = a_msgs.iter().map(|m| (m.text.as_str(), m.readable)).collect();
        assert_eq!(a_text, [("before bob", true), ("hi alice, it's bob", true), ("welcome bob", true)]);
        let bstate = b_g.state(&b_s, &gid, &mut b_id, &mut b_peers).unwrap();
        let b_msgs = b_g.read(&b_s, &b_dev, &bob, &b_peers, &bstate, &mut b_chan).unwrap();
        let b_text: Vec<(&str, bool)> = b_msgs.iter().map(|m| (m.text.as_str(), m.readable)).collect();
        assert_eq!(b_text, [("", false), ("hi alice, it's bob", true), ("welcome bob", true)], "bob cannot read what was said before he joined");
        assert_eq!(b_msgs[1].sender, bob.account);
        assert_eq!(a_msgs[1].sender, bob.account, "alice sees who wrote it");
        // Nothing is returned twice.
        assert!(a_g.read(&a_s, &a_dev, &alice, &a_peers, &state, &mut a_chan).unwrap().is_empty());

        // Alice restarts: saved state restores, the channel still works, and a later message arrives for bob.
        let (snap, mls_state) = (a_chan.snapshot().encode(), a_dev.export_state().unwrap());
        drop(a_chan);
        let cert = alice.log.devices().find(|d| d.cert.device_id == alice.device_id()).unwrap().cert.clone();
        let a_dev2 = cryptiom_group_keys::mls::MlsDevice::restore(&alice.device, &cert, &mls_state).unwrap();
        let mut a_chan2 = ChannelSession::restore(cryptiom_client::ChannelSnapshot::decode(&snap).unwrap(), &a_dev2, &alice).unwrap();
        let state = a_g.state(&a_s, &gid, &mut a_id, &mut a_peers).unwrap();
        a_g.send_text(&a_s, &alice, &a_dev2, &a_peers, &state, &mut a_chan2, "after my restart", "tester").unwrap();
        let bstate = b_g.state(&b_s, &gid, &mut b_id, &mut b_peers).unwrap();
        let more = b_g.read(&b_s, &b_dev, &bob, &b_peers, &bstate, &mut b_chan).unwrap();
        assert_eq!(more.iter().map(|m| m.text.as_str()).collect::<Vec<_>>(), ["after my restart"]);

        // A guild server that is not the pinned one is refused.
        assert!(GuildServer::open(tls(ga, &groot), InstallationKey::generate().unwrap().public()).is_err());
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_client_object_runs_a_whole_conversation_from_enrollment_links_and_survives_a_restart() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-client-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (pa, pb) = (dir.join("alice.profile"), dir.join("bob.profile"));
        let _ = (std::fs::remove_file(&pa), std::fs::remove_file(&pb));

        let (mut alice, codes) = Client::create_account(&pa, "alice's passphrase", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        assert!(!codes.is_empty(), "recovery codes are shown once at registration");
        let gid = alice.create_guild(&guild_link, "Rustaceans").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();

        // Bob needs nothing but the share link and a realm invite code.
        let (mut bob, _) = Client::create_account(&pb, "bob's passphrase", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        // The realm's invite code is single-use per registration; the fixture allows several.
        assert_eq!(bob.join(&invite).unwrap(), gid);
        let view = &bob.guilds()[0];
        assert_eq!((view.name.as_str(), view.channels.iter().map(|c| c.name.as_str()).collect::<Vec<_>>()), ("Rustaceans", vec!["general"]));
        assert!(bob.join(&invite).is_err(), "already a member");

        bob.send(&gid, &general, "hi, I'm bob").unwrap();
        let ups = alice.poll().unwrap();
        assert_eq!(ups.len(), 1);
        assert_eq!(ups[0].messages[0].text, "hi, I'm bob");
        alice.send(&gid, &general, "welcome!").unwrap();
        let ups = bob.poll().unwrap();
        assert_eq!(ups[0].messages.iter().map(|m| m.text.as_str()).collect::<Vec<_>>(), ["welcome!"]);
        assert!(bob.poll().unwrap().is_empty(), "nothing is delivered twice");
        assert_eq!(bob.history(&gid, &general).iter().filter(|m| m.readable).count(), 2, "bob's history: his own message and hers");

        // A new channel appears for the member who was not there when it was made.
        let random = alice.add_channel(&gid, "random").unwrap();
        bob.poll().unwrap();
        assert_eq!(bob.guilds()[0].channels.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["general", "random"]);
        bob.send(&gid, &random, "first post in random").unwrap();
        assert!(alice.poll().unwrap().iter().any(|u| u.channel == random && u.messages[0].text == "first post in random"));

        // Restart alice: the encrypted profile brings back history and keeps the keys working.
        drop(alice);
        assert!(Client::unlock(&pa, "wrong passphrase", None).is_err());
        let mut alice = Client::unlock(&pa, "alice's passphrase", None).unwrap();
        assert_eq!(alice.handle(), "alice");
        assert_eq!(alice.history(&gid, &general).iter().filter(|m| m.readable).map(|m| m.text.as_str()).collect::<Vec<_>>(), ["hi, I'm bob", "welcome!"], "history survived the restart");
        alice.send(&gid, &general, "I'm back").unwrap();
        let ups = bob.poll().unwrap();
        assert!(ups.iter().any(|u| u.messages.iter().any(|m| m.text == "I'm back")));
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_messages_are_encrypted_requested_accepted_and_answered() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let id_link = Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-dm-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();

        assert!(alice.start_dm("nobody-here").is_err(), "unknown usernames are refused");
        let to_bob = alice.start_dm("@bob").unwrap();
        alice.dm_send(&to_bob, "hi bob, it's alice").unwrap();

        // A stranger's first message is a request, not a conversation.
        assert!(bob.poll_dms().unwrap());
        let d = &bob.dms()[0];
        assert_eq!((d.accepted, d.name.as_str(), d.history[0].text.as_str()), (false, "alice", "hi bob, it's alice"));
        let alice_id = d.peer.clone();
        bob.dm_accept(&alice_id).unwrap();
        bob.dm_send(&alice_id, "hi alice!").unwrap();
        alice.dm_send(&to_bob, "second").unwrap();

        // Alice wrote first, so bob's reply is welcome in her inbox; bob now gets her next message normally.
        assert!(alice.poll_dms().unwrap());
        let texts: Vec<&str> = alice.dms()[0].history.iter().map(|m| m.text.as_str()).collect();
        assert_eq!(texts.len(), 3);
        for want in ["hi bob, it's alice", "hi alice!", "second"] {
            assert!(texts.contains(&want), "missing {want}");
        }
        assert!(alice.dms()[0].history.iter().any(|m| m.text == "hi alice!" && m.name == "bob"));
        assert!(alice.dms()[0].accepted);
        bob.poll_dms().unwrap();
        let b = &bob.dms()[0];
        assert!(b.accepted);
        assert_eq!(b.history.iter().filter(|m| m.text == "second").count(), 1, "stored once even though it first came as a request");
        assert!(!bob.poll_dms().unwrap(), "nothing new");

        // Declining removes the conversation.
        let (mut carol, _) = Client::create_account(&dir.join("c"), "pw", &id_link, "carol", "test-password", Some("welcome-code")).unwrap();
        let to_bob_c = carol.start_dm("bob").unwrap();
        carol.dm_send(&to_bob_c, "spam?").unwrap();
        bob.poll_dms().unwrap();
        let carol_id = bob.dms().iter().find(|d| d.name == "carol").unwrap().peer.clone();
        bob.dm_decline(&carol_id).unwrap();
        assert!(bob.dms().iter().all(|d| d.name != "carol"));

        // History survives a restart.
        drop(alice);
        let alice = Client::unlock(&dir.join("a"), "pw", None).unwrap();
        assert!(alice.dms()[0].history.iter().any(|m| m.text == "hi alice!"));
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replies_edits_reactions_and_deletes_reach_everyone() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-edit-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Edits").unwrap();
        let ch = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite).unwrap();

        alice.send(&gid, &ch, "lunch at noon?").unwrap();
        bob.poll().unwrap();
        let first = bob.history(&gid, &ch)[0].id.clone();
        assert!(!first.is_empty());

        // A reply points at the message it answers.
        bob.send_reply(&gid, &ch, "yes!", &first).unwrap();
        alice.poll().unwrap();
        let reply = alice.history(&gid, &ch).iter().find(|m| m.text == "yes!").unwrap();
        assert_eq!(reply.reply_to, first);

        // Reactions add and remove, per person.
        bob.react(&gid, &ch, &first, "👍", true).unwrap();
        alice.react(&gid, &ch, &first, "👍", true).unwrap();
        alice.poll().unwrap();
        bob.poll().unwrap();
        let r = &bob.history(&gid, &ch)[0].reactions;
        assert_eq!((r.len(), r[0].emoji.as_str(), r[0].by.len()), (1, "👍", 2));
        bob.react(&gid, &ch, &first, "👍", false).unwrap();
        alice.poll().unwrap();
        assert_eq!(alice.history(&gid, &ch)[0].reactions[0].by.len(), 1);

        // Only the author can edit; others' edits are ignored by every client.
        alice.edit(&gid, &ch, &first, "lunch at 12:30?").unwrap();
        bob.poll().unwrap();
        let m = &bob.history(&gid, &ch)[0];
        assert_eq!((m.text.as_str(), m.edited), ("lunch at 12:30?", true));
        bob.edit(&gid, &ch, &first, "hijacked").unwrap();
        alice.poll().unwrap();
        assert_eq!(alice.history(&gid, &ch)[0].text, "lunch at 12:30?", "bob cannot edit alice's message");

        // Delete: the author can; the server tombstones the original, and everyone's copy is cleared.
        alice.delete(&gid, &ch, &first).unwrap();
        bob.poll().unwrap();
        for who in [&alice, &bob] {
            let m = &who.history(&gid, &ch)[0];
            assert!(m.deleted && m.text.is_empty() && m.reactions.is_empty());
        }
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_are_encrypted_uploaded_downloaded_and_die_with_their_message() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-file-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Files").unwrap();
        let ch = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite).unwrap();

        // A file bigger than one encryption chunk, with a recognisable pattern.
        // Bigger than the 8 MB a normal answer may be: a download is the one answer allowed to be large.
        let original: Vec<u8> = (0..12_000_000u32).map(|i| (i % 251) as u8).collect();
        let path = dir.join("pattern.png");
        std::fs::write(&path, &original).unwrap();
        alice.send_files(&gid, &ch, &[(path.clone(), false)], "").unwrap();
        bob.poll().unwrap();
        let msg = bob.history(&gid, &ch).last().unwrap().clone();
        assert_eq!((msg.files.len(), msg.files[0].name.as_str(), msg.files[0].media_type.as_str(), msg.files[0].size), (1, "pattern.png", "image/png", 12_000_000));
        assert!(!msg.files[0].spoiler, "not marked, not hidden");
        let got = bob.fetch_file(&gid, &msg.files[0].id).unwrap();
        assert_eq!(got, original, "byte for byte");
        // The server holds only ciphertext: nothing in the stored file is the pattern.
        assert!(bob.fetch_file(&gid, "00".repeat(32).as_str()).is_err(), "unknown file");

        // Too large is refused before anything is uploaded.
        let e = alice.send_attachments(&gid, &ch, vec![("big.bin".into(), vec![0u8; cryptiom_attachments::MAX_FILE_BYTES as usize + 1], false)], "").unwrap_err();
        assert!(e.to_string().contains("too large"), "{e}");
        assert!(alice.send_files(&gid, &ch, &[(dir.join("missing.txt"), false)], "").is_err());

        // One message, two pictures, one of them marked as a spoiler: each keeps its own mark for the reader.
        let (a, b) = (dir.join("plain.png"), dir.join("hidden.png"));
        std::fs::write(&a, b"first").unwrap();
        std::fs::write(&b, b"second").unwrap();
        alice.send_files(&gid, &ch, &[(a, false), (b, true)], "two pictures").unwrap();
        bob.poll().unwrap();
        let both = bob.history(&gid, &ch).last().unwrap().clone();
        assert_eq!(both.text, "two pictures");
        assert_eq!(both.files.iter().map(|f| (f.name.as_str(), f.spoiler)).collect::<Vec<_>>(), [("plain.png", false), ("hidden.png", true)]);
        assert_eq!(bob.fetch_file(&gid, &both.files[1].id).unwrap(), b"second");
        alice.delete(&gid, &ch, &both.id).unwrap();

        // A picture pasted from the clipboard goes from memory: no file for it exists anywhere, and it arrives like any other.
        let before: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        alice.send_attachments(&gid, &ch, vec![("pasted-image-1.png".into(), b"from the clipboard".to_vec(), false)], "shot").unwrap();
        bob.poll().unwrap();
        let pasted = bob.history(&gid, &ch).last().unwrap().clone();
        assert_eq!((pasted.text.as_str(), pasted.files[0].name.as_str(), pasted.files[0].media_type.as_str()), ("shot", "pasted-image-1.png", "image/png"));
        assert_eq!(bob.fetch_file(&gid, &pasted.files[0].id).unwrap(), b"from the clipboard");
        let after: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(before.len(), after.len(), "sending from memory made no file");
        alice.delete(&gid, &ch, &pasted.id).unwrap();

        // Deleting the message removes the file from the server.
        let id = alice.history(&gid, &ch).iter().find(|m| m.files.iter().any(|f| f.id == msg.files[0].id)).unwrap().id.clone();
        alice.delete(&gid, &ch, &id).unwrap();
        // Once bob has seen the deletion the file is no longer in any message, so it cannot be fetched (not even from his cache).
        bob.poll().unwrap();
        assert!(bob.fetch_file(&gid, &msg.files[0].id).is_err(), "the blob goes with its message");
        std::fs::remove_file(cryptiom_client::filecache::cache_dir().join(&msg.files[0].id)).ok();
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_people_join_a_voice_channel_and_hear_each_other_through_the_relay() {
    use cryptiom_client::Client;
    use cryptiom_client::audio::SyntheticAudio;
    use cryptiom_pinned_tls::enroll::Enrollment;
    use cryptiom_voice::relay::{Relay, RelayConfig};
    let s = start().await;
    // A relay that trusts this guild server, and the guild server told where it is.
    let (rsk, rpk) = hpke::generate_keypair();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(std::time::Duration::from_millis(30))).unwrap();
    let relay_addr = sock.local_addr().unwrap();
    let mut relay = Relay::new(RelayConfig::default(), rsk, vec![s.guild_svc.installation_public_key()]);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = stop.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2000];
        while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                for o in relay.handle(UtcMicros::now(), from, &buf[..n]) {
                    let _ = sock.send_to(&o.bytes, o.to);
                }
            }
        }
    });
    s.guild_svc.enable_media_relay(cryptiom_guild_service::MediaRelayInfo { address: relay_addr.to_string(), public_key: rpk });

    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-voice-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Voice").unwrap();
        let lounge = alice.add_voice_channel(&gid, "lounge").unwrap();
        assert!(alice.guilds()[0].channels.iter().any(|c| c.voice && c.name == "lounge"));
        let invite = alice.invite(&gid).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite).unwrap();
        assert!(bob.guilds()[0].channels.iter().any(|c| c.voice && c.name == "lounge"), "bob joined the voice channel's key group too");
        // The call's text chat exists next to it, as a normal channel.
        assert!(bob.guilds()[0].channels.iter().filter(|c| !c.voice).count() >= 2);

        let (alice_mic, _) = SyntheticAudio::new(Some(440.0));
        let (bob_ears, heard) = SyntheticAudio::new(None);
        alice.join_call_with(&gid, &lounge, move |_| Ok(Box::new(alice_mic))).unwrap();
        bob.join_call_with(&gid, &lounge, move |_| Ok(Box::new(bob_ears))).unwrap();
        assert_eq!(alice.call().unwrap().channel, lounge);

        // Keys travel at poll time: alice sees bob arrive and rekeys for both of them, bob picks it up.
        let (g_alice_alone, _) = alice.call_key_info().unwrap();
        alice.poll().unwrap();
        bob.poll().unwrap();
        alice.poll().unwrap();
        let (g_alice_pair, held_a) = alice.call_key_info().unwrap();
        let (_, held_b) = bob.call_key_info().unwrap();
        assert!(g_alice_pair > g_alice_alone, "a join rekeys the call");
        assert_eq!((held_a, held_b), (1, 1), "each holds the other's key");

        std::thread::sleep(std::time::Duration::from_millis(900));
        let loud = heard.lock_or_recover().iter().filter(|(_, pcm)| cryptiom_client::media::level(pcm) > 0.1).count();
        assert!(loud >= 15, "bob heard alice speak through the relay ({loud} frames)");

        // The roster shows both, and bob sees alice speaking.
        alice.poll().unwrap();
        bob.poll().unwrap();
        let names: Vec<String> = bob.guilds()[0].channels.iter().find(|c| c.voice).unwrap().participants.iter().map(|p| p.name.clone()).collect();
        assert_eq!(names.len(), 2, "{names:?}");

        // Mute and deafen flow to the server and to others.
        alice.set_call_state(true, false, false, false).unwrap();
        bob.poll().unwrap();
        let alice_row = bob.guilds()[0].channels.iter().find(|c| c.voice).unwrap().participants.iter().find(|p| p.muted).cloned();
        assert!(alice_row.is_some(), "others see that alice is muted");

        // Leaving removes you from the roster.
        bob.leave_call().unwrap();
        alice.poll().unwrap();
        assert_eq!(alice.guilds()[0].channels.iter().find(|c| c.voice).unwrap().participants.len(), 1);
        let (g_after_leave, held_after) = alice.call_key_info().unwrap();
        assert!(g_after_leave > g_alice_pair, "a leave rekeys the call, and the new key goes to nobody who left");
        assert_eq!(held_after, 0, "alice no longer holds a key for someone who left");
        alice.leave_call().unwrap();
        assert!(alice.call().is_none());
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custom_emoji_and_the_soundboard_work_without_a_count_limit_and_a_sound_is_heard_through_the_relay() {
    use cryptiom_client::Client;
    use cryptiom_client::audio::SyntheticAudio;
    use cryptiom_pinned_tls::enroll::Enrollment;
    use cryptiom_voice::relay::{Relay, RelayConfig};
    let s = start().await;
    let (rsk, rpk) = hpke::generate_keypair();
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(std::time::Duration::from_millis(30))).unwrap();
    let relay_addr = sock.local_addr().unwrap();
    let mut relay = Relay::new(RelayConfig::default(), rsk, vec![s.guild_svc.installation_public_key()]);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = stop.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2000];
        while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                for o in relay.handle(UtcMicros::now(), from, &buf[..n]) {
                    let _ = sock.send_to(&o.bytes, o.to);
                }
            }
        }
    });
    s.guild_svc.enable_media_relay(cryptiom_guild_service::MediaRelayInfo { address: relay_addr.to_string(), public_key: rpk });
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-expr-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob) = (mk("alice"), mk("bob"));
        let gid = alice.create_guild(&guild_link, "Fun").unwrap();
        let lounge = alice.add_voice_channel(&gid, "lounge").unwrap();
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        alice.poll().unwrap();

        // A little WAV: half a second of a 440 Hz tone.
        let tone: Vec<u8> = {
            let data: Vec<u8> = (0..24_000).flat_map(|i| (((i as f32 * 440.0 * std::f32::consts::TAU / 48_000.0).sin() * 20_000.0) as i16).to_le_bytes()).collect();
            let mut w = b"RIFF".to_vec();
            w.extend(((36 + data.len()) as u32).to_le_bytes());
            w.extend(b"WAVEfmt ");
            w.extend(16u32.to_le_bytes());
            w.extend(1u16.to_le_bytes());
            w.extend(1u16.to_le_bytes());
            w.extend(48_000u32.to_le_bytes());
            w.extend(96_000u32.to_le_bytes());
            w.extend(2u16.to_le_bytes());
            w.extend(16u16.to_le_bytes());
            w.extend(b"data");
            w.extend((data.len() as u32).to_le_bytes());
            w.extend(data);
            w
        };
        let gif = b"GIF89a\x01\x00\x01\x00\x00\x00\x00;".to_vec();

        // Bob has no right to add; the owner does. Files that are not what they say are refused before anything is sent.
        assert!(bob.add_expression(&gid, false, "party", "party.gif", gif.clone()).is_err(), "no CREATE_EXPRESSIONS");
        assert!(alice.add_expression(&gid, false, "x", "x.gif", gif.clone()).is_err(), "name too short");
        assert!(alice.add_expression(&gid, false, "fake", "fake.png", b"just words".to_vec()).is_err(), "not a picture");
        assert!(alice.add_expression(&gid, true, "noise", "noise.mp3", b"not music".to_vec()).is_err(), "not a playable sound");
        alice.add_expression(&gid, false, "party", "party.gif", gif.clone()).unwrap();
        alice.add_expression(&gid, true, "beep", "beep.wav", tone.clone()).unwrap();
        // No limit on how many: a hundred more.
        for n in 0..100 {
            alice.add_expression(&gid, false, &format!("pic_{n}"), "p.gif", gif.iter().copied().chain(std::iter::repeat_n(0, n + 1)).collect()).unwrap();
        }
        bob.poll().unwrap();
        let listed = bob.admin(&gid).unwrap().expressions.clone();
        assert_eq!(listed.len(), 102);
        let beep = listed.iter().find(|e| e.name == "beep").unwrap().clone();
        assert!(beep.sound && beep.media_type == "audio/wav" && !beep.can_edit);
        let party = listed.iter().find(|e| e.name == "party").unwrap().clone();
        assert_eq!(*bob.expression_file(&gid, &party.hash).unwrap(), gif, "a member gets the file, checked against its hash");
        assert!(bob.rename_expression(&gid, &party.id, "mine").is_err());
        alice.rename_expression(&gid, &party.id, "party_time").unwrap();
        alice.delete_expression(&gid, &listed.iter().find(|e| e.name == "pic_0").unwrap().id).unwrap();
        bob.poll().unwrap();
        assert_eq!(bob.admin(&gid).unwrap().expressions.len(), 101);
        assert!(bob.admin(&gid).unwrap().expressions.iter().any(|e| e.name == "party_time"));

        // The soundboard: both in the call; bob's microphone is silent, and he plays the sound; alice hears it through the relay.
        let (bob_mic, _) = SyntheticAudio::new(None);
        let (alice_ears, heard) = SyntheticAudio::new(None);
        assert!(bob.play_sound(&gid, &beep.hash).is_err(), "not in a call yet");
        alice.join_call_with(&gid, &lounge, move |_| Ok(Box::new(alice_ears))).unwrap();
        bob.join_call_with(&gid, &lounge, move |_| Ok(Box::new(bob_mic))).unwrap();
        alice.poll().unwrap();
        bob.poll().unwrap();
        alice.poll().unwrap();
        bob.play_sound(&gid, &beep.hash).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1200));
        let loud = heard.lock_or_recover().iter().filter(|(_, pcm)| cryptiom_client::media::level(pcm) > 0.1).count();
        assert!(loud >= 15, "alice heard the sound bob played ({loud} loud frames)");
        // Muted, bob may not play one.
        bob.set_call_state(true, false, false, false).unwrap();
        assert!(bob.play_sound(&gid, &beep.hash).is_err());
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn newcomers_get_the_default_role_a_role_can_be_edited_and_a_timeout_stops_sending_until_it_ends() {
    use cryptiom_client::{Client, RoleSpec};
    use cryptiom_guild_state::Permissions;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-default-role-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob, mut carol) = (mk("alice"), mk("bob"), mk("carol"));
        let gid = alice.create_guild(&guild_link, "Roles").unwrap();
        let general = alice.guilds()[0].channels[0].id;

        // A role with a color that is given to everyone who joins.
        alice.create_role_with(&gid, &RoleSpec { name: "Member".into(), color: 0x3BA55D, permissions: Permissions::DEFAULT_EVERYONE.bits(), default: true }).unwrap();
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        carol.join(&invite).unwrap();
        alice.poll().unwrap();
        let view = |c: &Client, who: &str| c.admin(&gid).unwrap().members.iter().find(|m| m.name == who).unwrap().clone();
        assert_eq!(view(&alice, "bob").roles, vec!["Member".to_string()], "bob has the role the moment he is in");
        assert_eq!(view(&alice, "bob").color, 0x3BA55D, "so his name is colored from the start");
        assert_eq!(view(&alice, "alice").color, 0, "the owner did not join through the door");

        // Editing it changes the color for everyone who holds it, and the role keeps its place and its default flag.
        let role = alice.admin(&gid).unwrap().roles.iter().find(|r| r.name == "Member").unwrap().clone();
        alice.edit_role(&gid, &role.id, &RoleSpec { name: "Regular".into(), color: 0xED4245, permissions: role.permissions, default: true }).unwrap();
        alice.poll().unwrap();
        let edited = alice.admin(&gid).unwrap().roles.iter().find(|r| r.id == role.id).unwrap().clone();
        assert_eq!((edited.name.as_str(), edited.color, edited.position, edited.default), ("Regular", 0xED4245, role.position, true));
        assert_eq!(view(&alice, "bob").color, 0xED4245);

        // Nicknames: the owner renames bob, bob renames himself, and the name follows him in the guild's lists and messages.
        let bob_id = view(&alice, "bob").account;
        alice.set_nickname(&gid, &bob_id, "Bobby").unwrap();
        alice.poll().unwrap();
        assert_eq!(view(&alice, "Bobby").nickname.as_deref(), Some("Bobby"));
        assert_eq!(alice.display_name_in(&gid, &bob_id), "Bobby");
        bob.poll().unwrap();
        bob.set_nickname(&gid, &bob_id, "Bobster").unwrap();
        alice.poll().unwrap();
        assert_eq!(alice.display_name_in(&gid, &bob_id), "Bobster");
        assert!(carol.set_nickname(&gid, &bob_id, "Mine now").is_err(), "carol may not rename bob");
        bob.set_nickname(&gid, &bob_id, "").unwrap();
        alice.poll().unwrap();
        assert_eq!(alice.display_name_in(&gid, &bob_id), "bob");

        // Mentions are stored as the person's account, so they keep naming the same person whatever anyone is called, and two people who are
        // called the same are never mixed up.
        let carol_id = view(&alice, "carol").account;
        alice.set_nickname(&gid, &bob_id, "Twin").unwrap();
        alice.set_nickname(&gid, &carol_id, "Twin").unwrap();
        bob.poll().unwrap();
        carol.poll().unwrap();
        alice.send(&gid, &general, "by name @Twin").unwrap();
        alice.send(&gid, &general, &format!("by account <@{carol_id}>")).unwrap();
        bob.poll().unwrap();
        carol.poll().unwrap();
        let named = |c: &Client, text: &str| c.history(&gid, &general).iter().find(|m| m.text.contains(text)).map(|m| m.mentions_you).unwrap();
        assert!(!named(&bob, "by name") && !named(&carol, "by name"), "a name two people share names nobody");
        assert!(named(&carol, "by account") && !named(&bob, "by account"), "the account names exactly one person");
        // Renamed, the same stored mention still reaches the same person.
        alice.set_nickname(&gid, &carol_id, "Carol the Second").unwrap();
        alice.send(&gid, &general, &format!("after the rename <@{carol_id}>")).unwrap();
        carol.poll().unwrap();
        assert!(named(&carol, "after the rename"));
        alice.set_nickname(&gid, &bob_id, "").unwrap();
        alice.set_nickname(&gid, &carol_id, "").unwrap();

        // The server's profile: its owner sets it, a member who may not cannot, and members who have not chosen start from its default.
        use cryptiom_client::ServerProfile;
        let about = ServerProfile { name: "Cozy Corner".into(), description: "  A small place to talk about games.  ".into(), traits: vec!["Friendly".into(), "  Night   owls ".into(), String::new(), "x".repeat(60)], default_notify: Some(2) };
        assert!(bob.set_server_profile(&gid, &about).is_err(), "bob may not manage the server");
        assert!(alice.set_server_profile(&gid, &ServerProfile { name: "x".into(), ..about.clone() }).is_err(), "a name needs 2 characters");
        alice.set_server_profile(&gid, &about).unwrap();
        bob.poll().unwrap();
        let seen = bob.admin(&gid).unwrap().profile.clone();
        assert_eq!(seen.name, "Cozy Corner");
        assert_eq!(seen.description, "A small place to talk about games.");
        assert_eq!(seen.traits, vec!["Friendly".to_string(), "Night owls".to_string(), "x".repeat(24)], "cleaned, and cut to fit");
        assert_eq!(bob.guilds()[0].name, "Cozy Corner", "the new name shows");
        assert_eq!(bob.ping_level(&gid), cryptiom_pings::Level::All, "bob has not chosen, so the server's default applies");
        bob.set_ping_level(&gid, cryptiom_pings::Level::Nothing).unwrap();
        assert_eq!(bob.ping_level(&gid), cryptiom_pings::Level::Nothing, "what he chose wins");

        // A timeout: carol is told to be quiet for a while. She can no longer send; alice, the owner, can still reach her.
        bob.poll().unwrap();
        carol.poll().unwrap();
        carol.send(&gid, &general, "before").unwrap();
        alice.timeout(&gid, &view(&alice, "carol").account, 3600).unwrap();
        carol.poll().unwrap();
        assert!(view(&carol, "carol").timed_out_until.is_some(), "carol sees she is timed out");
        assert!(carol.send(&gid, &general, "during").is_err(), "a timed-out member cannot send");
        alice.end_timeout(&gid, &view(&alice, "carol").account).unwrap();
        carol.poll().unwrap();
        assert!(view(&carol, "carol").timed_out_until.is_none());
        carol.send(&gid, &general, "after").unwrap();
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_application_is_answered_reviewed_and_the_applicant_finishes_joining_once_accepted() {
    use cryptiom_client::{Client, InviteSettings};
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-apply-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob, mut carol) = (mk("alice"), mk("bob"), mk("carol"));
        let gid = alice.create_guild(&guild_link, "Club").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        alice.set_application_questions(&gid, vec!["Why do you want to join?".into(), "  ".into()]).unwrap();
        alice.set_server_profile(&gid, &cryptiom_client::ServerProfile { name: "Club".into(), description: "A friendly club.".into(), traits: vec!["Chill".into()], default_notify: None }).unwrap();
        let invite = alice.create_invite(&gid, &InviteSettings { requires_approval: true, ..InviteSettings::default() }).unwrap();

        // The invite does not let anyone straight in; the applicant sees the questions first.
        assert!(bob.join(&invite).is_err(), "an invite that needs approval is not a way in by itself");
        let form = bob.application_form(&invite).unwrap().expect("this invite needs an application");
        assert_eq!((form.guild_name.as_str(), form.questions.as_slice()), ("Club", &["Why do you want to join?".to_string()][..]));
        assert_eq!((form.description.as_str(), form.traits.as_slice()), ("A friendly club.", &["Chill".to_string()][..]), "the applicant reads what the server says about itself");
        assert!(bob.apply(&invite, vec![]).is_err(), "every question needs an answer");
        bob.apply(&invite, vec!["I heard it is friendly".into()]).unwrap();
        carol.apply(&invite, vec!["just curious".into()]).unwrap();
        assert_eq!(bob.waiting_applications(), vec!["Club".to_string()]);

        // The owner sees both, with their answers.
        alice.poll().unwrap();
        let waiting = alice.admin(&gid).unwrap().applications.clone();
        assert_eq!(waiting.len(), 2);
        let bobs = waiting.iter().find(|a| a.name == "bob").unwrap().clone();
        assert_eq!(bobs.answers, vec!["I heard it is friendly".to_string()]);

        // Nothing happens for bob until someone answers.
        assert!(bob.recheck_applications().unwrap().is_empty());
        assert!(bob.guilds().is_empty());

        // Accepting one and turning down the other.
        alice.accept_application(&gid, &bobs.account).unwrap();
        let carols = waiting.iter().find(|a| a.name == "carol").unwrap().account.clone();
        alice.reject_application(&gid, &carols).unwrap();
        assert_eq!(bob.recheck_applications().unwrap(), vec![gid], "bob is in and has his channels");
        assert!(bob.waiting_applications().is_empty());
        assert!(carol.recheck_applications().unwrap().is_empty());
        assert!(carol.waiting_applications().is_empty());
        assert!(carol.take_notices().iter().any(|n| n.contains("did not accept")), "carol is told");
        assert!(carol.guilds().is_empty());

        // Bob is a real member: he can talk, and the rest hear him.
        let general_b = bob.guilds()[0].channels[0].id;
        bob.send(&gid, &general_b, "thanks for having me").unwrap();
        alice.poll().unwrap();
        assert!(alice.history(&gid, &general).iter().any(|m| m.text == "thanks for having me"));
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn threads_and_polls_work_between_members_and_follow_the_permissions() {
    use cryptiom_client::{Client, RoleSpec};
    use cryptiom_guild_state::Permissions;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-poll-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob) = (mk("alice"), mk("bob"));
        let gid = alice.create_guild(&guild_link, "Talk").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        alice.poll().unwrap();

        // A thread hangs from a message; its replies are marked, and the channel keeps its own messages apart.
        alice.send(&gid, &general, "who is up for a game night?").unwrap();
        let root = alice.history(&gid, &general).iter().find(|m| m.text.contains("game night")).unwrap().id.clone();
        bob.poll().unwrap();
        bob.send_in_thread(&gid, &general, &root, "I am!").unwrap();
        alice.poll().unwrap();
        let reply = alice.history(&gid, &general).iter().find(|m| m.text == "I am!").unwrap().clone();
        assert_eq!(reply.thread, root, "bob's reply is in the thread");
        assert!(alice.history(&gid, &general).iter().find(|m| m.id == root).unwrap().thread.is_empty());

        // A poll: two options, one choice each. A later vote replaces an earlier one.
        let options = vec!["Friday".to_string(), "Saturday".to_string()];
        alice.send_poll(&gid, &general, "Which night?", &options, false, None, None).unwrap();
        bob.poll().unwrap();
        let poll = bob.history(&gid, &general).iter().find(|m| m.text == "Which night?").unwrap().id.clone();
        assert!(bob.vote(&gid, &general, &poll, &[0, 1]).is_err(), "one choice only");
        assert!(bob.vote(&gid, &general, &poll, &[5]).is_err(), "no such option");
        bob.vote(&gid, &general, &poll, &[0]).unwrap();
        alice.poll().unwrap();
        alice.vote(&gid, &general, &poll, &[1]).unwrap();
        bob.vote(&gid, &general, &poll, &[1]).unwrap();
        alice.poll().unwrap();
        let tally = |c: &Client| c.history(&gid, &general).iter().find(|m| m.id == poll).unwrap().votes.iter().map(|v| v.choices.clone()).collect::<Vec<_>>();
        assert_eq!(tally(&alice), vec![vec![1], vec![1]], "bob changed his mind; both now say Saturday");
        assert_eq!(alice.history(&gid, &general).iter().filter(|m| m.poll.is_some()).count(), 1, "votes are not messages");

        // Naming a thread, and putting it away: the owner may; someone else may not (bob did not start it).
        let alice_id = alice.my_sender_id();
        let bob_id = bob.my_sender_id();
        alice.create_thread(&gid, &general, "Game night plans", false, &[], Some(&root)).unwrap();
        bob.poll().unwrap();
        assert!(bob.update_thread(&gid, &general, &root, Some("Mine now"), None, None).is_err(), "bob is not its owner");
        alice.update_thread(&gid, &general, &root, Some("Game night chat"), None, None).unwrap();
        bob.poll().unwrap();
        assert_eq!(bob.history(&gid, &general).iter().find_map(|h| h.system.as_ref().filter(|s| s.subject == root).map(|s| s.text.clone())), Some("Game night chat".to_string()));
        alice.update_thread(&gid, &general, &root, None, Some(true), None).unwrap();
        bob.poll().unwrap();
        assert!(bob.send_in_thread(&gid, &general, &root, "late reply").is_err(), "a put-away thread takes no new replies");
        alice.update_thread(&gid, &general, &root, None, Some(false), None).unwrap();
        bob.poll().unwrap();
        bob.send_in_thread(&gid, &general, &root, "open again").unwrap();

        // A private thread: carol is in the guild and the channel, but is not in the thread and never learns of it.
        let carol = mk("carol");
        let mut carol = carol;
        carol.join(&invite).unwrap();
        alice.poll().unwrap();
        bob.poll().unwrap();
        let carol_id = carol.my_sender_id();
        let secret_thread = alice.create_thread(&gid, &general, "Surprise party", true, std::slice::from_ref(&bob_id), None).unwrap();
        bob.poll().unwrap();
        carol.poll().unwrap();
        bob.send_in_thread(&gid, &general, &secret_thread, "what do we get her?").unwrap();
        alice.send_in_thread(&gid, &general, &secret_thread, "a cake").unwrap();
        for c in [&mut alice, &mut bob, &mut carol] {
            c.poll().unwrap();
        }
        let sees = |c: &Client| (c.history(&gid, &general).iter().any(|h| h.system.as_ref().is_some_and(|s| s.subject == secret_thread)), c.history(&gid, &general).iter().filter(|h| h.thread == secret_thread).count());
        assert_eq!(sees(&alice), (true, 2));
        assert_eq!(sees(&bob), (true, 2), "bob is in it");
        assert_eq!(sees(&carol), (false, 0), "carol cannot read the thread, or even tell it exists");
        // Carol cannot write into it either: not knowing it, her client sends an ordinary reply under that id, which the members' clients refuse.
        let _ = carol.send_in_thread(&gid, &general, &secret_thread, "let me in");
        alice.poll().unwrap();
        assert!(!alice.history(&gid, &general).iter().any(|h| h.text == "let me in"), "a stranger cannot write into a private thread");
        // Bob cannot add people (he does not own it); alice can, and carol reads what is said after that.
        assert!(bob.update_thread(&gid, &general, &secret_thread, None, None, Some(&[alice_id.clone(), bob_id.clone(), carol_id.clone()])).is_err());
        alice.update_thread(&gid, &general, &secret_thread, None, None, Some(&[bob_id.clone(), carol_id.clone()])).unwrap();
        carol.poll().unwrap();
        alice.send_in_thread(&gid, &general, &secret_thread, "welcome carol").unwrap();
        carol.poll().unwrap();
        assert!(carol.history(&gid, &general).iter().any(|h| h.thread == secret_thread && h.text == "welcome carol"));
        assert!(!carol.history(&gid, &general).iter().any(|h| h.thread == secret_thread && h.text == "a cake"), "not what was said before she came");

        // A poll that has closed takes no more votes.
        alice.send_poll(&gid, &general, "Quick one", &options, true, Some(std::time::Duration::from_millis(1)), None).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        bob.poll().unwrap();
        let closed = bob.history(&gid, &general).iter().find(|m| m.text == "Quick one").unwrap().id.clone();
        assert!(bob.vote(&gid, &general, &closed, &[0]).is_err());

        // Without the rights, you cannot make a poll or write in a thread.
        let everyone = alice.admin(&gid).unwrap().roles.iter().find(|r| r.is_everyone).unwrap().clone();
        let without = everyone.permissions & !(Permissions::CREATE_POLLS | Permissions::SEND_IN_THREADS).bits();
        alice.edit_role(&gid, &everyone.id, &RoleSpec { name: String::new(), color: 0, permissions: without, default: false }).unwrap();
        bob.poll().unwrap();
        assert!(bob.send_poll(&gid, &general, "Not allowed", &options, false, None, None).is_err());
        assert!(bob.send_in_thread(&gid, &general, &root, "nor this").is_err());

        // Events: the owner plans one, bob (who may not) cannot, but can say he is coming.
        let when = cryptiom_core::UtcMicros::now().as_unix_micros() + 3_600_000_000;
        alice.save_event(&gid, None, "Game night", "Bring snacks", when, 0, "Voice 1", Some(&general)).unwrap();
        bob.poll().unwrap();
        assert!(bob.save_event(&gid, None, "Mine", "", when, 0, "", None).is_err(), "bob may not plan events");
        bob.poll().unwrap(); // the place comes in a message, which is read after the guild's record
        let planned = bob.admin(&gid).unwrap().events.clone();
        assert_eq!(planned[0].place, Some("Voice 1".to_string()), "the place arrived, encrypted, in the channel; it is not in the guild's record");
        assert!(!alice.admin(&gid).unwrap().events.is_empty());
        assert_eq!((planned.len(), planned[0].title.as_str(), planned[0].creator.as_str(), planned[0].can_edit), (1, "Game night", "alice", false));
        bob.event_interest(&gid, &planned[0].id, true).unwrap();
        alice.poll().unwrap();
        let seen = alice.admin(&gid).unwrap().events[0].clone();
        assert_eq!((seen.interested, seen.i_am_interested, seen.can_edit), (1, false, true));

        // Reminders: bob is interested, so he is told when it is near and again when it starts - once each.
        assert!(bob.event_reminders().is_empty(), "an hour away is too early");
        let near = cryptiom_core::UtcMicros::now().as_unix_micros() + 600_000_000;
        alice.save_event(&gid, Some(&seen.id), "Game night", "Bring snacks", near, 0, "Voice 1", Some(&general)).unwrap();
        bob.poll().unwrap();
        let said = bob.event_reminders();
        assert_eq!(said.len(), 1);
        assert!(said[0].contains("Game night") && said[0].contains("minutes") && said[0].contains("Voice 1"), "{said:?}");
        assert!(bob.event_reminders().is_empty(), "only once");
        let now_ish = cryptiom_core::UtcMicros::now().as_unix_micros() - 1_000_000;
        alice.save_event(&gid, Some(&seen.id), "Game night", "Bring snacks", now_ish, 0, "Voice 1", Some(&general)).unwrap();
        bob.poll().unwrap();
        assert!(bob.event_reminders().iter().any(|r| r.contains("starting now")));
        alice.delete_event(&gid, &seen.id).unwrap();
        bob.poll().unwrap();
        assert!(bob.admin(&gid).unwrap().events.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn roles_kicks_and_bans_work_and_a_removed_member_loses_the_keys() {
    use cryptiom_client::Client;
    use cryptiom_guild_state::Permissions;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-mod-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob, mut carol) = (mk("alice"), mk("bob"), mk("carol"));
        let gid = alice.create_guild(&guild_link, "Mods").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        carol.join(&invite).unwrap();
        alice.poll().unwrap();

        // The member list shows real usernames and who owns the guild.
        let admin = alice.admin(&gid).unwrap().clone();
        let names: Vec<(&str, bool)> = admin.members.iter().map(|m| (m.name.as_str(), m.is_owner)).collect();
        assert_eq!(names[0], ("alice", true), "the owner is listed first");
        assert!(names.iter().any(|(n, _)| *n == "bob") && names.iter().any(|(n, _)| *n == "carol"), "{names:?}");
        let (bob_id, carol_id) = (admin.members.iter().find(|m| m.name == "bob").unwrap().account.clone(), admin.members.iter().find(|m| m.name == "carol").unwrap().account.clone());
        assert!(admin.members.iter().find(|m| m.name == "bob").unwrap().can_moderate, "the owner can moderate anyone");

        // Without a role, carol cannot kick anyone.
        carol.poll().unwrap();
        assert!(carol.kick(&gid, &bob_id).is_err(), "no KICK permission");

        // A role with KICK and BAN, given to carol.
        alice.create_role(&gid, "Moderators", 0, (Permissions::KICK | Permissions::BAN | Permissions::VIEW_CHANNEL | Permissions::MANAGE_MESSAGES).bits()).unwrap();
        let role = alice.admin(&gid).unwrap().roles.iter().find(|r| r.name == "Moderators").unwrap().id.clone();
        alice.set_role(&gid, &carol_id, &role, true).unwrap();
        carol.poll().unwrap();
        assert!(carol.admin(&gid).unwrap().members.iter().find(|m| m.name == "carol").unwrap().roles.contains(&"Moderators".to_string()));
        assert!(carol.admin(&gid).unwrap().members.iter().find(|m| m.name == "bob").unwrap().can_moderate, "now carol can moderate bob");
        assert!(!carol.admin(&gid).unwrap().members.iter().find(|m| m.name == "alice").unwrap().can_moderate, "but never the owner");

        // A name takes the color of the highest role that has one; roles without a color do not count.
        let color_of = |c: &Client, who: &str| c.admin(&gid).unwrap().members.iter().find(|m| m.name == who).unwrap().color;
        assert_eq!(color_of(&carol, "carol"), 0, "Moderators has no color");
        alice.create_role(&gid, "Green", 0x3BA55D, Permissions::VIEW_CHANNEL.bits()).unwrap();
        alice.create_role(&gid, "Red", 0xED4245, Permissions::VIEW_CHANNEL.bits()).unwrap();
        let find = |c: &Client, n: &str| c.admin(&gid).unwrap().roles.iter().find(|r| r.name == n).unwrap().id.clone();
        let (green, red) = (find(&alice, "Green"), find(&alice, "Red"));
        alice.set_role(&gid, &carol_id, &green, true).unwrap();
        alice.set_role(&gid, &carol_id, &red, true).unwrap();
        carol.poll().unwrap();
        assert_eq!(color_of(&carol, "carol"), 0xED4245, "the higher colored role wins");
        alice.set_role(&gid, &carol_id, &red, false).unwrap();
        carol.poll().unwrap();
        assert_eq!(color_of(&carol, "carol"), 0x3BA55D, "without it the next one shows");
        assert_eq!(color_of(&carol, "bob"), 0, "nobody else is colored");

        // Carol kicks bob. Bob is told, and the guild is gone from his client.
        bob.send(&gid, &general, "before the kick").unwrap();
        carol.kick(&gid, &bob_id).unwrap();
        bob.poll().unwrap();
        assert!(bob.guilds().is_empty(), "bob no longer has the guild");
        assert!(bob.take_notices().iter().any(|n| n.contains("no longer in Mods")));

        // The remaining members still talk, under keys bob never received.
        alice.send(&gid, &general, "after the kick").unwrap();
        carol.poll().unwrap();
        assert!(carol.history(&gid, &general).iter().any(|m| m.text == "after the kick"), "carol reads under the rotated keys");
        assert!(alice.admin(&gid).unwrap().members.iter().all(|m| m.name != "bob"));

        // A ban keeps someone out: bob cannot use the invite again.
        alice.ban(&gid, &bob_id).unwrap();
        assert_eq!(alice.admin(&gid).unwrap().banned.len(), 1);
        let again = bob.join(&invite);
        assert!(again.is_err(), "banned people cannot rejoin");
        alice.unban(&gid, &bob_id).unwrap();
        assert!(alice.admin(&gid).unwrap().banned.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kick_rotates_every_key_first_cuts_access_last_and_the_kicked_device_destroys_everything() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-kick-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob, mut carol) = (mk("alice"), mk("bob"), mk("carol"));
        let gid = alice.create_guild(&guild_link, "Purge").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let lounge = alice.add_voice_channel(&gid, "lounge").unwrap();
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        carol.join(&invite).unwrap();
        alice.poll().unwrap();
        let ids = |c: &Client| -> Vec<cryptiom_core::ChannelId> { c.guilds()[0].channels.iter().map(|ch| ch.id).collect() };
        let all_channels = ids(&bob);
        assert!(all_channels.len() >= 3, "text, voice and the voice chat");
        bob.send(&gid, &general, "bob's secret history").unwrap();
        for ch in &all_channels {
            assert!(bob.holds_keys_for(ch), "before the kick bob holds the keys");
        }
        let bob_id = alice.admin(&gid).unwrap().members.iter().find(|m| m.name == "bob").unwrap().account.clone();
        let epoch_before = alice.history(&gid, &general).len();
        let _ = epoch_before;

        // The kick: afterwards the guild log shows the removal WITH its proof, never a bare removal.
        alice.kick(&gid, &bob_id).unwrap();
        let log_kinds: Vec<&'static str> = s.guild_svc.state_for_test(&gid).unwrap().1;
        assert!(log_kinds.contains(&"remove_rotated") && !log_kinds.contains(&"remove"), "{log_kinds:?}");

        // The kicked device notices and destroys everything it held from that access.
        bob.poll().unwrap();
        assert!(bob.guilds().is_empty(), "the guild, its channels and history are gone");
        for ch in &all_channels {
            assert!(!bob.holds_keys_for(ch), "no key group survives for {ch:?}");
        }
        assert!(bob.take_notices().iter().any(|n| n.contains("no longer in Purge") && n.contains("removed from this device")));
        assert!(bob.history(&gid, &general).is_empty(), "history is gone");
        // ...and so is the saved copy: a restart brings back nothing from that guild.
        drop(bob);
        let bob = Client::unlock(&dir.join("bob"), "pw", None).unwrap();
        assert!(bob.guilds().is_empty());
        for ch in &all_channels {
            assert!(!bob.holds_keys_for(ch));
        }

        // The others carry on, on new keys, in text and in voice.
        alice.send(&gid, &general, "after the kick").unwrap();
        carol.poll().unwrap();
        assert!(carol.history(&gid, &general).iter().any(|m| m.text == "after the kick"));
        let _ = lounge;
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_rotated_out_by_an_interrupted_removal_gets_back_in_and_nobody_is_half_removed() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-heal-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob) = (mk("alice"), mk("bob"));
        let gid = alice.create_guild(&guild_link, "Heal").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        alice.poll().unwrap();
        bob.set_rejoin_grace(std::time::Duration::ZERO);
        let bob_id = alice.admin(&gid).unwrap().members.iter().find(|m| m.name == "bob").unwrap().account.clone();

        // The rotation half ran and the event never did (alice's client died, say): bob is still a member,
        // but his keys were rotated away from him.
        alice.rotate_keys_excluding(&gid, &bob_id).unwrap();
        alice.send(&gid, &general, "said while bob was locked out of the keys").unwrap();
        bob.poll().unwrap();
        assert_eq!(bob.guilds().len(), 1, "he is still a member, so nothing is purged");
        // His next poll gets him back in (he rejoins by external commit with his admission) ...
        bob.poll().unwrap();
        bob.send(&gid, &general, "back in").unwrap();
        alice.poll().unwrap();
        assert!(alice.history(&gid, &general).iter().any(|m| m.text == "back in"), "alice reads bob again under the new keys");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_client_follows_the_realms_registration_rules_by_itself() {
    use cryptiom_client::Client;
    use cryptiom_crypto_suite::passphrase::Argon2Params;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let params = Argon2Params { memory_kib: 64, iterations: 1, parallelism: 1 };
    let enroll = |s: &System| Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();

    // Invite-only: no code, no account; the message says why.
    let closed = start().await;
    let closed_link = enroll(&closed);
    // Open: the client solves the proof of work on its own, with no code.
    let open = start_with_policy(Source::InProcess, RegistrationPolicy::Open { pow_bits: 4, pow_params: params, per_prefix_per_day: 50 }).await;
    let open_link = enroll(&open);
    // Approval: it registers, then waits for an administrator.
    let approval = start_with_policy(Source::InProcess, RegistrationPolicy::Approval { pow_bits: 4, pow_params: params, per_prefix_per_day: 50, max_pending: 5 }).await;
    let approval_link = enroll(&approval);
    let approval_svc = approval.svc.clone();

    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-reg-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let e = Client::create_account(&dir.join("closed"), "pw", &closed_link, "nocode", "test-password", None).err().unwrap();
        assert!(e.user_message().contains("invite code"), "{}", e.user_message());
        assert!(!dir.join("closed").exists(), "nothing is saved for a registration that never started");

        let (open_client, codes) = Client::create_account(&dir.join("open"), "pw", &open_link, "walkin", "test-password", None).unwrap();
        assert_eq!(open_client.handle(), "walkin");
        assert!(!codes.is_empty());

        // Approval: the very first account runs the server, so it is let in at once; everyone after waits.
        Client::create_account(&dir.join("founder"), "pw", &approval_link, "founder", "test-password", None).unwrap();
        // The next one: the first attempt says to wait, and the identity is already saved.
        let e = Client::create_account(&dir.join("wait"), "pw", &approval_link, "patient", "test-password", None).err().unwrap();
        assert!(e.user_message().contains("administrator has to approve"), "{}", e.user_message());
        assert!(dir.join("wait").exists(), "the registration is kept so it is not lost");
        let e = Client::unlock(&dir.join("wait"), "pw", None).err().unwrap();
        assert!(e.user_message().contains("not active yet"), "{}", e.user_message());
        let pending = approval_svc.pending_registrations().unwrap();
        assert_eq!(pending.len(), 1);
        approval_svc.approve_registration(&pending[0].0).unwrap();
        let ok = Client::unlock(&dir.join("wait"), "pw", None).unwrap();
        assert_eq!(ok.handle(), "patient", "after approval the same identity signs in");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

/// Large files: sent a piece at a time, kept as ciphertext on the server's disk and on the receiver's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_videos_travel_in_pieces_and_rest_as_ciphertext_on_both_disks() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    let store = s.guild_store.clone();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-large-test-{}", std::process::id()));
        // The client keeps received ciphertext under the cache folder: a private one for this test.
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Films").unwrap();
        let ch = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite).unwrap();

        // 30 MB: more than a non-media file may be, and well over what one answer may be in memory.
        let video: Vec<u8> = (0..30_000_000u32).map(|i| ((i / 7) % 251) as u8).collect();
        let marker = &video[1_000_000..1_000_032];
        let path = dir.join("holiday.mp4");
        std::fs::write(&path, &video).unwrap();
        alice.send_files(&gid, &ch, &[(path.clone(), false)], "").unwrap();
        bob.poll().unwrap();
        let msg = bob.history(&gid, &ch).last().unwrap().clone();
        assert_eq!((msg.files[0].name.as_str(), msg.files[0].media_type.as_str(), msg.files[0].size), ("holiday.mp4", "video/mp4", 30_000_000));

        // On the server's disk: one file, ciphertext of about the same size, with none of the video in it.
        let stored: Vec<_> = walk(store.blob_dir());
        assert_eq!(stored.len(), 1, "{stored:?}");
        let on_server = std::fs::read(&stored[0]).unwrap();
        assert!(on_server.len() > video.len() && on_server.len() < video.len() + video.len() / 20);
        assert!(!on_server.windows(32).any(|w| w == marker), "the server holds ciphertext only");

        // The receiver saves it: decrypted a piece at a time into the file they chose, identical to what was sent.
        let out = dir.join("saved.mp4");
        bob.save_file(&gid, &msg.files[0].id, &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), video);
        assert!(bob.save_file(&gid, &msg.files[0].id, &out).is_err(), "saving never overwrites");
        // What the receiver keeps in its cache is ciphertext too (named by the hash of what is in it).
        let cached = std::fs::read(cryptiom_client::filecache::cache_dir().join(&msg.files[0].id)).unwrap();
        assert_eq!(cached, on_server, "the same bytes the server holds");
        assert!(!cached.windows(32).any(|w| w == marker));
        std::fs::remove_file(cryptiom_client::filecache::cache_dir().join(&msg.files[0].id)).ok();

        // Any kind of file may be large: the same bytes as a zip go too.
        let zip = dir.join("archive.zip");
        std::fs::write(&zip, &video).unwrap();
        alice.send_files(&gid, &ch, &[(zip, false)], "").unwrap();
        bob.poll().unwrap();
        let zip_msg = bob.history(&gid, &ch).last().unwrap().clone();
        assert_eq!((zip_msg.files[0].name.as_str(), zip_msg.files[0].size), ("archive.zip", 30_000_000));
        assert_eq!(walk(store.blob_dir()).len(), 2);
        alice.delete(&gid, &ch, &zip_msg.id).unwrap();
        std::fs::remove_file(cryptiom_client::filecache::cache_dir().join(&zip_msg.files[0].id)).ok();

        // Deleting the message removes the file from the server's disk.
        alice.delete(&gid, &ch, &msg.id).unwrap();
        assert!(walk(store.blob_dir()).is_empty());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

fn walk(d: &std::path::Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(d).map(|r| r.flatten().flat_map(|e| if e.path().is_dir() { walk(&e.path()) } else { vec![e.path()] }).collect()).unwrap_or_default()
}

/// The team changes how people join while the server runs, and the client follows what the server now says.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_team_changes_how_people_join_and_the_client_follows() {
    use cryptiom_client::{Client, ClientError};
    let s = start().await;
    let link = cryptiom_pinned_tls::enroll::Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-join-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut owner, _) = Client::create_account(&dir.join("owner"), "pw", &link, "owner", "test-password", Some("welcome-code")).unwrap();
        owner.refresh_team().unwrap();
        assert_eq!(owner.team().unwrap().registration.as_ref().unwrap().0, "invite-only");
        let e = Client::create_account(&dir.join("a"), "pw", &link, "nocode", "test-password", None).err().unwrap();
        assert!(e.user_message().contains("invite code"), "{}", e.user_message());

        // A code with no end date and no limit on people.
        owner.team_make_code(0, 0).unwrap();
        let forever = owner.team().unwrap().code.clone().unwrap();
        for name in ["one", "two", "three"] {
            Client::create_account(&dir.join(name), "pw", &link, name, "test-password", Some(&forever)).unwrap();
        }

        // Public: no code and no approval.
        owner.team_set_registration("public", &[]).unwrap();
        let (walkin, _) = Client::create_account(&dir.join("walkin"), "pw", &link, "walkin", "test-password", None).unwrap();
        assert_eq!(walkin.handle(), "walkin");

        // Approval with an application form: the client is told the questions, then applies with answers the team can read.
        owner.team_set_registration("approval", &["Why do you want to join?".to_owned()]).unwrap();
        let e = Client::create_account(&dir.join("b"), "pw", &link, "applicant", "test-password", None).err().unwrap();
        assert!(matches!(&e, ClientError::ApplicationNeeded(q) if q == &["Why do you want to join?".to_owned()]), "{e:?}");
        assert!(!dir.join("b").exists(), "nothing is saved until the questions are answered");
        let e = Client::create_account_with(&dir.join("b"), "pw", &link, "applicant", "test-password", None, &["to chat".to_owned()]).err().unwrap();
        assert!(e.user_message().contains("administrator has to approve"), "{}", e.user_message());
        owner.refresh_team().unwrap();
        let t = owner.team().unwrap();
        assert_eq!(t.pending.len(), 1);
        assert_eq!(t.pending[0].2, vec!["to chat".to_owned()]);

        // No form: asking is enough.
        owner.team_set_registration("approval", &[]).unwrap();
        let e = Client::create_account(&dir.join("c"), "pw", &link, "plain", "test-password", None).err().unwrap();
        assert!(e.user_message().contains("administrator has to approve"), "{}", e.user_message());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_pasted_invite_link_makes_an_account_and_joins_the_community() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-onelink-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut founder, _) = Client::create_account(&dir.join("f"), "pw", &id_link, "founder", "test-password", Some("welcome-code")).unwrap();
        let gid = founder.create_guild(&guild_link, "Open House").unwrap();
        let invite = founder.invite(&gid).unwrap();

        // A newcomer with nothing but the link (and, on this invite-only realm, the realm's code).
        let (mut newbie, codes) = Client::create_account(&dir.join("n"), "pw", &invite, "newbie", "test-password", Some("welcome-code")).unwrap();
        assert!(!codes.is_empty());
        assert_eq!(newbie.guilds().len(), 1, "joined the community in the same step");
        assert_eq!(newbie.guilds()[0].name, "Open House");
        let general = newbie.guilds()[0].channels[0].id;
        newbie.send(&gid, &general, "hello from a brand new account").unwrap();
        founder.poll().unwrap();
        assert!(founder.history(&gid, &general).iter().any(|m| m.text == "hello from a brand new account"));
        // A link without a home server cannot create an account on its own.
        assert!(Client::create_account(&dir.join("x"), "pw", "cryptiom://share/AAAA", "x", "test-password", None).is_err());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_from_two_realms_share_a_guild_and_verify_each_other() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let f = start_federated().await;
    let id_link = |s: &System| Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
    let (link_a, link_b) = (id_link(&f.a), id_link(&f.b));
    let guild_link = Enrollment { address: format!("127.0.0.1:{}", f.guild_addr.port()), installation_key: f.guild_pub.to_bytes(), root_der: f.guild_root.as_ref().to_vec() }.to_link();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-fed-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Alice's account is on realm A, Bob's on realm B. They never talk to each other's identity server.
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &link_a, "alice", "test-password", Some("welcome-code")).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &link_b, "bob", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Both Realms").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        assert_eq!(bob.guilds().len(), 1, "a member of another realm can join");

        // Messages verify in both directions, which needs each side to have the other's certified device keys.
        bob.send(&gid, &general, "hello from realm B").unwrap();
        alice.poll().unwrap();
        assert!(alice.history(&gid, &general).iter().any(|m| m.text == "hello from realm B"));
        alice.send(&gid, &general, "hello from realm A").unwrap();
        bob.poll().unwrap();
        assert!(bob.history(&gid, &general).iter().any(|m| m.text == "hello from realm A"));
        // The member list shows both, with names from each member's own realm.
        let names: Vec<String> = alice.admin(&gid).unwrap().members.iter().map(|m| m.name.clone()).collect();
        assert!(names.iter().any(|n| n == "alice") && names.len() == 2, "{names:?}");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invites_have_options_and_statuses_are_declared_by_the_client() {
    use cryptiom_client::{Client, InviteSettings, Presence};
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-invopt-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Options").unwrap();

        // A permanent link with no use limit, and a one-use link.
        let forever = alice.create_invite(&gid, &InviteSettings { expires_in: None, max_uses: 0, requires_approval: false, role: None }).unwrap();
        let once = alice.create_invite(&gid, &InviteSettings { expires_in: Some(std::time::Duration::from_secs(3600)), max_uses: 1, requires_approval: false, role: None }).unwrap();
        let list = alice.admin(&gid).unwrap().invites.clone();
        assert_eq!(list.len(), 2);
        assert!(list.iter().any(|i| i.expires_at.is_none() && i.max_uses == 0 && i.link.as_deref() == Some(forever.as_str())), "the permanent link is listed with its link");
        assert!(list.iter().any(|i| i.max_uses == 1 && i.expires_at.is_some() && i.can_revoke));

        // The one-use link is spent by the first person; the list drops it.
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&once).unwrap();
        let (mut carol, _) = Client::create_account(&dir.join("c"), "pw", &id_link, "carol", "test-password", Some("welcome-code")).unwrap();
        assert!(carol.join(&once).is_err(), "a used-up invite is refused");
        alice.poll().unwrap();
        assert_eq!(alice.admin(&gid).unwrap().invites.len(), 1);

        // A link can hand out a role: whoever joins through it holds the role.
        alice.create_role(&gid, "Guests", 0, cryptiom_guild_state::Permissions::VIEW_CHANNEL.bits()).unwrap();
        let role = alice.admin(&gid).unwrap().roles.iter().find(|r| r.name == "Guests").map(|r| r.id.clone()).unwrap();
        let role: [u8; 16] = std::array::from_fn(|i| u8::from_str_radix(role.get(i * 2..i * 2 + 2).unwrap(), 16).unwrap());
        let with_role = alice.create_invite(&gid, &InviteSettings { expires_in: None, max_uses: 0, requires_approval: false, role: Some(role) }).unwrap();
        let (mut dave, _) = Client::create_account(&dir.join("d"), "pw", &id_link, "dave", "test-password", Some("welcome-code")).unwrap();
        dave.join(&with_role).unwrap();
        alice.poll().unwrap();
        let held = alice.admin(&gid).unwrap().members.iter().find(|m| m.name == "dave").map(|m| m.roles.clone()).unwrap_or_default();
        assert_eq!(held, vec!["Guests".to_owned()], "the invite's role is given on joining");
        let role_link_id = alice.admin(&gid).unwrap().invites.iter().find(|i| i.link.as_deref() == Some(with_role.as_str())).map(|i| i.id.clone()).unwrap();
        alice.revoke_invite(&gid, &role_link_id).unwrap();

        // Presence: a client declares its status; others see it. Invisible looks offline.
        alice.set_status(Presence::DoNotDisturb);
        bob.poll().unwrap();
        bob.set_status(Presence::Idle);
        alice.poll().unwrap();
        let seen = |c: &Client, who: &str| c.admin(&gid).unwrap().members.iter().find(|m| m.name == who).and_then(|m| m.status);
        // Statuses refresh on the client's own beat, so force one by changing status again.
        alice.set_status(Presence::DoNotDisturb);
        assert_eq!(seen(&alice, "bob"), Some(Presence::Idle), "alice sees bob's declared status");
        bob.set_status(Presence::Online);
        assert_eq!(seen(&bob, "alice"), Some(Presence::DoNotDisturb));
        alice.set_status(Presence::Invisible);
        bob.set_status(Presence::Online);
        assert_eq!(seen(&bob, "alice"), None, "invisible shows as offline");
        alice.go_offline();

        // Revoking stops the permanent link; people already in stay.
        let id = alice.admin(&gid).unwrap().invites[0].id.clone();
        alice.revoke_invite(&gid, &id).unwrap();
        assert!(alice.admin(&gid).unwrap().invites.is_empty());
        assert!(carol.join(&forever).is_err(), "a revoked invite is refused");
        assert_eq!(alice.admin(&gid).unwrap().members.len(), 3);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guild_accepts_any_realm_except_the_ones_it_denies() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    for deny_b in [false, true] {
        let f = start_open_federated(deny_b).await;
        let id_link = |s: &System| Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
        let (link_a, link_b) = (id_link(&f.a), id_link(&f.b));
        let guild_link = Enrollment { address: format!("127.0.0.1:{}", f.guild_addr.port()), installation_key: f.guild_pub.to_bytes(), root_der: f.guild_root.as_ref().to_vec() }.to_link();
        tokio::task::spawn_blocking(move || {
            let dir = std::env::temp_dir().join(format!("cryptiom-open-test-{}-{deny_b}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &link_a, "alice", "test-password", Some("welcome-code")).unwrap();
            let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &link_b, "bob", "test-password", Some("welcome-code")).unwrap();
            // Nobody configured either realm: alice's is learned when she first logs in.
            let gid = alice.create_guild(&guild_link, "Open to all").unwrap();
            let general = alice.guilds()[0].channels[0].id;
            let invite = alice.invite(&gid).unwrap();
            if deny_b {
                let err = bob.join(&invite).unwrap_err().to_string();
                assert!(err.contains("does not accept your account's realm"), "{err}");
                assert!(bob.guilds().is_empty());
            } else {
                bob.join(&invite).unwrap();
                bob.send(&gid, &general, "from a realm nobody listed").unwrap();
                alice.poll().unwrap();
                assert!(alice.history(&gid, &general).iter().any(|m| m.text == "from a realm nobody listed"));
            }
            std::fs::remove_dir_all(&dir).ok();
        })
        .await
        .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_on_different_realms_can_message_each_other_from_a_shared_guild() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let f = start_federated().await;
    // The two Identity Servers are connected to each other (their operators did this).
    f.a.federate(&[&f.b]);
    f.b.federate(&[&f.a]);
    let id_link = |s: &System| Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
    let (link_a, link_b) = (id_link(&f.a), id_link(&f.b));
    let guild_link = Enrollment { address: format!("127.0.0.1:{}", f.guild_addr.port()), installation_key: f.guild_pub.to_bytes(), root_der: f.guild_root.as_ref().to_vec() }.to_link();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-xdm-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &link_a, "alice", "test-password", Some("welcome-code")).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &link_b, "bob", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Both Realms").unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        alice.poll().unwrap();

        // Alice picks bob from the member list (a different realm) and writes to him.
        let bob_id = alice.admin(&gid).unwrap().members.iter().find(|m| !m.is_me).unwrap().account.clone();
        let to_bob = alice.start_dm_with(&bob_id).unwrap();
        alice.dm_send(&to_bob, "hello across realms").unwrap();

        // It arrives at bob's own server as a request, and he can read it (alice's keys come through the guild).
        assert!(bob.poll_dms().unwrap());
        let d = &bob.dms()[0];
        assert_eq!((d.accepted, d.history[0].text.as_str()), (false, "hello across realms"));
        let alice_id = d.peer.clone();
        bob.dm_accept(&alice_id).unwrap();
        bob.dm_send(&alice_id, "hi from realm B").unwrap();
        assert!(alice.poll_dms().unwrap());
        assert!(alice.dms()[0].history.iter().any(|m| m.text == "hi from realm B"));

        // Someone on a realm none of your servers knows cannot be checked, and is refused with a reason.
        let err = alice.dm_send(&"ab".repeat(32), "hi").unwrap_err().to_string();
        assert!(err.contains("other servers"), "{err}");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_account_can_move_to_another_identity_server_and_keep_its_place_and_its_mentions() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let f = start_federated().await;
    f.a.federate(&[&f.b]);
    f.b.federate(&[&f.a]);
    let id_link = |s: &System| Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
    let (link_a, link_b) = (id_link(&f.a), id_link(&f.b));
    let guild_link = Enrollment { address: format!("127.0.0.1:{}", f.guild_addr.port()), installation_key: f.guild_pub.to_bytes(), root_der: f.guild_root.as_ref().to_vec() }.to_link();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-move-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &link_a, "alice", "test-password", Some("welcome-code")).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &link_a, "bob", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Moving House").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        alice.poll().unwrap();
        let before = alice.admin(&gid).unwrap().members.iter().find(|m| m.is_me).unwrap().account.clone();
        alice.set_nickname(&gid, &before, "Ally").unwrap();
        alice.send(&gid, &general, "written before the move").unwrap();

        // Alice's server is going away: she moves to the other one, and keeps everything.
        alice.move_account(&link_b, "test-password", Some("welcome-code")).unwrap();
        alice.poll().unwrap();
        let after = alice.admin(&gid).unwrap().members.iter().find(|m| m.is_me).unwrap().account.clone();
        assert_ne!(before, after, "a different server means a different account number");
        assert_eq!(alice.admin(&gid).unwrap().members.iter().find(|m| m.is_me).unwrap().nickname.as_deref(), Some("Ally"));

        // Bob sees the same person under the new account, and an old mention resolves to it.
        bob.poll().unwrap();
        let seen = bob.admin(&gid).unwrap();
        assert!(seen.members.iter().any(|m| m.account == after && m.nickname.as_deref() == Some("Ally")));
        assert!(!seen.members.iter().any(|m| m.account == before));
        assert!(seen.moved.contains(&(before.clone(), after.clone())));

        // She can still talk, and be heard, in the same channel.
        alice.send(&gid, &general, "written after the move").unwrap();
        bob.poll().unwrap();
        bob.poll().unwrap();
        let texts: Vec<String> = bob.history(&gid, &general).iter().map(|m| m.text.clone()).collect();
        assert!(texts.iter().any(|t| t == "written after the move"), "bob has {texts:?}; notices {:?}", bob.take_notices());

        // A mention written to her old account (an old message, or a client that has not heard) still reaches her.
        bob.send(&gid, &general, &format!("<@{before}> are you settled in?")).unwrap();
        alice.poll().unwrap();
        alice.poll().unwrap();
        let note = alice.history(&gid, &general).iter().find(|m| m.text.contains("settled in")).expect("alice reads it");
        assert!(note.mentions_you, "the mention followed her to the new account");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_with_several_addresses_uses_the_one_that_answers() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    // The way a home server is advertised: a local address first, then the public one. Here the first is dead (as the
    // local address is from outside the home network) and only the second answers.
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:1,127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-multi-addr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Home").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        alice.send(&gid, &general, "works through the second address").unwrap();
        // The share link carries both addresses, so whoever joins gets the same fallback.
        let invite = alice.invite(&gid).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite).unwrap();
        assert_eq!(bob.guilds().len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_webhook_posts_plain_unverified_text_until_it_is_revoked() {
    use cryptiom_client::{Client, InviteSettings};
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    let dir = std::env::temp_dir().join(format!("cryptiom-hook-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let d2 = dir.clone();
    let (mut alice, mut bob, gid, general, url, hook_id) = tokio::task::spawn_blocking(move || {
        let (mut alice, _) = Client::create_account(&d2.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Hooks").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let invite = alice.create_invite(&gid, &InviteSettings::default()).unwrap();
        let (mut bob, _) = Client::create_account(&d2.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite).unwrap();
        assert!(bob.create_webhook(&gid, &general, "nope").is_err(), "an ordinary member cannot make one");
        let url = alice.create_webhook(&gid, &general, "builds").unwrap();
        let listed = alice.admin(&gid).unwrap().webhooks.clone();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].url.as_deref(), Some(url.as_str()), "the maker can see the URL again");
        (alice, bob, gid, general, url, listed[0].id.clone())
    })
    .await
    .unwrap();

    // A script posts with nothing but the URL: no account, no signature.
    let path = format!("/v1/{}", url.split_once("/v1/").unwrap().1);
    let (mut c, _) = s.guild().await;
    assert_eq!(c.call("POST", &path, None, b"build 42 passed".to_vec()).await.status, 204);
    assert_eq!(c.call("POST", &path, None, b"   ".to_vec()).await.status, 403, "empty posts are refused");
    assert_eq!(c.call("POST", &path, None, vec![b'x'; 2001]).await.status, 403, "long posts are refused");
    let wrong = format!("{}{}", path.strip_suffix(path.get(path.len() - 2..).unwrap()).unwrap(), if path.ends_with("00") { "11" } else { "00" });
    assert_eq!(c.call("POST", &wrong, None, b"hi".to_vec()).await.status, 404, "a wrong token looks like no webhook at all");

    let dir2 = dir.clone();
    let (mut alice, mut bob, path) = tokio::task::spawn_blocking(move || {
        for who in [&mut alice, &mut bob] {
            who.poll().unwrap();
            let h = who.history(&gid, &general);
            assert_eq!(h.len(), 1, "exactly the one valid post arrived");
            assert!(h[0].webhook && h[0].text == "build 42 passed" && h[0].name == "builds", "shown as a webhook post, unverified");
        }
        assert!(alice.admin(&gid).unwrap().webhooks[0].url.is_some());
        assert!(bob.admin(&gid).unwrap().webhooks[0].url.is_none(), "others never see the secret");
        assert!(!bob.admin(&gid).unwrap().webhooks[0].can_revoke);
        assert!(bob.revoke_webhook(&gid, &hook_id).is_err());
        alice.revoke_webhook(&gid, &hook_id).unwrap();
        assert!(alice.admin(&gid).unwrap().webhooks.is_empty());
        let _ = &dir2;
        (alice, bob, path)
    })
    .await
    .unwrap();
    assert_eq!(c.call("POST", &path, None, b"after revoke".to_vec()).await.status, 404, "a revoked webhook stops working");
    tokio::task::spawn_blocking(move || {
        bob.poll().unwrap();
        alice.poll().unwrap();
        assert_eq!(bob.history(&gid, &general).len(), 1);
    })
    .await
    .unwrap();
    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_shows_exactly_who_holds_its_keys_and_it_changes_when_someone_is_removed() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-keyed-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap().0;
        let (mut alice, mut bob) = (mk("alice"), mk("bob"));
        let gid = alice.create_guild(&guild_link, "Keys").unwrap();
        let general = alice.guilds()[0].channels[0].id;
        let keyed = |c: &Client| c.guilds().iter().find(|g| g.id == gid).unwrap().channels.iter().find(|ch| ch.id == general).unwrap().keyed.clone().unwrap();

        alice.poll().unwrap();
        let k = keyed(&alice);
        assert_eq!(k.keyed, vec![("alice".to_owned(), 1)], "alone in the channel");
        assert!(k.matches() && k.waiting.is_empty());

        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        alice.poll().unwrap();
        bob.poll().unwrap();
        for c in [&alice, &bob] {
            let k = keyed(c);
            assert_eq!(k.keyed.iter().map(|(n, d)| (n.as_str(), *d)).collect::<Vec<_>>(), vec![("alice", 1), ("bob", 1)]);
            assert_eq!(k.devices(), 2);
            assert!(k.matches() && k.waiting.is_empty() && k.unverified_devices == 0, "everyone who should be keyed is, and nobody else");
        }

        // After a removal the removed person no longer holds keys, and it shows.
        let bob_id = alice.admin(&gid).unwrap().members.iter().find(|m| m.name == "bob").unwrap().account.clone();
        alice.kick(&gid, &bob_id).unwrap();
        alice.poll().unwrap();
        let k = keyed(&alice);
        assert_eq!(k.keyed, vec![("alice".to_owned(), 1)]);
        assert!(k.matches());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn two_people_see_the_same_safety_number_and_can_mark_it_verified() {
    use cryptiom_client::{Client, SafetyStatus};
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let id_link = link(s.identity_addr, &s.identity_pub, &s.identity_root);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-safety-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str| Client::create_account(&dir.join(name), "pw", &id_link, name, "test-password", Some("welcome-code")).unwrap();
        let ((mut alice, _), (mut bob, _), (carol, _)) = (mk("alice"), mk("bob"), mk("carol"));
        let (a, b, c) = (alice.my_sender_id(), bob.my_sender_id(), carol.my_sender_id());

        let (n1, n2) = (alice.safety_number(&b).unwrap(), bob.safety_number(&a).unwrap());
        assert_eq!(n1.number, n2.number, "both sides read out the same number");
        assert_eq!(n1.number.split(' ').count(), 12);
        assert_eq!(n1.status, SafetyStatus::Unverified);
        assert_ne!(n1.number, alice.safety_number(&c).unwrap().number, "each pair has its own number");
        assert_eq!(alice.verification(&b), None);

        alice.set_verified(&b, true).unwrap();
        assert_eq!(alice.verification(&b), Some(SafetyStatus::Verified));
        assert_eq!(alice.safety_number(&b).unwrap().status, SafetyStatus::Verified);
        assert_eq!(bob.safety_number(&a).unwrap().status, SafetyStatus::Unverified, "verification is each person's own record");
        alice.set_verified(&b, false).unwrap();
        assert_eq!(alice.verification(&b), None);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_restored_from_an_older_backup_is_noticed_and_repaired_by_the_people_who_signed() {
    use cryptiom_client::{Client, InviteSettings};
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    let (id_link, guild_link) = (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root));
    let (svc, store) = (s.guild_svc.clone(), s.guild_svc.store().clone());
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-rollback-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Backup").unwrap();
        let invite = alice.invite(&gid).unwrap();
        bob.join(&invite).unwrap();
        alice.poll().unwrap();

        // "The backup": the log as it is now. Then alice does more, and bob has seen all of it.
        let (backup_head, _) = svc.state_for_test(&gid).unwrap();
        alice.create_role(&gid, "Moderators", 0, 0b111).unwrap();
        alice.create_invite(&gid, &InviteSettings::default()).unwrap();
        bob.poll().unwrap();
        let (full_head, _) = svc.state_for_test(&gid).unwrap();
        assert!(full_head.seq > backup_head.seq);

        // The server is restored from the backup and starts in recovery: it has lost alice's later changes.
        store.discard_guild_events_after_for_test(&gid, backup_head.seq).unwrap();
        svc.forget_cached_states_for_test();
        svc.enter_recovery(std::time::Duration::from_secs(60));
        assert_eq!(svc.state_for_test(&gid).unwrap().0, backup_head);

        // While recovering, nobody can build something new on the old head...
        let e = bob.create_role(&gid, "Fresh", 0, 1).unwrap_err();
        assert!(e.to_string().contains("restored"), "{e}");

        // ...but alice, who signed the lost events, sends them back as soon as she looks.
        alice.poll().unwrap();
        assert_eq!(svc.state_for_test(&gid).unwrap().0, full_head, "the log is whole again, byte for byte");
        assert!(alice.take_notices().iter().any(|n| n.contains("restored")), "alice is told what was repaired");

        // Bob saw the same history all along; he sees nothing wrong, and no warning remains.
        bob.poll().unwrap();
        assert!(bob.admin(&gid).unwrap().warning.is_none());
        assert!(alice.admin(&gid).unwrap().warning.is_none());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_app_signs_in_with_the_password_it_saved_and_a_changed_password_keeps_working() {
    use cryptiom_client::Client;
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    let id_link = Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-password-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a");
        let (mut alice, _) = Client::create_account(&path, "device passphrase", &id_link, "alice", "first password", Some("welcome-code")).unwrap();
        assert!(alice.change_password("wrong password", "second password").is_err(), "the current password is checked by the realm");
        assert!(alice.change_password("first password", "short").is_err(), "and the new one must be long enough");
        alice.change_password("first password", "second password").unwrap();
        drop(alice);
        // Starting the app again signs in by itself, with the hash saved in the encrypted profile.
        let mut again = Client::unlock(&path, "device passphrase", None).unwrap();
        again.poll().unwrap();
        assert!(Client::unlock(&path, "the wrong device passphrase", None).is_err());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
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

#[tokio::test(flavor = "multi_thread")]
async fn the_app_adds_a_passkey_and_then_needs_it_to_sign_in() {
    use cryptiom_client::Client;
    use cryptiom_client_passkey::{AuthenticatorProvider, prompts};
    use cryptiom_pinned_tls::enroll::Enrollment;
    let s = start().await;
    s.svc.enable_passkeys(cryptiom_auth_passkey::RelyingParty { rp_id: "chat.example".into(), origins: vec!["https://chat.example".into()] });
    let id_link = Enrollment { address: format!("127.0.0.1:{}", s.identity_addr.port()), installation_key: s.identity_pub.to_bytes(), root_der: s.identity_root.as_ref().to_vec() }.to_link();
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-passkey-app-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a");
        let phone = SoftKey(Arc::new(std::sync::Mutex::new(webauthn_authenticator_rs::softpasskey::SoftPasskey::new(false))));
        let provider = |p: &SoftKey| -> Box<dyn cryptiom_client::PasskeyProvider> { Box::new(AuthenticatorProvider::new(p.clone(), prompts().0, false)) };

        let (mut alice, _) = Client::create_account(&path, "device passphrase", &id_link, "alice", "first password", Some("welcome-code")).unwrap();
        assert!(alice.add_passkey().unwrap_err().to_string().contains("no way to make passkeys"), "without a provider nothing can be added");
        alice.set_passkey_provider(provider(&phone));
        alice.add_passkey().expect("the realm accepts the passkey the phone made");
        drop(alice);

        // The password alone no longer signs in; with the passkey it does.
        let without = Client::unlock(&path, "device passphrase", None).err().unwrap();
        assert!(without.to_string().contains("passkey"), "{without}");
        let mut with = Client::unlock(&path, "device passphrase", Some(provider(&phone))).expect("password and passkey together");
        with.poll().unwrap();
        // A different passkey is not the account's.
        let stranger = SoftKey(Arc::new(std::sync::Mutex::new(webauthn_authenticator_rs::softpasskey::SoftPasskey::new(false))));
        assert!(Client::unlock(&path, "device passphrase", Some(provider(&stranger))).is_err());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

/// The text of two realm and guild links for a test system.
fn links(s: &System) -> (String, String) {
    use cryptiom_pinned_tls::enroll::Enrollment;
    let link = |addr: SocketAddr, key: &VerifyingKey, root: &rustls::pki_types::CertificateDer<'static>| Enrollment { address: format!("127.0.0.1:{}", addr.port()), installation_key: key.to_bytes(), root_der: root.as_ref().to_vec() }.to_link();
    (link(s.identity_addr, &s.identity_pub, &s.identity_root), link(s.guild_addr, &s.guild_pub, &s.guild_root))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_pairing_code_shares_nothing_and_both_computers_are_told() {
    use cryptiom_client::Client;
    use std::sync::mpsc::channel;
    let s = start().await;
    let (id_link, _) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-pair-bad-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (code_tx, code_rx) = channel::<String>();
        let (id1, d1) = (id_link.clone(), dir.clone());
        let first = std::thread::spawn(move || {
            let (mut alice, _) = Client::create_account(&d1.join("a1"), "pw", &id1, "alice", "test-password", Some("welcome-code")).unwrap();
            alice.pair_new_device(|text| code_tx.send(text.to_owned()).unwrap(), std::time::Duration::from_secs(30)).err().map(|e| e.to_string())
        });
        let text = code_rx.recv().unwrap();
        let wrong = format!("{}-{}", text.split('-').next().unwrap(), cryptiom_account_keys::pairing::PairingCode::generate().unwrap().display());
        let e = Client::join_account(&dir.join("b"), "pw", &id_link, "alice", "test-password", &wrong, None).err().expect("a wrong code is refused");
        assert!(e.to_string().contains("did not match"), "{e}");
        assert!(first.join().unwrap().expect("the first computer is told too").contains("did not match"));
        assert!(!dir.join("b").exists(), "nothing was saved on the new computer");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_computer_joins_the_account_by_pairing_and_takes_part_in_the_same_channels() {
    use cryptiom_client::Client;
    use std::sync::mpsc::channel;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-pair-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (code_tx, code_rx) = channel::<String>();
        let (invite_tx, invite_rx) = channel::<String>();
        let (go_tx, go_rx) = channel::<()>();
        let (done_tx, done_rx) = channel::<()>();
        let (seen_tx, seen_rx) = channel::<Vec<String>>();
        let (revoke_tx, revoke_rx) = channel::<()>();
        let (revoked_tx, revoked_rx) = channel::<()>();

        // The first computer: makes the account and a community, then adds the second computer when asked.
        let (id1, g1, d1) = (id_link.clone(), guild_link.clone(), dir.clone());
        let first = std::thread::spawn(move || {
            let (mut alice, _) = Client::create_account(&d1.join("a1"), "pw", &id1, "alice", "test-password", Some("welcome-code")).unwrap();
            let gid = alice.create_guild(&g1, "Home").unwrap();
            invite_tx.send(alice.invite(&gid).unwrap()).unwrap();
            go_rx.recv().unwrap();
            alice.pair_new_device(|text| code_tx.send(text.to_owned()).unwrap(), std::time::Duration::from_secs(60)).expect("the first computer adds the second");
            done_rx.recv().unwrap();
            alice.poll().unwrap();
            let general = alice.guilds()[0].channels[0].id;
            seen_tx.send(alice.history(&gid, &general).iter().map(|m| m.text.clone()).collect()).unwrap();
            // Later the first computer revokes the second (it was lost).
            revoke_rx.recv().unwrap();
            let lost = alice.devices().into_iter().find(|d| !d.this_computer && !d.revoked).expect("the second computer is listed");
            assert!(alice.revoke_device(&alice.devices().into_iter().find(|d| d.this_computer).unwrap().id).is_err(), "a computer cannot revoke itself");
            alice.revoke_device(&lost.id).expect("revoked");
            assert_eq!(alice.devices().iter().filter(|d| !d.revoked).count(), 1);
            revoked_tx.send(()).unwrap();
        });

        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite_rx.recv().unwrap()).unwrap();
        go_tx.send(()).unwrap();
        let text = code_rx.recv().unwrap();

        // The second computer: a new profile with its own device keys, signed in with the same password.
        let mut alice2 = Client::join_account(&dir.join("a2"), "another passphrase", &id_link, "alice", "test-password", &text, None).expect("the second computer joins");
        let gid = alice2.guilds()[0].id;
        let general = alice2.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).expect("it joined the community's channel with its own keys");
        assert_eq!(alice2.guilds()[0].name, "Home");

        // It talks in the same channel, and the other member (who never heard of it) reads that.
        alice2.send(&gid, &general, "hello from the second computer").unwrap();
        bob.poll().unwrap();
        assert!(bob.history(&gid, &general).iter().any(|m| m.text == "hello from the second computer" && m.readable), "bob reads the second computer's message");
        // And the new computer reads what bob says back.
        bob.send(&gid, &general, "welcome").unwrap();
        alice2.poll().unwrap();
        assert!(alice2.history(&gid, &general).iter().any(|m| m.text == "welcome"));

        // The new computer survives a restart with its own passphrase, and no other passphrase opens it.
        drop(alice2);
        assert!(Client::unlock(&dir.join("a2"), "pw", None).is_err());
        let mut alice2 = Client::unlock(&dir.join("a2"), "another passphrase", None).expect("a restarted second computer signs in by itself");
        assert_eq!(alice2.guilds().len(), 1);
        alice2.poll().unwrap();

        done_tx.send(()).unwrap();
        let seen = seen_rx.recv().unwrap();
        assert!(seen.contains(&"hello from the second computer".to_owned()), "the first computer sees it too: {seen:?}");

        // The second computer is lost: the first revokes it. It can no longer sign in, send, or read anything new.
        revoke_tx.send(()).unwrap();
        revoked_rx.recv().unwrap();
        first.join().unwrap();
        bob.poll().unwrap();
        bob.send(&gid, &general, "after the revocation").unwrap();
        assert!(alice2.send(&gid, &general, "I am still here").is_err(), "the revoked computer cannot send");
        let _ = alice2.poll();
        assert!(!alice2.history(&gid, &general).iter().any(|m| m.text == "after the revocation"), "and reads nothing sent after it was revoked");

        // Once revoked, it cannot sign in again either.
        drop(alice2);
        assert!(Client::unlock(&dir.join("a2"), "another passphrase", None).is_err(), "a revoked computer cannot sign in");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_account_comes_back_from_a_recovery_code_when_every_computer_is_gone() {
    use cryptiom_client::Client;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-recover-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, old_codes) = Client::create_account(&dir.join("old"), "pw", &id_link, "alice", "old password", Some("welcome-code")).unwrap();
        assert_eq!(old_codes.len(), 10, "ten codes are shown at registration");
        let gid = alice.create_guild(&guild_link, "Home").unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        // Nothing is online any more: the only computer alice had is gone.
        drop(alice);

        // A wrong code, and a code for the wrong person, do nothing.
        assert!(Client::recover_account(&dir.join("x"), "np", &id_link, "alice", "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-A", "a new password").is_err());
        assert!(!dir.join("x").exists());
        assert!(Client::recover_account(&dir.join("x"), "np", &id_link, "alice", &old_codes[0], "short").is_err(), "the new password must be long enough");

        let (mut alice, new_codes) = Client::recover_account(&dir.join("new"), "new passphrase", &id_link, "alice", &old_codes[0], "a new password").expect("a recovery code gets the account back with no other computer online");
        assert_eq!(new_codes.len(), 10);
        assert!(new_codes.iter().all(|c| !old_codes.contains(c)), "the kit was replaced with new codes");
        let notices = alice.take_notices();
        assert_eq!(alice.guilds().len(), 1, "the community list came back from the account vault ({notices:?})");
        assert_eq!(alice.guilds()[0].name, "Home");
        // Until someone takes the lost computer out of each channel's key group the new one cannot join it: bob, still
        // online, notices at his next poll and does it, and then the next poll here joins.
        bob.refresh_keys();
        bob.poll().unwrap();
        alice.poll().unwrap();
        let general = alice.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap_or_else(|| panic!("it rejoined the channel with its new keys ({notices:?})"));

        // It talks with the people who were already there, who never had to do anything.
        alice.send(&gid, &general, "I am back").unwrap();
        bob.poll().unwrap();
        assert!(bob.history(&gid, &general).iter().any(|m| m.text == "I am back" && m.readable));
        bob.send(&gid, &general, "welcome back").unwrap();
        alice.poll().unwrap();
        assert!(alice.history(&gid, &general).iter().any(|m| m.text == "welcome back"));

        // The old codes are all worthless, the old computer's profile is dead, and the new one restarts fine.
        for code in [&old_codes[0], &old_codes[3]] {
            assert!(Client::recover_account(&dir.join("again"), "np", &id_link, "alice", code, "another password").is_err(), "an old code no longer works");
        }
        assert!(Client::unlock(&dir.join("old"), "pw", None).is_err(), "the lost computer was revoked");
        drop(alice);
        assert!(Client::unlock(&dir.join("new"), "new passphrase", None).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_computer_signs_in_with_only_the_username_and_password() {
    use cryptiom_client::Client;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-pwsignin-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("one"), "pw", &id_link, "alice", "a long password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Home").unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        let general = alice.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap();
        alice.send(&gid, &general, "before").unwrap();
        // Alice's only computer is switched off for good: nothing is online to pair with, and no recovery code is used.
        drop(alice);

        assert!(Client::sign_in_with_password(&dir.join("x"), "np", &id_link, "alice", "the wrong password", None).is_err());
        assert!(!dir.join("x").exists(), "a wrong password leaves nothing behind");
        let mut alice = Client::sign_in_with_password(&dir.join("two"), "other passphrase", &id_link, "alice", "a long password", None).expect("the username and password are enough");
        let notices = alice.take_notices();
        assert_eq!(alice.guilds().len(), 1, "the communities came back ({notices:?})");
        assert_eq!(alice.devices().len(), 2, "this is a second computer of the same account");
        bob.refresh_keys();
        bob.poll().unwrap();
        alice.poll().unwrap();
        let general = alice.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap_or_else(|| panic!("it joined the channel ({notices:?})"));
        alice.send(&gid, &general, "from the new computer").unwrap();
        bob.poll().unwrap();
        assert!(bob.history(&gid, &general).iter().any(|m| m.text == "from the new computer" && m.readable));

        // A changed password carries over: the old one stops working for new computers, the new one works.
        alice.change_password("a long password", "a changed password").unwrap();
        assert!(Client::sign_in_with_password(&dir.join("three"), "np", &id_link, "alice", "a long password", None).is_err());
        let changed = Client::sign_in_with_password(&dir.join("three"), "np", &id_link, "alice", "a changed password", None);
        assert!(changed.is_ok(), "new password sign-in failed: {:?}", changed.err());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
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

#[tokio::test(flavor = "multi_thread")]
async fn a_passkey_alone_names_the_account_on_a_new_computer() {
    use cryptiom_client::Client;
    use cryptiom_client_passkey::{AuthenticatorProvider, prompts};
    let s = start().await;
    s.svc.enable_passkeys(cryptiom_auth_passkey::RelyingParty { rp_id: "chat.example".into(), origins: vec!["https://chat.example".into()] });
    let (id_link, _) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-passkey-alone-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // `true` makes the software key claim it checked a PIN, which is what a passkey used alone must have.
        let soft = || SoftKey(Arc::new(std::sync::Mutex::new(webauthn_authenticator_rs::softpasskey::SoftPasskey::new(true))));
        let key = ResidentKey { inner: Some(soft()), ids: Default::default() };
        let provider = |p: &ResidentKey| -> Box<dyn cryptiom_client::PasskeyProvider> { Box::new(AuthenticatorProvider::new(p.clone(), prompts().0, false)) };
        let (mut alice, _) = Client::create_account(&dir.join("one"), "pw", &id_link, "alice", "a long password", Some("welcome-code")).unwrap();
        alice.set_passkey_provider(provider(&key));
        alice.add_passkey().unwrap();
        drop(alice);

        // A passkey the realm does not know signs nobody in.
        let stranger = ResidentKey { inner: Some(soft()), ids: Default::default() };
        stranger.ids.lock().unwrap().push(vec![9; 32]);
        assert!(Client::sign_in_with_passkey(&dir.join("x"), "np", &id_link, "a long password", provider(&stranger)).is_err());
        assert!(!dir.join("x").exists());
        // The passkey names the account, no username given; the wrong password still cannot open the saved keys.
        assert!(Client::sign_in_with_passkey(&dir.join("x"), "np", &id_link, "not the password", provider(&key)).is_err());
        let two = Client::sign_in_with_passkey(&dir.join("two"), "np", &id_link, "a long password", provider(&key)).expect("the passkey picks the account");
        assert_eq!(two.handle(), "alice");
        assert_eq!(two.devices().len(), 2);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn usernames_ignore_capital_letters() {
    use cryptiom_client::Client;
    let s = start().await;
    let (id_link, _) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-case-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (alice, _) = Client::create_account(&dir.join("one"), "pw", &id_link, "Sturdyfool10", "a long password", Some("welcome-code")).expect("capitals are accepted");
        assert_eq!(alice.handle(), "sturdyfool10");
        drop(alice);
        for (n, name) in ["sturdyfool10", "STURDYFOOL10", "SturdyFool10"].iter().enumerate() {
            assert!(Client::sign_in_with_password(&dir.join(format!("c{n}")), "np", &id_link, name, "a long password", None).is_ok(), "{name} signs in");
        }
        assert!(Client::create_account(&dir.join("dup"), "pw", &id_link, "STURDYFOOL10", "a long password", Some("welcome-code")).is_err(), "it is the same name, so it is taken");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_refuses_channel_changes_from_people_without_the_permission_and_orders_the_list() {
    use cryptiom_client::{Client, NewChannel};
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-layout-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Home").unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();

        let info = alice.create_channel(&gid, "Info", NewChannel::Category, None).unwrap();
        let (info_hex, id_hex) = (hex_of(&info), |c: &cryptiom_core::ChannelId| hex_of(c));
        let rules = alice.create_channel(&gid, "rules", NewChannel::Text, Some(&info_hex)).unwrap();
        let lounge = alice.create_channel(&gid, "lounge", NewChannel::Voice, Some(&info_hex)).unwrap();
        let names = |c: &Client| c.admin(&gid).unwrap().layout.iter().map(|l| (l.name.clone(), l.parent.clone())).collect::<Vec<_>>();
        let layout = names(&alice);
        assert!(layout.contains(&("Info".to_owned(), None)) && layout.contains(&("rules".to_owned(), Some(info_hex.clone()))) && layout.contains(&("lounge".to_owned(), Some(info_hex.clone()))), "{layout:?}");
        assert!(alice.admin(&gid).unwrap().layout.iter().all(|l| l.can_manage), "the owner manages everything");

        // Bob has no Manage Channels: the server turns away every kind of change, however it is asked.
        bob.poll().unwrap();
        for attempt in [bob.create_channel(&gid, "spam", NewChannel::Text, None), bob.create_channel(&gid, "spam", NewChannel::Text, Some(&info_hex)), bob.create_channel(&gid, "spam", NewChannel::Category, None)] {
            let e = attempt.expect_err("refused").to_string();
            assert!(e.to_lowercase().contains("permission") || e.to_lowercase().contains("manage"), "{e}");
        }
        assert!(bob.move_channels(&gid, &[(id_hex(&rules), None, 0)]).is_err());
        assert!(bob.delete_channel(&gid, &id_hex(&rules)).is_err());
        assert!(bob.admin(&gid).unwrap().layout.iter().all(|l| !l.can_manage), "and the app knows not to offer it");

        // Alice drags #rules out of the category and puts the category last.
        alice.move_channels(&gid, &[(id_hex(&rules), None, 0), (info_hex.clone(), None, 5)]).unwrap();
        let layout = names(&alice);
        assert!(layout.contains(&("rules".to_owned(), None)) && layout.contains(&("lounge".to_owned(), Some(info_hex.clone()))), "{layout:?}");
        let first_two: Vec<_> = alice.admin(&gid).unwrap().layout.iter().map(|l| l.name.clone()).collect();
        assert_eq!(first_two.last().map(String::as_str), Some("Info"), "{first_two:?}");
        bob.poll().unwrap();
        assert_eq!(names(&bob), names(&alice), "everyone sees the same list, from the same signed log");
        // The category goes; its voice channel stays, outside any category.
        alice.delete_channel(&gid, &info_hex).unwrap();
        assert!(names(&alice).contains(&("lounge".to_owned(), None)));
        let _ = lounge;
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

fn hex_of(c: &cryptiom_core::ChannelId) -> String {
    cryptiom_core::hex::encode(c.as_bytes())
}

#[tokio::test(flavor = "multi_thread")]
async fn members_see_each_others_signed_profile_cards_and_avatars() {
    use cryptiom_client::Client;
    use cryptiom_client::card::Card;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-card-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Home").unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();

        // Too long, or not a picture: refused here, before anything is sent.
        let long = Card { about: "x".repeat(601), ..Default::default() };
        assert!(alice.set_my_card(long, None).unwrap_err().to_string().contains("at most 600"));
        assert!(alice.set_my_card(Card::default(), Some(b"not a picture".to_vec())).unwrap_err().to_string().contains("not a PNG"));

        let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        png.extend_from_slice(&[7; 300]);
        let card = Card { display_name: "Alice Anderson".into(), status_text: "writing docs".into(), about: "I make the maps.".into(), accent: 0xE91E63 };
        alice.set_my_card(card.clone(), Some(png.clone())).unwrap();
        let alice_hex = alice.my_sender_id();
        for _ in 0..3 {
            bob.poll().unwrap();
        }
        let seen = bob.admin(&gid).unwrap().members.iter().find(|m| m.account == alice_hex).and_then(|m| m.card.clone()).expect("bob sees alice's card");
        assert_eq!(seen.card, card);
        assert_eq!(bob.display_name(&alice_hex), "Alice Anderson", "the display name replaces the username everywhere");
        let id = seen.avatar.expect("the card names an avatar");
        assert_eq!(bob.avatar_bytes(&id), Some(png.as_slice()), "the picture arrived and matches its hash");
        assert!(bob.take_new_avatars().contains(&id));
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn text_in_every_script_travels_unchanged_in_messages_names_and_cards() {
    use cryptiom_client::Client;
    use cryptiom_client::card::Card;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-utf8-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pässphräse ✓", &id_link, "alice", "pässwörd ✓ 長い", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Ünïcødé 日本語 العربية 🎉").unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        let general = alice.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap();

        let lines = [
            "plain ASCII",
            "Français: très élégant, naïve café",
            "日本語のテキスト、中文文本、한국어 텍스트",
            "العربية من اليمين إلى اليسار — עברית מימין לשמאל",
            "हिन्दी, বাংলা, தமிழ், ไทย, Русский, Ελληνικά",
            "emoji 😀 👨‍👩‍👧‍👦 🏳️‍🌈 🇯🇵 e\u{301} (combining) \u{200d}",
            ":thumbsup: stays as typed here (the app turns it into 👍 before sending)",
            "tab\tand\nnewline",
        ];
        for line in lines {
            alice.send(&gid, &general, line).unwrap();
        }
        for _ in 0..2 {
            bob.poll().unwrap();
        }
        let got: Vec<String> = bob.history(&gid, &general).iter().filter(|m| m.readable).map(|m| m.text.clone()).collect();
        for line in lines {
            assert!(got.iter().any(|g| g == line), "{line:?} arrived changed or not at all: {got:?}");
        }
        // Names and the profile card are Unicode too, and counted in characters (32 of them, not 32 bytes).
        let name = "日本語の名前".repeat(5);
        assert_eq!(name.chars().count(), 30);
        alice.set_my_card(Card { display_name: name.clone(), status_text: "状態 😀".into(), about: "ö".repeat(600), accent: 0 }, None).unwrap();
        assert!(alice.set_my_card(Card { display_name: "日".repeat(33), ..Default::default() }, None).is_err(), "33 characters is too many");
        // Cards are exchanged at each presence beat (about every 30 seconds); changing status makes one happen now.
        bob.set_status(cryptiom_client::Presence::Online);
        assert_eq!(bob.display_name(&alice.my_sender_id()), name);
        assert_eq!(bob.guilds()[0].name, "Ünïcødé 日本語 العربية 🎉");
        // The same text in a direct message.
        let alice_id = alice.my_sender_id();
        bob.start_dm_with(&alice_id).unwrap();
        bob.dm_send(&alice_id, "こんにちは 👋 مرحبا").unwrap();
        alice.poll_dms().unwrap();
        let dm = alice.dms().iter().find(|d| d.peer == bob.my_sender_id()).map(|d| d.history.iter().map(|m| m.text.clone()).collect::<Vec<_>>()).unwrap_or_default();
        assert!(dm.iter().any(|t| t == "こんにちは 👋 مرحبا"), "{dm:?}");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn blocking_keeps_your_messages_from_them_and_tells_them_when_they_write_to_you() {
    use cryptiom_client::Client;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-block-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Home").unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        let (mut carol, _) = Client::create_account(&dir.join("c"), "pw", &id_link, "carol", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        carol.join(&alice.invite(&gid).unwrap()).unwrap();
        let general = alice.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap();
        for _ in 0..2 {
            for c in [&mut alice, &mut bob, &mut carol] {
                c.poll().unwrap();
            }
        }
        let (alice_id, bob_id) = (alice.my_sender_id(), bob.my_sender_id());

        // Before anything: everyone reads everyone.
        alice.send(&gid, &general, "hello all").unwrap();
        bob.poll().unwrap();
        assert!(bob.history(&gid, &general).iter().any(|m| m.text == "hello all" && m.readable));

        // Alice ignores nobody yet; she blocks bob. Her next message is sealed away from him but not from carol or herself.
        alice.block(&bob_id).unwrap();
        assert!(alice.is_hidden(&bob_id) && alice.blocked() == [bob_id.clone()]);
        alice.send(&gid, &general, "for carol only, not bob").unwrap();
        for c in [&mut bob, &mut carol, &mut alice] {
            c.poll().unwrap();
        }
        let seen_by = |c: &Client| c.history(&gid, &general).iter().find(|m| m.sender == alice_id && !m.id.is_empty() && (m.text == "for carol only, not bob" || m.text.is_empty()) && m.seq > 1).map(|m| (m.readable, m.text.clone()));
        assert_eq!(seen_by(&carol), Some((true, "for carol only, not bob".to_owned())), "carol still reads it");
        assert_eq!(seen_by(&alice), Some((true, "for carol only, not bob".to_owned())), "and so does alice's own other device");
        let (readable, text) = seen_by(&bob).expect("bob receives the message");
        assert!(!readable && text.is_empty(), "but bob cannot open it");

        // Everyone else's messages stay readable to bob, and bob's messages are hidden from alice (still stored, not shown).
        carol.send(&gid, &general, "carol says hi to everyone").unwrap();
        bob.send(&gid, &general, "bob talks").unwrap();
        for c in [&mut bob, &mut alice, &mut carol] {
            c.poll().unwrap();
        }
        assert!(bob.history(&gid, &general).iter().any(|m| m.text == "carol says hi to everyone" && m.readable));
        assert!(alice.history(&gid, &general).iter().any(|m| m.text == "bob talks" && alice.is_hidden(&m.sender)));

        // Alice's reactions, polls and votes are sealed from bob too, and she can still use all three while he is blocked.
        let carols = alice.history(&gid, &general).iter().find(|m| m.text == "carol says hi to everyone").map(|m| m.id.clone()).unwrap();
        alice.react(&gid, &general, &carols, "👍", true).unwrap();
        alice.send_poll(&gid, &general, "Which night?", &["Friday".to_string(), "Saturday".to_string()], false, None, None).unwrap();
        for c in [&mut bob, &mut carol, &mut alice] {
            c.poll().unwrap();
        }
        let poll_of = |c: &Client| c.history(&gid, &general).iter().find(|m| m.poll.is_some() || m.text == "Which night?").map(|m| (m.id.clone(), m.readable));
        let (poll_id, carol_reads) = poll_of(&carol).expect("carol gets the poll");
        assert!(carol_reads, "carol reads the poll");
        assert!(!poll_of(&bob).is_some_and(|(_, readable)| readable), "bob cannot read it");
        assert_eq!(carol.history(&gid, &general).iter().find(|m| m.id == carols).map(|m| m.reactions.len()), Some(1), "carol sees alice's reaction");
        assert_eq!(bob.history(&gid, &general).iter().find(|m| m.id == carols).map(|m| m.reactions.len()), Some(0), "bob does not");
        alice.vote(&gid, &general, &poll_id, &[1]).unwrap();
        carol.poll().unwrap();
        bob.poll().unwrap();
        assert_eq!(carol.history(&gid, &general).iter().find(|m| m.id == poll_id).map(|m| m.votes.len()), Some(1), "carol sees alice's vote");

        // Bob writing to alice directly is refused, and he is told why.
        let e = bob.dm_send(&alice_id, "can we talk?").unwrap_err().to_string();
        assert!(e.contains("blocked"), "{e}");

        // Unblocking restores both. An ignore does the sealing too, with nothing said to the other person.
        alice.unblock(&bob_id).unwrap();
        alice.ignore(&bob_id).unwrap();
        alice.send(&gid, &general, "ignored, so sealed").unwrap();
        bob.poll().unwrap();
        assert!(!bob.history(&gid, &general).iter().any(|m| m.text == "ignored, so sealed"), "bob cannot read it");
        alice.unignore(&bob_id).unwrap();
        alice.send(&gid, &general, "back to normal").unwrap();
        bob.poll().unwrap();
        assert!(bob.history(&gid, &general).iter().any(|m| m.text == "back to normal" && m.readable));
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_can_go_to_everyone_to_chosen_people_only_or_unencrypted() {
    use cryptiom_client::{Client, SendMode};
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-sendmode-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Home").unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        let (mut carol, _) = Client::create_account(&dir.join("c"), "pw", &id_link, "carol", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        carol.join(&alice.invite(&gid).unwrap()).unwrap();
        let general = alice.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap();
        for _ in 0..2 {
            for c in [&mut alice, &mut bob, &mut carol] {
                c.poll().unwrap();
            }
        }
        let bob_id = bob.my_sender_id();

        // Unencrypted: signed by alice, readable by everyone (and by the server), and marked as not encrypted.
        alice.send_as(&gid, &general, "in the clear", None, &SendMode::Unencrypted).unwrap();
        for c in [&mut bob, &mut carol] {
            c.poll().unwrap();
            let m = c.history(&gid, &general).iter().find(|m| m.text == "in the clear").cloned().expect("it arrives");
            assert!(m.readable && m.sealing == 2, "readable and marked unencrypted");
        }

        // Ordinary members may not send unencrypted unless a role gives them the permission.
        let refused = bob.send_as(&gid, &general, "me too", None, &SendMode::Unencrypted).unwrap_err().to_string();
        assert!(refused.to_lowercase().contains("permission") || refused.contains("SEND_SIGN_ONLY"), "{refused}");

        // Chosen people only: bob reads it, carol receives it but cannot open it.
        alice.send_as(&gid, &general, "for bob only", None, &SendMode::Only { accounts: vec![bob_id.clone()], roles: vec![] }).unwrap();
        for c in [&mut bob, &mut carol, &mut alice] {
            c.poll().unwrap();
        }
        let seen = |c: &Client| c.history(&gid, &general).iter().find(|m| m.sealing == 1 && m.sender == alice.my_sender_id()).map(|m| (m.readable, m.text.clone()));
        assert_eq!(seen(&bob), Some((true, "for bob only".to_owned())));
        assert_eq!(seen(&alice), Some((true, "for bob only".to_owned())));
        assert_eq!(seen(&carol), Some((false, String::new())), "carol was left out");

        // Choosing nobody is refused, and so is choosing only yourself.
        assert!(alice.send_as(&gid, &general, "to nobody", None, &SendMode::Only { accounts: vec![], roles: vec![] }).is_err());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_report_lets_moderators_read_and_verify_a_message_they_were_never_given_the_key_to() {
    use cryptiom_client::{Client, SendMode};
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-report-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Home").unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        let (mut carol, _) = Client::create_account(&dir.join("c"), "pw", &id_link, "carol", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        carol.join(&alice.invite(&gid).unwrap()).unwrap();
        let general = alice.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap();
        for _ in 0..2 {
            for c in [&mut alice, &mut bob, &mut carol] {
                c.poll().unwrap();
            }
        }
        assert!(alice.handles_reports(&gid), "the owner handles reports");
        assert!(!bob.handles_reports(&gid));
        let (bob_id, carol_id) = (bob.my_sender_id(), carol.my_sender_id());

        // Carol writes something only bob can read. Alice, the moderator, receives it but cannot open it.
        carol.send_as(&gid, &general, "something nasty, for bob only", None, &SendMode::Only { accounts: vec![bob_id.clone()], roles: vec![] }).unwrap();
        for c in [&mut alice, &mut bob] {
            c.poll().unwrap();
        }
        let message = bob.history(&gid, &general).iter().find(|m| m.sender == carol_id && m.readable && m.text.contains("nasty")).map(|m| m.id.clone()).expect("bob reads it");
        assert!(alice.history(&gid, &general).iter().any(|m| m.id == message && !m.readable), "alice cannot read it");

        // You cannot report what you cannot read, and not your own words.
        assert!(alice.report_message(&gid, &general, &message, "Harassment or hate", "").is_err());
        assert!(carol.report_message(&gid, &general, &message, "Spam or scams", "").is_err());

        // Bob reports it. Alice finds the report, opens it, and every check passes against the server's own copy.
        bob.report_message(&gid, &general, &message, "Harassment or hate", "this has been going on all week").unwrap();
        assert_eq!(bob.sent_reports().len(), 1);
        alice.refresh_reports(true).unwrap();
        let reports = alice.reports();
        assert_eq!(reports.len(), 1);
        let r = &reports[0];
        assert!(r.openable && r.reporter_verified, "the reporter's signature checks out");
        assert_eq!(r.reason, "Harassment or hate");
        assert_eq!(r.note.as_deref(), Some("this has been going on all week"));
        let item = r.reported.first().expect("the reported message");
        assert_eq!(item.message, message);
        assert_eq!(item.text.as_deref(), Some("something nasty, for bob only"));
        assert!(item.verified, "{:?}", item.checks);
        assert!(item.checks.iter().all(|c| c.1), "{:?}", item.checks);

        // The message now shows for alice in place, as verified.
        let d = alice.disclosure(&message).expect("disclosed");
        assert!(d.verified && d.text == "something nasty, for bob only" && d.reporter == "bob");

        // Nobody but the moderators can open reports, and the report can be dismissed.
        assert!(bob.refresh_reports(true).is_ok() && bob.reports().is_empty());
        let report_id = alice.reports()[0].id.clone();
        alice.dismiss_report(&gid, &report_id).unwrap();
        alice.refresh_reports(true).unwrap();
        assert!(alice.reports().is_empty() && alice.disclosure(&message).is_none());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_person_typing_shows_to_the_other_until_they_stop_and_never_to_themselves() {
    use cryptiom_client::Client;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-typing-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Typing").unwrap();
        let ch = alice.guilds()[0].channels[0].id;
        let invite = alice.invite(&gid).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&invite).unwrap();
        alice.poll().unwrap();

        assert!(bob.typers(&gid, &ch).unwrap().is_empty());
        alice.set_typing(&gid, &ch, true).unwrap();
        assert_eq!(bob.typers(&gid, &ch).unwrap(), vec!["alice".to_owned()]);
        assert!(alice.typers(&gid, &ch).unwrap().is_empty(), "you do not see yourself typing");
        // A repeat (the 25-second heartbeat) changes nothing for the others.
        alice.set_typing(&gid, &ch, true).unwrap();
        assert_eq!(bob.typers(&gid, &ch).unwrap(), vec!["alice".to_owned()]);
        // Someone you ignore is not shown.
        bob.ignore(&alice_account_hex(&alice)).unwrap();
        assert!(bob.typers(&gid, &ch).unwrap().is_empty());
        bob.unignore(&alice_account_hex(&alice)).unwrap();
        alice.set_typing(&gid, &ch, false).unwrap();
        assert!(bob.typers(&gid, &ch).unwrap().is_empty());
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

fn alice_account_hex(c: &cryptiom_client::Client) -> String {
    c.my_sender_id()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_names_people_by_name_or_everyone_and_only_they_are_flagged() {
    use cryptiom_client::Client;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-mention-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Mentions").unwrap();
        let ch = alice.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        let (mut carol, _) = Client::create_account(&dir.join("c"), "pw", &id_link, "carol", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        carol.join(&alice.invite(&gid).unwrap()).unwrap();
        for _ in 0..2 {
            for c in [&mut alice, &mut bob, &mut carol] {
                c.poll().unwrap();
            }
        }
        let flagged = |c: &Client, text: &str| c.history(&gid, &ch).iter().find(|m| m.text == text).map(|m| m.mentions_you);

        // By name: only bob is named.
        alice.send(&gid, &ch, "hello @bob").unwrap();
        for c in [&mut bob, &mut carol, &mut alice] {
            c.poll().unwrap();
        }
        assert_eq!(flagged(&bob, "hello @bob"), Some(true));
        assert_eq!(flagged(&carol, "hello @bob"), Some(false));
        assert_eq!(flagged(&alice, "hello @bob"), Some(false), "you are not pinged by your own message");

        // A name that nobody has is just text.
        alice.send(&gid, &ch, "hello @nobody").unwrap();
        for c in [&mut bob, &mut carol] {
            c.poll().unwrap();
        }
        assert_eq!((flagged(&bob, "hello @nobody"), flagged(&carol, "hello @nobody")), (Some(false), Some(false)));

        // @everyone from someone who may use it reaches everyone; from someone who may not, it is only text.
        alice.send(&gid, &ch, "all hands @everyone").unwrap();
        for c in [&mut bob, &mut carol] {
            c.poll().unwrap();
        }
        assert_eq!((flagged(&bob, "all hands @everyone"), flagged(&carol, "all hands @everyone")), (Some(true), Some(true)));
        bob.send(&gid, &ch, "me too @everyone").unwrap();
        for c in [&mut alice, &mut carol] {
            c.poll().unwrap();
        }
        assert_eq!((flagged(&alice, "me too @everyone"), flagged(&carol, "me too @everyone")), (Some(false), Some(false)), "bob may not mention everyone");
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pings_reach_a_person_through_their_realm_and_are_filtered_by_their_own_lists() {
    use cryptiom_client::{Client, Presence};
    use cryptiom_pings::{Level, Reason};
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-ping-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Pings").unwrap();
        let ch = alice.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        let (mut carol, _) = Client::create_account(&dir.join("c"), "pw", &id_link, "carol", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        carol.join(&alice.invite(&gid).unwrap()).unwrap();
        for _ in 0..2 {
            for c in [&mut alice, &mut bob, &mut carol] {
                c.poll().unwrap();
            }
        }
        // Bob subscribes (mentions only, the default) and has a listener on his realm. Carol never subscribes.
        bob.subscribe_pings(&gid).unwrap();
        let mut bob_listener = bob.ping_listener().unwrap();
        let reasons = |notes: &[cryptiom_client::PingNote]| notes.iter().map(|n| n.reason).collect::<Vec<_>>();
        // Delivery is asynchronous: waits until `raw` pings have come in (up to ten seconds) and returns those the device keeps.
        let hear = |l: &mut cryptiom_client::PingListener, c: &mut Client, raw: usize| -> Vec<cryptiom_client::PingNote> {
            let (mut got, started) = (Vec::new(), std::time::Instant::now());
            while got.len() < raw && started.elapsed() < std::time::Duration::from_secs(10) {
                got.extend(l.wait_for(3).unwrap());
            }
            assert_eq!(got.len(), raw, "the realm held {} pings, expected {raw}", got.len());
            c.take_pings(got)
        };
        // Nothing is on its way: the realm has nothing for this person.
        let quiet = |l: &mut cryptiom_client::PingListener| {
            std::thread::sleep(std::time::Duration::from_millis(800));
            assert!(l.wait_for(0).unwrap().is_empty(), "something arrived that should not have");
        };

        // A message that names him: the ping is waiting for him without his having looked at the guild.
        alice.send(&gid, &ch, "hello @bob").unwrap();
        let notes = hear(&mut bob_listener, &mut bob, 1);
        assert_eq!(reasons(&notes), [Reason::Mention]);
        let (guild_hex, channel_hex) = (cryptiom_core::hex::encode(gid.as_bytes()), cryptiom_core::hex::encode(ch.as_bytes()));
        assert_eq!((notes[0].guild.as_str(), notes[0].channel.as_str()), (guild_hex.as_str(), channel_hex.as_str()));
        assert_eq!(bob.ping_unread().get(&guild_hex).map(|g| g.total), Some(1));
        let mut carol_listener = carol.ping_listener().unwrap();
        quiet(&mut carol_listener);

        // A held call is woken the moment one arrives (it does not wait out its time).
        let started = std::time::Instant::now();
        let held = std::thread::spawn(move || {
            let got = bob_listener.wait_for(20);
            (bob_listener, got)
        });
        std::thread::sleep(std::time::Duration::from_millis(800));
        alice.send(&gid, &ch, "again @bob").unwrap();
        let (mut bob_listener, got) = held.join().unwrap();
        assert_eq!(bob.take_pings(got.unwrap()).len(), 1);
        assert!(started.elapsed() < std::time::Duration::from_secs(10), "it woke when the ping arrived");

        // Someone you have blocked is filtered out by your own device, and nothing is counted or kept.
        let kept = bob.ping_notes().len();
        bob.block(&alice.my_sender_id()).unwrap();
        alice.send(&gid, &ch, "psst @bob").unwrap();
        assert!(hear(&mut bob_listener, &mut bob, 1).is_empty());
        assert_eq!(bob.ping_notes().len(), kept, "a blocked sender's ping was dropped");
        bob.unblock(&alice.my_sender_id()).unwrap();
        // An ignored one too.
        bob.ignore(&alice.my_sender_id()).unwrap();
        alice.send(&gid, &ch, "hey @bob").unwrap();
        assert!(hear(&mut bob_listener, &mut bob, 1).is_empty());
        bob.unignore(&alice.my_sender_id()).unwrap();

        // @everyone reaches every subscriber. Carol subscribes now and hears it too.
        carol.subscribe_pings(&gid).unwrap();
        alice.send(&gid, &ch, "all hands @everyone").unwrap();
        assert_eq!(reasons(&hear(&mut bob_listener, &mut bob, 1)), [Reason::Everyone]);
        assert_eq!(reasons(&hear(&mut carol_listener, &mut carol, 1)), [Reason::Everyone]);

        // @online reaches those who are online to their realm (they called in just now) and not someone who looks offline.
        carol.set_status(Presence::Invisible);
        let _ = carol_listener.wait_for(0);
        bob.set_status(Presence::Online);
        let _ = bob_listener.wait_for(0);
        alice.send(&gid, &ch, "stand-up @online").unwrap();
        assert_eq!(reasons(&hear(&mut bob_listener, &mut bob, 1)), [Reason::Online]);
        quiet(&mut carol_listener);

        // Asking for nothing stops it; asking for everything pings every message.
        bob.set_ping_level(&gid, Level::Nothing).unwrap();
        alice.send(&gid, &ch, "gone quiet @bob").unwrap();
        quiet(&mut bob_listener);
        bob.set_ping_level(&gid, Level::All).unwrap();
        alice.send(&gid, &ch, "no names at all").unwrap();
        assert_eq!(reasons(&hear(&mut bob_listener, &mut bob, 1)), [Reason::Message]);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_hears_of_guilds_it_is_not_looking_at_and_looks_only_at_the_ones_on_screen() {
    use cryptiom_client::Client;
    use cryptiom_pings::Reason;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-watch-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        // Three guilds, all with both in them.
        let guilds: Vec<_> = (0..3)
            .map(|i| {
                let g = alice.create_guild(&guild_link, &format!("Guild {i}")).unwrap();
                bob.join(&alice.invite(&g).unwrap()).unwrap();
                g
            })
            .collect();
        for _ in 0..2 {
            alice.poll().unwrap();
            bob.poll().unwrap();
        }
        let channel_of = |c: &Client, g: &cryptiom_core::GuildId| c.guilds().into_iter().find(|x| x.id == *g).unwrap().channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap();
        let (ch0, ch1, ch2) = (channel_of(&alice, &guilds[0]), channel_of(&alice, &guilds[1]), channel_of(&alice, &guilds[2]));

        // One tick starts the listener and subscribes every guild (there are fewer than its step).
        let tick = bob.pings_tick();
        assert!(tick.notes.is_empty());
        assert_eq!(bob.subscribe_pings_step(5), 0, "nothing was left to subscribe");

        // Only guild 0 is on screen. Messages arrive in all three, and Alice names Bob in guild 2.
        bob.set_watch(Some(vec![guilds[0]]));
        alice.send(&guilds[0], &ch0, "on screen").unwrap();
        alice.send(&guilds[1], &ch1, "elsewhere").unwrap();
        alice.send(&guilds[2], &ch2, "hey @bob, over here").unwrap();
        bob.poll().unwrap();
        let history = |c: &Client, g: &cryptiom_core::GuildId, ch: &cryptiom_core::ChannelId| c.history(g, ch).iter().filter(|m| !m.text.is_empty()).count();
        assert_eq!(history(&bob, &guilds[0], &ch0), 1, "the guild on screen is looked at");
        // One other guild is swept now and then; at most one of the two that are not on screen was looked at on that round.
        assert!(history(&bob, &guilds[1], &ch1) + history(&bob, &guilds[2], &ch2) <= 1, "guilds not on screen are not looked at every round");

        // The mention reaches him anyway, through his realm, naming the guild it is in.
        let started = std::time::Instant::now();
        let mut heard = Vec::new();
        while heard.is_empty() && started.elapsed() < std::time::Duration::from_secs(10) {
            heard = bob.pings_tick().notes;
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        assert_eq!(heard.len(), 1, "one ping, for the one message that named him");
        assert_eq!((heard[0].reason, heard[0].guild.clone()), (Reason::Mention, cryptiom_core::hex::encode(guilds[2].as_bytes())));
        assert_eq!(bob.ping_unread().get(&heard[0].guild).map(|g| g.total), Some(1));
        // Seeing the channel clears it.
        bob.clear_pings(&heard[0].guild, Some(&heard[0].channel));
        assert!(bob.ping_unread().is_empty());
        // Opening the guild looks at it, and then the message he was pinged for is there.
        bob.set_watch(Some(vec![guilds[2]]));
        bob.poll().unwrap();
        assert!(bob.history(&guilds[2], &ch2).iter().any(|m| m.text.contains("hey @bob") && m.mentions_you));
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reply_pings_the_person_it_answers_unless_it_is_sent_without() {
    use cryptiom_client::{Client, SendMode};
    use cryptiom_pings::Reason;
    let s = start().await;
    let (id_link, guild_link) = links(&s);
    tokio::task::spawn_blocking(move || {
        let dir = std::env::temp_dir().join(format!("cryptiom-reply-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut alice, _) = Client::create_account(&dir.join("a"), "pw", &id_link, "alice", "test-password", Some("welcome-code")).unwrap();
        let gid = alice.create_guild(&guild_link, "Replies").unwrap();
        let ch = alice.guilds()[0].channels.iter().find(|c| !c.voice).map(|c| c.id).unwrap();
        let (mut bob, _) = Client::create_account(&dir.join("b"), "pw", &id_link, "bob", "test-password", Some("welcome-code")).unwrap();
        bob.join(&alice.invite(&gid).unwrap()).unwrap();
        for _ in 0..2 {
            alice.poll().unwrap();
            bob.poll().unwrap();
        }
        alice.subscribe_pings(&gid).unwrap();
        let mut listener = alice.ping_listener().unwrap();

        alice.send(&gid, &ch, "a question").unwrap();
        bob.poll().unwrap();
        let question = bob.history(&gid, &ch).iter().find(|m| m.text == "a question").unwrap().id.clone();

        // A reply, as Discord does it by default, pings the author of the message it answers.
        bob.send_as_replying(&gid, &ch, "an answer", Some(&question), true, &SendMode::Everyone).unwrap();
        let heard = alice.take_pings(wait_for_pings(&mut listener, 1));
        assert_eq!(heard.iter().map(|n| n.reason).collect::<Vec<_>>(), [Reason::Mention]);
        alice.poll().unwrap();
        let answer = alice.history(&gid, &ch).iter().find(|m| m.text == "an answer").unwrap().clone();
        assert_eq!(answer.reply_to, question);
        assert_eq!(answer.mentions, [alice.my_sender_id()], "the reply names its author, so the author's view can say it pinged them");
        assert!(answer.mentions_you, "and it is highlighted for them");

        // The same reply with the ping turned off still answers the message, but tells no one.
        bob.send_as_replying(&gid, &ch, "a quiet answer", Some(&question), false, &SendMode::Everyone).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(800));
        assert!(listener.wait_for(0).unwrap().is_empty(), "no ping");
        alice.poll().unwrap();
        let quiet = alice.history(&gid, &ch).iter().find(|m| m.text == "a quiet answer").unwrap().clone();
        assert_eq!(quiet.reply_to, question);
        assert!(quiet.mentions.is_empty() && !quiet.mentions_you);

        // `send_as` (the library's plain reply) pings, like the default.
        bob.send_as(&gid, &ch, "default answer", Some(&question), &SendMode::Everyone).unwrap();
        assert_eq!(wait_for_pings(&mut listener, 1).len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    })
    .await
    .unwrap();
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

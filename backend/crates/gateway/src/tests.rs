use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use cryptiom_account_keys::{AccountBinding, AccountKeyLog, DeviceKind};
use cryptiom_adapter_sqlite::SqliteStore;
use cryptiom_core::{AccountRef, ChannelId, ErrorCode, GuildId, Head, IssuerId, MessageId, SubjectId, UtcMicros};
use cryptiom_crypto_suite::SuiteId;
use cryptiom_crypto_suite::hpke;
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_guild_service::{DeviceDirectory, GuildService, GuildServiceConfig, RealmPolicy};
use cryptiom_guild_state::{Channel, ChannelKind, EventBody, GuildEvent, HistoryPolicy, Permissions};
use cryptiom_messaging::{Header, Receipt, SecurityMode, SignOnlyEnvelope, VisibleKind, verify_chain};
use cryptiom_server_pki::{PrivateCa, client_config, installation_exporter, server_config};
use cryptiom_server_trust::{InstallationKey, verify_proof};
use cryptiom_sessions::{AccessAssertion, AccountStatus, Assurance, sign_guild_login};
use cryptiom_wire::{Limits, Value, cbor, error::decode_error};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;

use crate::{GatewayState, serve};

const DAY: i64 = 86_400_000_000;

pub(crate) struct Server {
    pub(crate) addr: SocketAddr,
    pub(crate) client_cfg: Arc<rustls::ClientConfig>,
    pub(crate) install_pub: VerifyingKey,
    pub(crate) install_id: cryptiom_core::InstallationId,
    pub(crate) realm: SigningKey,
    pub(crate) owner: Owner,
    pub(crate) _shutdown: watch::Sender<bool>,
}

pub(crate) struct Owner {
    pub(crate) acct: AccountRef,
    pub(crate) dev: SigningKey,
}

pub(crate) async fn start() -> Server {
    let realm = SigningKey::generate().unwrap();
    let issuer = IssuerId::random();
    let dir = Arc::new(DeviceDirectory::new(RealmPolicy::Allowlist([(issuer, realm.verifying_key())].into()), Arc::new(UtcMicros::now)));

    // The owner's account: an ARK, a certified device, and a realm binding, all verified by the directory.
    let acct = AccountRef::new(issuer, SubjectId::random());
    let ark = SigningKey::generate().unwrap();
    let dev = SigningKey::generate().unwrap();
    let mut log = AccountKeyLog::create(&ark, UtcMicros::now());
    log.add_device(&ark, acct, &dev.verifying_key(), hpke::generate_keypair().1.to_bytes(), DeviceKind::Person, UtcMicros::now(), 30 * DAY).unwrap();
    let binding = AccountBinding::issue(&realm, acct, log.genesis_hash()).encode();
    dir.ingest(acct, &binding, &log.events().iter().map(|e| e.encode()).collect::<Vec<_>>(), None).unwrap();

    let key = InstallationKey::generate().unwrap();
    let (install_pub, install_id) = (key.public(), key.installation_id());
    let ca = PrivateCa::new(&key).unwrap();
    let tls = server_config(ca.issue_leaf(&["127.0.0.1"], 30).unwrap()).unwrap();
    let client_cfg = client_config(ca.root_der()).unwrap();

    let store = Arc::new(SqliteStore::open_guild_in_memory().unwrap());
    let bus = cryptiom_adapter_local_eventing::LocalBus::new(256);
    let svc = Arc::new(GuildService::new(store, Arc::new(bus.clone()), dir, GuildServiceConfig { installation_key: InstallationKey::from_bytes(&key.to_bytes()) }));
    let key = Arc::new(key);
    let b2 = bus.clone();
    let state = Arc::new(GatewayState::new(svc, InstallationKey::from_bytes(&key.to_bytes())).with_events(Arc::new(move || b2.subscribe())));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    tokio::spawn(serve(listener, tls, state, key, [7; 32], rx));
    Server { addr, client_cfg, install_pub, install_id, realm, owner: Owner { acct, dev }, _shutdown: tx }
}

pub(crate) struct Conn {
    pub(crate) sender: http2::SendRequest<Full<Bytes>>,
    pub(crate) exporter: [u8; 32],
    pub(crate) addr: SocketAddr,
}

pub(crate) async fn connect(addr: SocketAddr, cfg: Arc<rustls::ClientConfig>) -> Result<Conn, String> {
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let tls = TlsConnector::from(cfg).connect(ServerName::IpAddress(addr.ip().into()), tcp).await.map_err(|e| e.to_string())?;
    let exporter = installation_exporter(tls.get_ref().1).map_err(|e| e.to_string())?;
    let (sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await.map_err(|e| e.to_string())?;
    tokio::spawn(conn);
    Ok(Conn { sender, exporter, addr })
}

pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
    pub(crate) retry_after: Option<String>,
}

impl Conn {
    pub(crate) async fn call(&mut self, method: &str, path: &str, token: Option<&str>, body: Vec<u8>) -> Reply {
        let mut req = hyper::Request::builder().method(method).uri(format!("https://127.0.0.1:{}{path}", self.addr.port())).header("content-type", "application/cbor");
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let res = self.sender.send_request(req.body(Full::new(Bytes::from(body))).unwrap()).await.unwrap();
        let (status, retry_after) = (res.status().as_u16(), res.headers().get("retry-after").map(|v| v.to_str().unwrap().to_owned()));
        Reply { status, body: res.into_body().collect().await.unwrap().to_bytes().to_vec(), retry_after }
    }
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn decode(b: &[u8]) -> Value {
    cbor::decode(b, Limits::new(1 << 20)).unwrap()
}

/// `GET /v1/hello`, returning the nonce after verifying the installation binding.
async fn hello(s: &Server, c: &mut Conn) -> [u8; 32] {
    let r = c.call("GET", "/v1/hello", None, vec![]).await;
    assert_eq!(r.status, 200);
    let v = decode(&r.body);
    assert_eq!(v.get(0).and_then(Value::as_bytes).unwrap(), s.install_id.as_bytes(), "the server names the installation we pinned");
    let proof = Signature::from_bytes(v.get(1).and_then(Value::as_bytes).unwrap().try_into().unwrap());
    verify_proof(&s.install_pub, &c.exporter, &proof).expect("the installation proof must verify against the pinned key and THIS session's exporter");
    assert!(v.get(2).and_then(Value::as_i64).is_some());
    v.get(3).and_then(Value::as_bytes).unwrap().try_into().unwrap()
}

fn login_body(s: &Server, nonce: [u8; 32], assertion_nonce: [u8; 32]) -> Vec<u8> {
    let asr = AccessAssertion::issue(&s.realm, s.owner.acct, s.owner.dev.verifying_key().device_id(), Assurance::A1, AccountStatus::Active, UtcMicros::now(), 60 * 1_000_000, assertion_nonce).unwrap();
    let sig = sign_guild_login(&s.owner.dev, &nonce, &s.install_id, &asr);
    cbor::encode(&Value::Map(vec![(Value::Uint(0), Value::Bytes(asr.encode())), (Value::Uint(1), Value::Bytes(sig.to_bytes().to_vec()))])).unwrap()
}

async fn login(s: &Server, c: &mut Conn) -> String {
    let nonce = hello(s, c).await;
    let r = c.call("POST", "/v1/login", None, login_body(s, nonce, nonce)).await;
    assert_eq!(r.status, 200, "{:?}", decode_error(&r.body));
    hex(decode(&r.body).get(0).and_then(Value::as_bytes).unwrap())
}

pub(crate) fn err_code(r: &Reply) -> ErrorCode {
    decode_error(&r.body).unwrap().code
}

#[tokio::test]
async fn the_server_proves_the_installation_and_login_issues_a_session() {
    let s = start().await;
    let mut c = connect(s.addr, s.client_cfg.clone()).await.unwrap();
    let token = login(&s, &mut c).await;
    assert_eq!(token.len(), 64);

    // Without a session (or with a made-up one) nothing works.
    let r = c.call("POST", "/v1/guilds", None, vec![]).await;
    assert_eq!((r.status, err_code(&r)), (401, ErrorCode::Unauthenticated));
    let r = c.call("POST", "/v1/guilds", Some(&hex(&[9; 32])), vec![]).await;
    assert_eq!((r.status, err_code(&r)), (401, ErrorCode::InvalidSession));
    let r = c.call("POST", "/v1/guilds", Some("not-hex"), vec![]).await;
    assert_eq!(r.status, 401);
}

#[tokio::test]
async fn login_nonces_are_per_connection_single_use_and_bound_to_the_assertion() {
    let s = start().await;
    let mut a = connect(s.addr, s.client_cfg.clone()).await.unwrap();
    let mut b = connect(s.addr, s.client_cfg.clone()).await.unwrap();
    let nonce_a = hello(&s, &mut a).await;
    let nonce_b = hello(&s, &mut b).await;
    assert_ne!(nonce_a, nonce_b);

    // A login built for connection A's nonce does not work on connection B.
    let r = b.call("POST", "/v1/login", None, login_body(&s, nonce_a, nonce_a)).await;
    assert_eq!(r.status, 401, "wrong nonce for this connection");
    // And B's nonce was consumed by that failed attempt: it cannot be retried.
    let r = b.call("POST", "/v1/login", None, login_body(&s, nonce_b, nonce_b)).await;
    assert_eq!(r.status, 401, "a failed attempt burns the nonce");
    // The assertion must be minted for the same nonce the device signed.
    let r = a.call("POST", "/v1/login", None, login_body(&s, nonce_a, [1; 32])).await;
    assert_eq!(r.status, 401, "assertion bound to a different connection");
    // No nonce at all (hello was never called on this connection).
    let mut c = connect(s.addr, s.client_cfg.clone()).await.unwrap();
    assert_eq!(c.call("POST", "/v1/login", None, login_body(&s, nonce_a, nonce_a)).await.status, 401);
    // Replaying a successful login on the same connection fails: the nonce was consumed.
    let mut d = connect(s.addr, s.client_cfg.clone()).await.unwrap();
    let n = hello(&s, &mut d).await;
    let body = login_body(&s, n, n);
    assert_eq!(d.call("POST", "/v1/login", None, body.clone()).await.status, 200);
    assert_eq!(d.call("POST", "/v1/login", None, body).await.status, 401);
    // Garbage bodies are rejected, not crashed on.
    let n = hello(&s, &mut d).await;
    let _ = n;
    assert_eq!(d.call("POST", "/v1/login", None, vec![0xff, 0x00]).await.status, 403);
}

#[tokio::test]
async fn guild_creation_messaging_and_history_over_tls() {
    let s = start().await;
    let mut c = connect(s.addr, s.client_cfg.clone()).await.unwrap();
    let token = login(&s, &mut c).await;
    let o = &s.owner;

    let gid = GuildId::new_v7();
    let create = GuildEvent::new(&o.dev, o.acct, None, UtcMicros::now(), EventBody::GuildCreate { guild_id: gid, meta: vec![], min_suite: SuiteId::V1, everyone_permissions: Permissions::DEFAULT_EVERYONE.bits() });
    let r = c.call("POST", "/v1/guilds", Some(&token), create.encode()).await;
    assert_eq!(r.status, 201, "{:?}", decode_error(&r.body));
    assert_eq!(decode(&r.body).get(0).and_then(Value::as_bytes).unwrap(), gid.as_bytes());

    let ch = ChannelId::new_v7();
    let ev = GuildEvent::new(&o.dev, o.acct, Some(create.head()), UtcMicros::now(), EventBody::ChannelUpsert { channel: Channel { id: ch, meta: vec![], kind: ChannelKind::Text, overwrites: vec![], history: HistoryPolicy::Shareable, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None, expire_secs: 0 } });
    let r = c.call("POST", &format!("/v1/guilds/{}/events", hex(gid.as_bytes())), Some(&token), ev.encode()).await;
    assert_eq!(r.status, 200);
    assert_eq!(decode(&r.body).get(0).and_then(Value::as_u64), Some(1));
    // A stale event is a 409 STATE_CONFLICT.
    let r = c.call("POST", &format!("/v1/guilds/{}/events", hex(gid.as_bytes())), Some(&token), create.encode()).await;
    assert_eq!((r.status, err_code(&r)), (409, ErrorCode::StateConflict));

    // A sign-only announcement; the receipt is signed by the pinned Installation Key.
    let post = |seq: u64, content: &str| {
        let mut h = Header::new(SecurityMode::SignOnly, gid, ch, MessageId::new_v7(), o.acct, o.dev.verifying_key().device_id(), seq, UtcMicros::now(), ev.head(), Head::new(1, [1; 32]), Head::new(0, [0; 32]));
        h.kind = Some(VisibleKind::SignOnlyMessage);
        SignOnlyEnvelope::sign(&o.dev, h, "text/plain", content.as_bytes().to_vec(), vec![], None).unwrap().encode()
    };
    let m1 = post(1, "welcome");
    let r = c.call("POST", &format!("/v1/guilds/{}/messages", hex(gid.as_bytes())), Some(&token), m1.clone()).await;
    assert_eq!(r.status, 201, "{:?}", decode_error(&r.body));
    let receipt = Receipt::decode(&r.body).unwrap();
    assert!(verify_chain(&[0; 32], 1, std::slice::from_ref(&receipt), &s.install_pub).is_ok());
    assert!(receipt.matches_envelope(&m1));

    // History comes back as stored, signed bytes.
    let r = c.call("GET", &format!("/v1/guilds/{}/channels/{}/messages?after=0", hex(gid.as_bytes()), hex(ch.as_bytes())), Some(&token), vec![]).await;
    assert_eq!(r.status, 200);
    let Value::Array(items) = decode(&r.body) else { panic!("expected an array") };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].get(1).and_then(Value::as_bytes).unwrap(), &m1[..]);
    assert_eq!(Receipt::from_value(items[0].get(2).unwrap()).unwrap(), receipt);

    // The sign-only slow mode (1 per minute) answers 429 with a retry hint on the wire.
    let r = c.call("POST", &format!("/v1/guilds/{}/messages", hex(gid.as_bytes())), Some(&token), post(2, "second")).await;
    assert_eq!((r.status, err_code(&r)), (429, ErrorCode::RateLimited));
    assert!(r.retry_after.unwrap().parse::<u64>().unwrap() >= 1);

    // The log is readable, and unknown ids are plain 404s.
    let r = c.call("GET", &format!("/v1/guilds/{}/log", hex(gid.as_bytes())), Some(&token), vec![]).await;
    assert!(matches!(decode(&r.body), Value::Array(a) if a.len() == 2));
    let r = c.call("GET", &format!("/v1/guilds/{}/log", hex(&[1; 16])), Some(&token), vec![]).await;
    assert_eq!(r.status, 200, "an empty log for an unknown guild reads as empty");
    let r = c.call("GET", "/v1/guilds/zz/log", Some(&token), vec![]).await;
    assert_eq!(r.status, 404);
}

#[tokio::test]
async fn there_is_no_way_in_except_pinned_tls() {
    let s = start().await;
    // A client that pinned a different root cannot connect at all.
    let other = PrivateCa::new(&InstallationKey::generate().unwrap()).unwrap();
    assert!(connect(s.addr, client_config(other.root_der()).unwrap()).await.is_err(), "wrong pinned root");

    // Plain HTTP (no TLS) never gets an answer.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut tcp = TcpStream::connect(s.addr).await.unwrap();
    tcp.write_all(b"GET /v1/hello HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    let mut buf = vec![0u8; 256];
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), tcp.read(&mut buf)).await.expect("the server must close, not hang").unwrap_or(0);
    assert!(!buf[..n].starts_with(b"HTTP/"), "no plaintext response is ever produced");

    // Oversize bodies are refused before reaching any logic.
    let mut c = connect(s.addr, s.client_cfg.clone()).await.unwrap();
    let token = login(&s, &mut c).await;
    let r = c.call("POST", "/v1/guilds", Some(&token), vec![0; 200 * 1024]).await;
    assert_eq!(r.status, 413);
}

//! A pinned HTTPS client for server-to-server calls (a Guild Server fetching account logs).
//!
//! It trusts only the Identity Server's pinned root, and, as for any client, verifies the
//! exporter-bound installation proof against the pinned installation key before it asks for anything.

use cryptiom_core::RwLockExt;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use cryptiom_core::{AccountRef, IssuerId};
use cryptiom_crypto_suite::sign::{Signature, VerifyingKey};
use cryptiom_guild_service::LogSource;
use cryptiom_server_pki::installation_exporter;
use cryptiom_server_trust::verify_proof;
use cryptiom_wire::{Limits, Value, cbor};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Debug)]
pub struct ClientError(pub String);

/// One pinned peer.
#[derive(Clone)]
pub struct PinnedPeer {
    pub addr: SocketAddr,
    pub server_name: ServerName<'static>,
    pub tls: Arc<ClientConfig>,
    pub installation_key: VerifyingKey,
}

impl PinnedPeer {
    /// `GET path`, after verifying the installation proof on a fresh connection.
    pub async fn get(&self, path: &str) -> Result<(u16, Vec<u8>), ClientError> {
        self.request("GET", path, Bytes::new()).await
    }

    /// `POST path` with a CBOR body, after verifying the installation proof on a fresh connection.
    pub async fn post(&self, path: &str, body: Vec<u8>) -> Result<(u16, Vec<u8>), ClientError> {
        self.request("POST", path, Bytes::from(body)).await
    }

    async fn request(&self, method: &'static str, path: &str, payload: Bytes) -> Result<(u16, Vec<u8>), ClientError> {
        let e = |m: &str, x: &dyn std::fmt::Display| ClientError(format!("{m}: {x}"));
        let tcp = TcpStream::connect(self.addr).await.map_err(|x| e("connect", &x))?;
        let tls = TlsConnector::from(self.tls.clone()).connect(self.server_name.clone(), tcp).await.map_err(|x| e("TLS", &x))?;
        let exporter = installation_exporter(tls.get_ref().1).map_err(|x| e("exporter", &x))?;
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await.map_err(|x| e("h2", &x))?;
        tokio::spawn(conn);
        let call = |m: &str, p: &str, b: Bytes| hyper::Request::builder().method(m).uri(format!("https://{}{p}", self.addr)).header("content-type", "application/cbor").body(Full::new(b)).map_err(|x| ClientError(format!("building the {m} request for {p}: {x}")));

        // Verify the server is the pinned installation before anything else.
        let hello = sender.send_request(call("GET", "/v1/hello", Bytes::new())?).await.map_err(|x| e("hello", &x))?;
        let body = hello.into_body().collect().await.map_err(|x| e("hello body", &x))?.to_bytes();
        let v = cbor::decode(&body, Limits::new(4096)).map_err(|x| e("hello decode", &x))?;
        let proof = v.get(1).and_then(Value::as_bytes).and_then(|b| <[u8; 64]>::try_from(b).ok()).ok_or_else(|| ClientError("hello has no proof".into()))?;
        verify_proof(&self.installation_key, &exporter, &Signature::from_bytes(proof)).map_err(|_| ClientError("installation proof does not verify against the pinned key".into()))?;

        let res = sender.send_request(call(method, path, payload)?).await.map_err(|x| e("request", &x))?;
        let status = res.status().as_u16();
        Ok((status, res.into_body().collect().await.map_err(|x| e("body", &x))?.to_bytes().to_vec()))
    }
}

/// Fetches account logs from the Identity Server that owns each realm, over pinned TLS. Realms come from
/// configuration, and (when the guild's policy allows any realm) from [`HttpLogSource::introduce`].
pub struct HttpLogSource {
    peers: std::sync::RwLock<std::collections::HashMap<IssuerId, PinnedPeer>>,
    /// How each introduced realm was reached, so it can be told to members.
    enrollments: std::sync::RwLock<std::collections::HashMap<IssuerId, cryptiom_pinned_tls::enroll::Enrollment>>,
    runtime: tokio::runtime::Handle,
    /// Whether to connect to private, loopback and link-local addresses (a LAN or a test); off by default so a
    /// stranger cannot make this server probe its own network.
    allow_private: bool,
    in_flight: std::sync::atomic::AtomicUsize,
}

impl HttpLogSource {
    /// Sends parcels to the realm that owns the people they are for, over its pinned connection, without waiting: it never delays the
    /// message that caused them, and one that does not arrive is lost (the person finds out the next time they open the guild). A realm this
    /// server has not learned cannot be reached and its parcels are dropped.
    pub fn deliver_pings(&self, issuer: &IssuerId, parcels: Vec<cryptiom_pings::Parcel>) {
        let Some(peer) = self.peers.read_or_recover().get(issuer).cloned() else { return };
        for chunk in parcels.chunks(cryptiom_pings::MAX_PARCELS) {
            let body = cbor::to_bytes(&cryptiom_pings::parcels_to_value(chunk));
            let peer = peer.clone();
            self.runtime.spawn(async move {
                match tokio::time::timeout(std::time::Duration::from_secs(10), peer.post("/v1/pings", body)).await {
                    Ok(Ok((status, _))) if status < 300 => {}
                    Ok(Ok((status, _))) => tracing::debug!(status, "a realm refused pings"),
                    Ok(Err(e)) => tracing::debug!(error = %e.0, "could not reach a realm to deliver pings"),
                    Err(_) => tracing::debug!("a realm did not answer in time to take pings"),
                }
            });
        }
    }
}

impl cryptiom_guild_service::PingSink for HttpLogSource {
    fn deliver(&self, deliveries: Vec<cryptiom_guild_service::Delivery>) {
        let mut by_realm: std::collections::HashMap<IssuerId, Vec<cryptiom_pings::Parcel>> = std::collections::HashMap::new();
        for d in deliveries {
            by_realm.entry(d.account.issuer).or_default().push(cryptiom_pings::Parcel { subject: d.account.subject, token: d.token, ping: d.ping });
        }
        for (issuer, parcels) in by_realm {
            self.deliver_pings(&issuer, parcels);
        }
    }
}

/// The most introductions handled at once. There is no limit on how many realms a server learns.
const MAX_INTRODUCTIONS_AT_ONCE: usize = 4;

impl HttpLogSource {
    pub fn new(peers: std::collections::HashMap<IssuerId, PinnedPeer>, runtime: tokio::runtime::Handle) -> Self {
        Self { peers: std::sync::RwLock::new(peers), enrollments: Default::default(), runtime, allow_private: false, in_flight: Default::default() }
    }

    /// Allows introductions of realms on private networks.
    pub fn allow_private_addresses(mut self, allow: bool) -> Self {
        self.allow_private = allow;
        self
    }

    /// How an introduced realm can be reached.
    pub fn enrollment(&self, issuer: &IssuerId) -> Option<cryptiom_pinned_tls::enroll::Enrollment> {
        self.enrollments.read_or_recover().get(issuer).cloned()
    }

    /// A person's client presents its home realm so this server can fetch the person's key log from it. The realm
    /// is checked before it is kept: the address must be public (unless allowed), the realm must answer with the
    /// pinned installation key, its id must be the hash of the address it names itself by, and `accept` (the guild's policy: not denied)
    /// must take it. Called from a blocking thread.
    pub fn introduce(&self, link: &str, accept: impl FnOnce(&str, &VerifyingKey) -> bool) -> Result<IssuerId, String> {
        use std::sync::atomic::Ordering;
        if self.in_flight.fetch_add(1, Ordering::SeqCst) >= MAX_INTRODUCTIONS_AT_ONCE {
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            return Err("too many introductions at once".into());
        }
        let result = self.introduce_inner(link, accept);
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        result
    }

    fn introduce_inner(&self, link: &str, accept: impl FnOnce(&str, &VerifyingKey) -> bool) -> Result<IssuerId, String> {
        let enrollment = cryptiom_pinned_tls::enroll::Enrollment::parse(link).map_err(|e| e.to_string())?;
        let installation_key = VerifyingKey::from_bytes(&enrollment.installation_key).map_err(|_| "that installation key is not valid")?;
        let tls = if enrollment.root_der.is_empty() {
            cryptiom_server_pki::public_client_config().map_err(|_| "this system has no usable public TLS roots")?
        } else {
            cryptiom_server_pki::client_config(&rustls::pki_types::CertificateDer::from(enrollment.root_der.clone())).map_err(|_| "that certificate is not valid")?
        };
        // A realm may list several addresses (local and public); use the first allowed one that answers.
        let mut refusal = "that address is not a public one".to_owned();
        let mut found = None;
        for address in enrollment.addresses() {
            let Some(addr) = std::net::ToSocketAddrs::to_socket_addrs(&address).ok().and_then(|mut r| r.find(|a| self.allow_private || is_public(a.ip()))) else { continue };
            let host = address.rsplit_once(':').map_or(address, |(h, _)| h).trim_matches(['[', ']']).to_owned();
            let Ok(server_name) = ServerName::try_from(host) else { continue };
            let peer = PinnedPeer { addr, server_name, tls: tls.clone(), installation_key };
            match self.runtime.block_on(peer.get("/v1/hello")) {
                Ok(reply) => {
                    found = Some((peer, reply));
                    break;
                }
                Err(e) => refusal = format!("could not reach that realm: {}", e.0),
            }
        }
        let (peer, (status, body)) = found.ok_or(refusal)?;
        if status != 200 {
            return Err("that server is not a realm".into());
        }
        let v = cbor::decode(&body, Limits::new(4096)).map_err(|e| format!("that server's hello is malformed: {e}"))?;
        let claimed = v.get(3).and_then(Value::as_bytes).and_then(|b| <[u8; 16]>::try_from(b).ok()).map(IssuerId::from_bytes).ok_or("that server did not name a realm")?;
        let address = v.get(5).and_then(Value::as_text).ok_or("that realm did not give its address")?.to_owned();
        let issuer = IssuerId::from_address(&address).map_err(|e| format!("that realm's address {address:?} is not valid: {e}"))?;
        if issuer != claimed {
            return Err("that realm's id does not match its address".into());
        }
        let key = v.get(4).and_then(Value::as_bytes).and_then(|b| <[u8; 32]>::try_from(b).ok()).and_then(|b| VerifyingKey::from_bytes(&b).ok()).ok_or("that server did not give a realm key")?;
        if !accept(&address, &key) {
            return Err("this server does not accept that realm".into());
        }
        let mut peers = self.peers.write_or_recover();
        peers.insert(issuer, peer);
        self.enrollments.write_or_recover().insert(issuer, enrollment);
        Ok(issuer)
    }
}

/// Not a loopback, private, link-local, shared (carrier-grade NAT), multicast or unspecified address.
fn is_public(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified() || v.is_broadcast() || v.is_multicast() || v.is_documentation() || (o[0] == 100 && (o[1] & 0xc0) == 64) || o[0] == 0)
        }
        IpAddr::V6(v) => {
            if let Some(m) = v.to_ipv4_mapped() {
                return is_public(IpAddr::V4(m));
            }
            let s = v.segments();
            !(v.is_loopback() || v.is_unspecified() || v.is_multicast() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80)
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl LogSource for HttpLogSource {
    /// Called from a blocking thread (the gateway wraps directory refreshes in `spawn_blocking`).
    fn fetch(&self, account: &AccountRef) -> Option<(Vec<u8>, Vec<Vec<u8>>, bool)> {
        let peer = self.peers.read_or_recover().get(&account.issuer)?.clone();
        let path = format!("/v1/accounts/{}/{}/log", hex(account.issuer.as_bytes()), hex(account.subject.as_bytes()));
        let (status, body) = self.runtime.block_on(peer.get(&path)).ok()?;
        if status != 200 {
            return None;
        }
        let v = cbor::decode(&body, Limits::new(8 * 1024 * 1024)).ok()?;
        let binding = v.get(0)?.as_bytes()?.to_vec();
        let Value::Array(events) = v.get(1)? else { return None };
        let cryptiom_wire::Value::Bool(active) = v.get(2)? else { return None };
        Some((binding, events.iter().map(|e| e.as_bytes().map(<[u8]>::to_vec)).collect::<Option<Vec<_>>>()?, *active))
    }
}

/// Realm -> pinned peer, for relaying direct messages and for checking relayed frames.
pub struct HttpFederation {
    peers: std::collections::HashMap<IssuerId, PinnedPeer>,
    runtime: tokio::runtime::Handle,
}

impl HttpFederation {
    pub fn new(peers: std::collections::HashMap<IssuerId, PinnedPeer>, runtime: tokio::runtime::Handle) -> Self {
        Self { peers, runtime }
    }
}

impl cryptiom_identity_service::dm::PeerDirectory for HttpFederation {
    fn installation_key(&self, realm: &IssuerId) -> Option<VerifyingKey> {
        self.peers.get(realm).map(|p| p.installation_key)
    }
}

impl cryptiom_identity_service::dm::Federator for HttpFederation {
    fn knows(&self, realm: &IssuerId) -> bool {
        self.peers.contains_key(realm)
    }

    /// Called from a blocking thread. A peer that is down, slow or overloaded is retried; a clear refusal is final.
    fn relay(&self, realm: &IssuerId, frame: &[u8]) -> cryptiom_identity_service::dm::RelayResult {
        use cryptiom_identity_service::dm::RelayResult;
        let Some(peer) = self.peers.get(realm).cloned() else { return RelayResult::Rejected("unknown realm".into()) };
        let call = peer.post("/v1/federation/dm", frame.to_vec());
        match self.runtime.block_on(async { tokio::time::timeout(std::time::Duration::from_secs(15), call).await }) {
            Err(_) => RelayResult::Retry("timed out".into()),
            Ok(Err(e)) => RelayResult::Retry(e.0),
            Ok(Ok((200, _))) => RelayResult::Delivered,
            Ok(Ok((s, _))) if s == 429 || s >= 500 => RelayResult::Retry(format!("peer answered {s}")),
            Ok(Ok((s, _))) => RelayResult::Rejected(format!("peer answered {s}")),
        }
    }
}

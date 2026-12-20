use cryptiom_core::MutexExt;
use std::collections::HashMap;
use cryptiom_eventing::Event;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use cryptiom_core::{AccountRef, ChannelId, ErrorCode, GuildId, InstallationId, ProtocolError, UtcMicros};
use cryptiom_crypto_suite::random;
use cryptiom_crypto_suite::sign::Signature;
use cryptiom_guild_service::{GuildService, LogSource, Session};
use cryptiom_server_trust::InstallationKey;
use cryptiom_sessions::{AccessAssertion, SessionManager, Token, verify_guild_login};
use cryptiom_storage::GuildBackend;
use cryptiom_wire::{Limits, Obj, Reader, Value, cbor, error::encode_error};
use serde::Deserialize;

mod transfer;

pub use cryptiom_constants::backend::gateway::api::MAX_BODY;

/// What the accept loop learns about one TLS connection and hands to every request on it.
#[derive(Clone, Debug)]
pub struct ConnInfo {
    pub id: u64,
    /// Installation Key signature over this connection's TLS exporter value.
    pub proof: [u8; 64],
    /// Keyed HMAC of the peer's IP prefix. The address itself is never kept (RFC 0001 section 14.3).
    pub ip_prefix_key: [u8; 16],
}

pub struct GatewayState<S> {
    pub guild: Arc<GuildService<S>>,
    pub installation: InstallationKey,
    sessions: Mutex<SessionManager>,
    /// One nonce per connection, consumed by the login that uses it.
    nonces: Mutex<HashMap<u64, [u8; 32]>>,
    /// Where to re-fetch an account's key log and status for authenticated sessions.
    log_source: Option<Arc<dyn LogSource>>,
    /// Where realms are learned at run time, under a policy that accepts any realm not denied.
    introductions: Option<Arc<crate::http_client::HttpLogSource>>,
    policy: Arc<Vec<u8>>,
    /// Source of bus events for the WebSocket gateway's dispatches.
    pub(crate) events: Option<Arc<dyn Fn() -> tokio::sync::broadcast::Receiver<Event> + Send + Sync>>,
    pub(crate) ws_sessions: crate::ws::Registry,
}

impl<S> GatewayState<S> {
    pub fn new(guild: Arc<GuildService<S>>, installation: InstallationKey) -> Self {
        Self { guild, installation, sessions: Mutex::new(SessionManager::default()), nonces: Mutex::new(HashMap::new()), log_source: None, introductions: None, policy: Arc::new(default_policy()), events: None, ws_sessions: Default::default() }
    }

    /// Lets clients introduce their realm (`POST /v1/realms/introduce`) so people from realms nobody configured can log in.
    pub fn with_introductions(mut self, source: Arc<crate::http_client::HttpLogSource>) -> Self {
        self.introductions = Some(source);
        self
    }

    /// The `/v1/policy` document (retention, logging, limits, realm policy). Clients show it before a
    /// user joins and alert when it changes (RFC 0001 section 14.4).
    pub fn with_policy(mut self, policy: Vec<u8>) -> Self {
        self.policy = Arc::new(policy);
        self
    }

    /// Wires the event bus into the WebSocket gateway.
    pub fn with_events(mut self, subscribe: Arc<dyn Fn() -> tokio::sync::broadcast::Receiver<Event> + Send + Sync>) -> Self {
        self.events = Some(subscribe);
        self
    }

    pub fn with_log_source(mut self, source: Arc<dyn LogSource>) -> Self {
        self.log_source = Some(source);
        self
    }

    pub fn forget_connection(&self, id: u64) {
        self.nonces.lock_or_recover().remove(&id);
    }
}

pub struct ApiError(ProtocolError);

impl From<ProtocolError> for ApiError {
    fn from(e: ProtocolError) -> Self {
        Self(e)
    }
}

pub(crate) fn perr(code: ErrorCode, msg: &str) -> ApiError {
    ApiError(ProtocolError { message: Some(msg.to_owned()), ..ProtocolError::new(code) })
}

pub(crate) fn cbor_response(status: StatusCode, body: Vec<u8>) -> Response {
    let mut r = (status, body).into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/cbor"));
    r
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let e = self.0;
        let status = match e.code {
            ErrorCode::Unauthenticated | ErrorCode::InvalidSession => StatusCode::UNAUTHORIZED,
            ErrorCode::Forbidden | ErrorCode::InvalidSignature | ErrorCode::NotAMember | ErrorCode::Banned | ErrorCode::MissingPermission => StatusCode::FORBIDDEN,
            ErrorCode::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            ErrorCode::NotFound => StatusCode::NOT_FOUND,
            ErrorCode::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::StateConflict | ErrorCode::DuplicateIdConflict | ErrorCode::StaleEpoch => StatusCode::CONFLICT,
            ErrorCode::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            _ => StatusCode::BAD_REQUEST,
        };
        let mut r = cbor_response(status, encode_error(&e));
        if let Some(ms) = e.retry_after_ms
            && let Ok(v) = HeaderValue::from_str(&ms.div_ceil(1000).max(1).to_string())
        {
            r.headers_mut().insert(header::RETRY_AFTER, v);
        }
        r
    }
}

type Api<T> = Result<T, ApiError>;

/// A request the server could not read. `why` is the reason (a decoder's error, or a note on what was expected), so
/// whoever sent it can see what to fix.
fn badreq<E: std::fmt::Display>(why: E) -> ApiError {
    perr(ErrorCode::BadRequest, &format!("malformed request: {why}"))
}

/// The same for a request that decoded but had the wrong shape.
fn badshape(expected: &str) -> ApiError {
    perr(ErrorCode::BadRequest, &format!("malformed request: expected {expected}"))
}

pub(crate) fn id16(s: &str) -> Api<[u8; 16]> {
    cryptiom_core::hex::decode_array(s).ok_or_else(|| perr(ErrorCode::NotFound, "malformed id (expected 32 hex characters)"))
}

pub(crate) fn hex(b: &[u8]) -> String {
    cryptiom_core::hex::encode(b)
}

fn bearer(headers: &HeaderMap) -> Api<Token> {
    let v = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).ok_or_else(|| perr(ErrorCode::Unauthenticated, "missing bearer token"))?;
    id32(v).map(Token)
}

pub(crate) fn id32(s: &str) -> Api<[u8; 32]> {
    cryptiom_core::hex::decode_array(s).ok_or_else(|| perr(ErrorCode::Unauthenticated, "malformed token (expected 64 hex characters)"))
}

/// Runs blocking work (storage, crypto) off the async threads. If the worker itself fails (it was cancelled by a
/// shutdown, or a dependency panicked), the caller gets an error naming that, not a stopped server.
pub(crate) async fn blocking<T: Send + 'static, E: Into<ApiError> + Send + 'static>(f: impl FnOnce() -> Result<T, E> + Send + 'static) -> Result<T, ApiError> {
    match tokio::task::spawn_blocking(f).await {
        Ok(result) => result.map_err(Into::into),
        Err(join) => {
            tracing::error!(error = %join, "a blocking worker did not finish");
            Err(perr(ErrorCode::StateConflict, &format!("the server could not finish this request because its worker stopped ({join}); try again, and if it keeps happening the operator should read the server log")))
        }
    }
}

type St<S> = State<Arc<GatewayState<S>>>;

impl<S: GuildBackend + 'static> GatewayState<S> {
    pub(crate) async fn session_for_token(&self, token: &Token) -> Option<Session> {
        let info = self.sessions.lock_or_recover().authenticate(token, self.guild.directory().now()).ok()?;
        let session = Session { account: info.account, device: info.device };
        self.refresh_account_status(session.account).await.ok()?;
        Some(session)
    }

    pub(crate) async fn refresh_account_status(&self, account: AccountRef) -> Api<()> {
        if let Some(source) = self.log_source.clone() {
            let guild = self.guild.clone();
            blocking(move || guild.directory().refresh_if_stale(&*source, &account).map_err(|e| perr(ErrorCode::Unavailable, &format!("could not check your account with your realm just now: {e}")))).await?;
        }
        if self.guild.directory().is_suspended(&account) {
            return Err(perr(ErrorCode::Unauthenticated, "the account is suspended or deleted"));
        }
        Ok(())
    }

    async fn session(&self, headers: &HeaderMap) -> Api<Session> {
        let token = bearer(headers)?;
        let info = self.sessions.lock_or_recover().authenticate(&token, self.guild.directory().now()).map_err(|_| perr(ErrorCode::InvalidSession, "invalid or expired session"))?;
        let session = Session { account: info.account, device: info.device };
        self.refresh_account_status(session.account).await?;
        Ok(session)
    }
}

// ---- handlers ------------------------------------------------------------------------------

/// A conservative default policy document: what this installation does and does not do with data.
pub fn default_policy() -> Vec<u8> {
    policy_document(&PolicyInfo::default())
}

/// How an Identity Server accepts new accounts, advertised so a client can follow it without being told.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrationInfo {
    /// `invite-only`, `approval` or `open`.
    pub mode: &'static str,
    /// Proof-of-work difficulty in leading zero bits (0 when none is asked for).
    pub pow_bits: u32,
    pub pow_memory_kib: u32,
    pub pow_iterations: u32,
    pub pow_parallelism: u32,
}

pub struct PolicyInfo {
    /// Message retention in days; `None` means until deleted.
    pub retention_days: Option<u32>,
    pub log_ip_prefixes: bool,
    /// "allowlist" or "open".
    pub realm_policy: &'static str,
    pub sign_only_content_scanned: bool,
    pub moderation_key_holders: Vec<String>,
    /// Set by Identity Servers.
    pub registration: Option<RegistrationInfo>,
}

impl Default for PolicyInfo {
    fn default() -> Self {
        Self { retention_days: None, log_ip_prefixes: false, realm_policy: "allowlist", sign_only_content_scanned: false, moderation_key_holders: vec![], registration: None }
    }
}

/// `/v1/policy` (RFC 0001 section 14.4): retention, logging, rate limits, realm policy, scanning, and who holds moderation keys.
pub fn policy_document(p: &PolicyInfo) -> Vec<u8> {
    use cryptiom_rate_limit::{Operation, rules};
    let limits = [(Operation::EncryptedMessage, "encrypted_message"), (Operation::SignOnlyMessage, "sign_only_message"), (Operation::Reaction, "reaction"), (Operation::Edit, "edit")]
        .iter()
        .filter_map(|(op, name)| {
            let first = rules(*op).into_iter().next()?;
            Some(Value::Map(vec![
                (Value::Text("operation".into()), Value::Text((*name).into())),
                (Value::Text("count".into()), Value::Uint(first.default.count as u64)),
                (Value::Text("per_secs".into()), Value::Uint(first.default.per_secs as u64)),
                (Value::Text("burst".into()), Value::Uint(first.default.burst as u64)),
            ]))
        })
        .collect();
    let v = Obj::new()
        .put(0, Value::Array(vec![Value::Uint(1)]))
        .put_opt(1, p.retention_days)
        .put(2, p.log_ip_prefixes)
        .put(3, Value::Array(limits))
        .put(4, p.realm_policy)
        .put(5, p.sign_only_content_scanned)
        .put(6, Value::Array(p.moderation_key_holders.iter().map(|h| Value::Text(h.clone())).collect()))
        .put(7, false) // email or SMS of any kind: never
        .put_opt(8, p.registration.as_ref().map(|r| Obj::new().put(0, r.mode).put(1, r.pow_bits).put(2, r.pow_memory_kib).put(3, r.pow_iterations).put(4, r.pow_parallelism).build()))
        .build();
    cbor::to_bytes(&v)
}

async fn policy<S: GuildBackend + 'static>(State(st): St<S>) -> Response {
    cbor_response(StatusCode::OK, (*st.policy).clone())
}

async fn hello<S: GuildBackend + 'static>(State(st): St<S>, Extension(conn): Extension<ConnInfo>) -> Api<Response> {
    let nonce: [u8; 32] = random::array().map_err(|_| perr(ErrorCode::Forbidden, "no randomness"))?;
    st.nonces.lock_or_recover().insert(conn.id, nonce);
    let body = Obj::new()
        .put(0, st.installation.installation_id().as_bytes())
        .put(1, conn.proof.as_slice())
        .put_int(2, st.guild.directory().now().as_unix_micros())
        .put(3, nonce)
        .put(4, Value::Array(vec![Value::Uint(1)]))
        // The installation's public key itself (the id above is a hash of it), for a client that holds only an invite code: it checks the key against the invite, then the proof against the key.
        .put(5, st.installation.public().to_bytes())
        .build();
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&body)))
}

async fn login<S: GuildBackend + 'static>(State(st): St<S>, Extension(conn): Extension<ConnInfo>, body: Bytes) -> Api<Response> {
    // The nonce is single-use and tied to this connection.
    let nonce = st.nonces.lock_or_recover().remove(&conn.id).ok_or_else(|| perr(ErrorCode::Unauthenticated, "no nonce for this connection: call /v1/hello first"))?;
    let v = cbor::decode(&body, Limits::new(MAX_BODY)).map_err(|e| perr(ErrorCode::Forbidden, &format!("malformed login: {e}")))?;
    let r = Reader::new(&v, &[0, 1]).map_err(|e| perr(ErrorCode::Forbidden, &format!("malformed login: {e}")))?;
    let bad = |_| perr(ErrorCode::Forbidden, "malformed login");
    let assertion = AccessAssertion::decode(r.bytes(0).map_err(bad)?).map_err(|e| perr(ErrorCode::Forbidden, &format!("malformed assertion: {e}")))?;
    let sig = Signature::from_bytes(r.bytes_n(1).map_err(bad)?);

    let dir = st.guild.directory();
    let realm_key = dir.realm_key(&assertion.account.issuer).ok_or_else(|| perr(ErrorCode::Forbidden, "realm is not trusted by this installation"))?;
    // Refresh only after the realm is trusted: a first login must be allowed to reach the introduction flow,
    // which establishes the pinned log source before this authenticated refresh can succeed.
    if let Some(src) = st.log_source.clone() {
        let guild = st.guild.clone();
        let account = assertion.account;
        blocking(move || guild.directory().refresh(&*src, &account).map_err(|e| perr(ErrorCode::Unavailable, &format!("could not check your account with your realm just now: {e}")))).await?;
    }
    let now = dir.now();
    assertion.verify(&realm_key, &nonce, now).map_err(|e| perr(ErrorCode::Unauthenticated, &e.to_string()))?;
    let device_key = dir.active_key(&assertion.account, &assertion.device).ok_or_else(|| perr(ErrorCode::Unauthenticated, "unknown, expired, or revoked device"))?;
    let installation: InstallationId = st.installation.installation_id();
    verify_guild_login(&device_key, &nonce, &installation, &assertion, &sig).map_err(|_| perr(ErrorCode::Unauthenticated, "bad guild-login signature"))?;
    let (_, tokens) = st.sessions.lock_or_recover().issue(assertion.account, device_key, assertion.assurance, now).map_err(|_| perr(ErrorCode::Forbidden, "could not start a session"))?;
    let out = Obj::new().put(0, tokens.access.0).put_int(1, tokens.access_expires_at.as_unix_micros()).build();
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&out)))
}

/// "My account's key log changed": the caller (a signed-in device) asks this server to fetch its own account's log again
/// now, so a revoked computer stops being accepted here at once instead of at its next login. Costs one fetch from the
/// realm, and only for the caller's own account.
async fn refresh_account<S: GuildBackend + 'static>(State(st): St<S>, headers: HeaderMap) -> Api<Response> {
    let session = st.session(&headers).await?;
    let Some(src) = st.log_source.clone() else { return Ok(StatusCode::NO_CONTENT.into_response()) };
    let guild = st.guild.clone();
    blocking(move || guild.directory().refresh(&*src, &session.account).map_err(|e| perr(ErrorCode::Unavailable, &format!("could not refresh your account's key log from your realm: {e}")))).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn create_guild<S: GuildBackend + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let session = st.session(&headers).await?;
    let guild = st.guild.clone();
    let scope = blocking(move || guild.create_guild(&session, &body)).await?;
    Ok(cbor_response(StatusCode::CREATED, cbor::to_bytes(&Obj::new().put(0, scope.guild_id().as_bytes()).build())))
}

async fn submit_event<S: GuildBackend + 'static>(State(st): St<S>, Path(gid): Path<String>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let guild = st.guild.clone();
    let head = blocking(move || guild.submit_guild_event(&session, &gid, &body)).await?;
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Obj::new().put(0, head.seq).put(1, head.hash).build())))
}

async fn submit_message<S: GuildBackend + 'static>(State(st): St<S>, Path(gid): Path<String>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let guild = st.guild.clone();
    let receipt = blocking(move || guild.submit_message(&session, &gid, &body)).await?;
    Ok(cbor_response(StatusCode::CREATED, receipt.encode()))
}

#[derive(Deserialize)]
struct Page {
    after: Option<u64>,
    /// History read backwards: the page before this position, newest first (0: the newest page).
    before: Option<u64>,
    limit: Option<usize>,
}

async fn list_messages<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, Query(p): Query<Page>, headers: HeaderMap) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let guild = st.guild.clone();
    let msgs = blocking(move || match p.before {
        Some(before) => guild.messages_before(&session, &gid, &cid, before, p.limit.unwrap_or(30)),
        None => guild.messages(&session, &gid, &cid, p.after.unwrap_or(0), p.limit.unwrap_or(100)),
    })
    .await?;
    let items = msgs
        .into_iter()
        .map(|m| Obj::new().put(0, m.channel_seq).put_opt(1, m.envelope).put(2, m.receipt.to_value()).put(3, m.pinned).build())
        .collect();
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Array(items))))
}

/// The messages of a channel that expired after the `after`th expiry: `[{0: n, 1: message id}, ...]`, oldest first.
async fn expired_messages<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, Query(p): Query<Page>, headers: HeaderMap) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let guild = st.guild.clone();
    let gone = blocking(move || guild.expired_messages(&session, &gid, &cid, p.after.unwrap_or(0), p.limit.unwrap_or(200))).await?;
    let items = gone.into_iter().map(|(n, id)| Obj::new().put(0, n).put(1, id.as_bytes().as_slice()).build()).collect();
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Array(items))))
}

async fn guild_log<S: GuildBackend + 'static>(State(st): St<S>, Path(gid): Path<String>, Query(p): Query<Page>, headers: HeaderMap) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let guild = st.guild.clone();
    let events = blocking(move || guild.guild_log(&session, &gid, p.after, p.limit.unwrap_or(500))).await?;
    let items = events.into_iter().map(|e| Value::Bytes(e.encode())).collect();
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Array(items))))
}

/// The pieces of an upload as they arrive, read by the thread that writes the file to disk.
struct ChannelReader {
    rx: tokio::sync::mpsc::Receiver<Bytes>,
    current: Bytes,
}

impl std::io::Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.current.is_empty() {
            match self.rx.blocking_recv() {
                Some(next) => self.current = next,
                None => return Ok(0),
            }
        }
        let n = self.current.len().min(buf.len());
        let piece = self.current.split_to(n);
        if let Some(dst) = buf.get_mut(..n) {
            dst.copy_from_slice(&piece);
        }
        Ok(n)
    }
}

/// An upload is a stream: checked first by the length it declares, then written to disk as it arrives (the server never holds a whole file
/// in memory) and kept only if it is that long and hashes to its id.
async fn upload<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid, aid)): Path<(String, String, String)>, headers: HeaderMap, body: axum::body::Body) -> Api<Response> {
    use futures_util::StreamExt;
    let (session, gid, cid, aid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?), id32(&aid).map_err(|_| perr(ErrorCode::NotFound, "malformed id"))?);
    let len: u64 = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok()).ok_or_else(|| perr(ErrorCode::Forbidden, "an upload has to say how long it is"))?;
    let guild = st.guild.clone();
    let slot = blocking({
        let guild = guild.clone();
        move || guild.begin_upload(&session, &gid, &cid, aid, len)
    })
    .await?;
    let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(8);
    let writer = blocking(move || guild.finish_upload(slot, &mut ChannelReader { rx, current: Bytes::new() }));
    let feed = async move {
        let mut stream = body.into_data_stream();
        let mut seen = 0u64;
        while let Some(Ok(piece)) = stream.next().await {
            seen += piece.len() as u64;
            // More than declared: stop feeding; the writer then sees a file that is not the declared length and refuses it.
            if seen > len || tx.send(piece).await.is_err() {
                break;
            }
        }
    };
    let (stored, ()) = tokio::join!(writer, feed);
    stored?;
    Ok(cbor_response(StatusCode::CREATED, cbor::to_bytes(&Value::Map(vec![]))))
}

async fn bind<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, aid)): Path<(String, String)>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (session, gid, aid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), id32(&aid).map_err(|_| perr(ErrorCode::NotFound, "malformed id"))?);
    let v = cbor::decode(&body, Limits::new(256)).map_err(badreq)?;
    let mid = cryptiom_core::MessageId::from_bytes(Reader::new(&v, &[0]).and_then(|r| r.bytes_n(0)).map_err(|_| perr(ErrorCode::Forbidden, "malformed request"))?);
    let guild = st.guild.clone();
    blocking(move || guild.bind_attachment(&session, &gid, &aid, &mid)).await?;
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Map(vec![]))))
}

async fn download<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, aid)): Path<(String, String)>, headers: HeaderMap) -> Api<Response> {
    let (session, gid, aid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), id32(&aid).map_err(|_| perr(ErrorCode::NotFound, "malformed id"))?);
    let guild = st.guild.clone();
    let opened = blocking({
        let (guild, session) = (guild.clone(), session);
        move || guild.open_attachment(&session, &gid, &aid)
    })
    .await?;
    let mut r = match opened {
        // A file on disk is sent as it is read, never held whole.
        Some((len, file)) => {
            let body = axum::body::Body::from_stream(tokio_util::io::ReaderStream::with_capacity(tokio::fs::File::from_std(file), 64 * 1024));
            let mut r = Response::new(body);
            r.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from(len));
            r
        }
        // A small one kept in the database (emoji and sounds are, and so were files from before this).
        None => (StatusCode::OK, blocking(move || guild.download_attachment(&session, &gid, &aid)).await?).into_response(),
    };
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    Ok(r)
}

async fn submit_report<S: GuildBackend + 'static>(State(st): St<S>, Path(gid): Path<String>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let v = cbor::decode(&body, Limits::new(MAX_REPORT_BODY)).map_err(badreq)?;
    let r = Reader::new(&v, &[0, 1, 2, 3, 4]).map_err(badreq)?;
    let (dest, enc, ct) = (u8::try_from(r.u64(0).map_err(badreq)?).map_err(|_| perr(ErrorCode::Forbidden, "bad destination"))?, r.bytes_n::<32>(1).map_err(badreq)?, r.bytes(2).map_err(badreq)?.to_vec());
    // Which message it is about (its channel and id), when the reporter says: the report itself is sealed, so this is the only way the server can start the message's expiry timer over.
    let about = match (r.opt_bytes_n::<16>(3).map_err(badreq)?, r.opt_bytes_n::<16>(4).map_err(badreq)?) {
        (Some(channel), Some(message)) => Some((ChannelId::from_bytes(channel), message)),
        _ => None,
    };
    let guild = st.guild.clone();
    let id = blocking(move || guild.submit_report(&session, &gid, dest, enc, ct, about)).await?;
    Ok(cbor_response(StatusCode::CREATED, cbor::to_bytes(&Obj::new().put(0, id).build())))
}

async fn list_reports<S: GuildBackend + 'static>(State(st): St<S>, Path(gid): Path<String>, headers: HeaderMap) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let guild = st.guild.clone();
    let reports = blocking(move || guild.list_reports(&session, &gid, 100)).await?;
    let items = reports.into_iter().map(|r| Obj::new().put(0, r.id).put(1, r.reporter.issuer.as_bytes()).put(2, r.reporter.subject.as_bytes()).put(3, r.enc).put(4, r.ciphertext).put_int(5, r.created_at.as_unix_micros()).build()).collect();
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Array(items))))
}

async fn delete_report<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, rid)): Path<(String, String)>, headers: HeaderMap) -> Api<Response> {
    let (session, gid, rid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), id16(&rid)?);
    let guild = st.guild.clone();
    let deleted = blocking(move || guild.delete_report(&session, &gid, &rid)).await?;
    Ok(cbor_response(if deleted { StatusCode::OK } else { StatusCode::NOT_FOUND }, cbor::to_bytes(&Value::Map(vec![]))))
}

fn participants_body(ps: Vec<cryptiom_guild_service::Participant>) -> Response {
    let items = ps.into_iter().map(|p| Obj::new().put(0, p.account.issuer.as_bytes()).put(1, p.account.subject.as_bytes()).put_int(2, p.joined_at.as_unix_micros()).put(3, p.muted).put(4, p.deafened).put(5, p.speaker).put(6, p.hand_raised).put(7, p.slot).put(8, p.device.as_bytes()).put(9, p.server_muted).put(10, p.server_deafened).put(11, p.priority).put(12, p.live).put_int(13, p.call_started_micros).put_int(14, p.server_now_micros).put(15, p.camera).build()).collect();
    cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Array(items)))
}

async fn voice_join<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let guild = st.guild.clone();
    Ok(participants_body(blocking(move || guild.voice_join(&session, &gid, &cid, &body)).await?))
}

async fn voice_participants<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, headers: HeaderMap) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let guild = st.guild.clone();
    Ok(participants_body(blocking(move || guild.voice_participants(&session, &gid, &cid)).await?))
}

/// The caller declares their status: a one-element array with 0 online, 1 idle, 2 do not disturb, or an empty body to go offline.
async fn set_presence<S: GuildBackend + 'static>(State(st): St<S>, Path(gid): Path<String>, headers: HeaderMap, body: axum::body::Bytes) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let status = if body.is_empty() {
        None
    } else {
        let v = cbor::decode(&body, cbor::Limits::new(64)).map_err(badreq)?;
        let Value::Array(items) = v else { return Err(badshape("an array [status]")) };
        let code = items.first().and_then(Value::as_u64).and_then(|c| u8::try_from(c).ok()).ok_or_else(|| badshape("a status code 0 to 2 as the first item"))?;
        Some(cryptiom_guild_service::Status::from_code(code).ok_or_else(|| badshape("a status code 0 (online), 1 (idle) or 2 (do not disturb)"))?)
    };
    let guild = st.guild.clone();
    blocking(move || guild.set_presence(&session, &gid, status)).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The caller says whether they are typing in a channel: a one-element array holding true (started, or still typing) or false.
/// The server takes typing as stopped 30 seconds after the last true.
async fn set_typing<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let v = cbor::decode(&body, cbor::Limits::new(64)).map_err(badreq)?;
    let Value::Array(items) = v else { return Err(badshape("an array [typing]")) };
    let Some(Value::Bool(typing)) = items.first() else { return Err(badshape("true or false as the first item")) };
    let typing = *typing;
    let guild = st.guild.clone();
    let changed = blocking(move || if typing { guild.typing_start(&session, &gid, &cid) } else { guild.typing_stop(&session, &gid, &cid) }).await?;
    if changed {
        crate::ws::announce_typing(&st, gid, cid, session.account, typing);
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Who else is typing in the channel right now: `[[issuer, subject], ...]`.
async fn get_typing<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, headers: HeaderMap) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let guild = st.guild.clone();
    let who = blocking(move || guild.typing_in(&session, &gid, &cid)).await?;
    let items = who.into_iter().map(|a| Value::Array(vec![Value::Bytes(a.issuer.as_bytes().to_vec()), Value::Bytes(a.subject.as_bytes().to_vec())])).collect();
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Array(items))))
}

/// The caller asks to be pinged about this guild: `{0: token, 1: level}`, the token being the one their realm made for this guild and level
/// 0 nothing, 1 only what names them, 2 every message. Renewing is the same call.
async fn ping_subscribe<S: GuildBackend + 'static>(State(st): St<S>, Path(gid): Path<String>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let v = cbor::decode(&body, cbor::Limits::new(128)).map_err(badreq)?;
    let r = cryptiom_wire::Reader::new(&v, &[0, 1]).map_err(|_| badshape("{0: token, 1: level}"))?;
    let token = r.bytes_n::<32>(0).map_err(|_| badshape("a 32-byte token"))?;
    let level = r.u64(1).ok().and_then(cryptiom_pings::Level::from_code).ok_or_else(|| badshape("a level 0, 1 or 2"))?;
    let guild = st.guild.clone();
    blocking(move || guild.ping_subscribe(&session, &gid, token, level)).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The caller no longer wants pings about this guild.
async fn ping_unsubscribe<S: GuildBackend + 'static>(State(st): St<S>, Path(gid): Path<String>, headers: HeaderMap) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let guild = st.guild.clone();
    blocking(move || guild.ping_unsubscribe(&session, &gid)).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// What a script POSTs to a webhook URL: plain text in the body, the secret token in the path. No session: the token
/// is the whole credential, and what comes out is shown to readers as unverified.
async fn webhook_post<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, wid, token)): Path<(String, String, String)>, body: Bytes) -> Api<Response> {
    let (gid, wid) = (GuildId::from_bytes(id16(&gid)?), id16(&wid)?);
    let token = id32(&token).map_err(|_| perr(ErrorCode::NotFound, "unknown webhook"))?;
    let text = String::from_utf8(body.to_vec()).map_err(badreq)?;
    let guild = st.guild.clone();
    blocking(move || guild.post_webhook(&gid, &wid, &token, &text)).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Webhook posts in a channel after `after`: `[[seq, webhook_id, text, sent_at], ...]`.
async fn list_webhook_posts<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, Query(p): Query<Page>, headers: HeaderMap) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let guild = st.guild.clone();
    let posts = blocking(move || guild.webhook_posts(&session, &gid, &cid, p.after.unwrap_or(0), p.limit.unwrap_or(100))).await?;
    let items = posts
        .into_iter()
        .map(|w| Obj::new().put(0, w.seq).put(1, w.webhook).put(2, w.text.as_str()).put_int(3, w.created_at.as_unix_micros()).build())
        .collect();
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Array(items))))
}

/// Sealed call keys from one participant to others: `[[device, sealed], ...]`. The server only relays them.
async fn voice_post_keys<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let v = cbor::decode(&body, Limits::new(300 * 1024)).map_err(badreq)?;
    let Value::Array(rows) = v else { return Err(badshape("an array of [device, sealed key] rows")) };
    let items = rows
        .iter()
        .map(|r| {
            let Value::Array(f) = r else { return Err(badshape("each row to be [device, sealed key]")) };
            let device = f.first().and_then(Value::as_bytes).and_then(|b| <[u8; 16]>::try_from(b).ok()).ok_or_else(|| badshape("a 16-byte device id first in each row"))?;
            let blob = f.get(1).and_then(Value::as_bytes).ok_or_else(|| badshape("the sealed key bytes second in each row"))?.to_vec();
            Ok::<_, ApiError>((cryptiom_core::DeviceId::from_bytes(device), blob))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let guild = st.guild.clone();
    blocking(move || guild.voice_post_keys(&session, &gid, &cid, items)).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Sealed call keys addressed to the caller's device after `after`: `[[seq, sealed], ...]`.
async fn voice_keys<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, Query(p): Query<Page>, headers: HeaderMap) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let guild = st.guild.clone();
    let list = blocking(move || guild.voice_keys(&session, &gid, &cid, p.after.unwrap_or(0))).await?;
    let items = list.into_iter().map(|(n, b)| Value::Array(vec![Value::Uint(n), Value::Bytes(b)])).collect();
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Array(items))))
}

/// Who is online in the guild: `[[issuer, subject, status], ...]`.
async fn get_presence<S: GuildBackend + 'static>(State(st): St<S>, Path(gid): Path<String>, headers: HeaderMap) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let guild = st.guild.clone();
    let list = blocking(move || guild.presence(&session, &gid)).await?;
    let items = list.into_iter().map(|(a, s)| Value::Array(vec![Value::Bytes(a.issuer.as_bytes().to_vec()), Value::Bytes(a.subject.as_bytes().to_vec()), Value::Uint(s.code().into())])).collect();
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Array(items))))
}

/// The caller publishes their profile card: `{0: signed card bytes, 1: avatar bytes (optional)}`.
async fn set_profile<S: GuildBackend + 'static>(State(st): St<S>, Path(gid): Path<String>, headers: HeaderMap, body: axum::body::Bytes) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let v = cbor::decode(&body, cbor::Limits::new(cryptiom_guild_service::MAX_AVATAR_BYTES + cryptiom_guild_service::MAX_CARD_BYTES + 256)).map_err(badreq)?;
    let r = Reader::new(&v, &[0, 1]).map_err(badreq)?;
    let (card, avatar) = (r.bytes(0).map_err(badreq)?.to_vec(), r.opt_bytes(1).map_err(badreq)?.map(<[u8]>::to_vec));
    let guild = st.guild.clone();
    blocking(move || guild.set_profile(&session, &gid, card, avatar)).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Every member's card: `[[issuer, subject, card bytes], ...]`.
async fn get_profiles<S: GuildBackend + 'static>(State(st): St<S>, Path(gid): Path<String>, headers: HeaderMap) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let guild = st.guild.clone();
    let list = blocking(move || guild.profiles(&session, &gid)).await?;
    let items = list.into_iter().map(|(a, c)| Value::Array(vec![Value::Bytes(a.issuer.as_bytes().to_vec()), Value::Bytes(a.subject.as_bytes().to_vec()), Value::Bytes(c)])).collect();
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Array(items))))
}

/// One member's avatar picture as raw bytes.
async fn get_avatar<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, issuer, subject)): Path<(String, String, String)>, headers: HeaderMap) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let who = cryptiom_core::AccountRef::new(cryptiom_core::IssuerId::from_bytes(id16(&issuer)?), cryptiom_core::SubjectId::from_bytes(id16(&subject)?));
    let guild = st.guild.clone();
    let bytes = blocking(move || guild.avatar(&session, &gid, &who)).await?;
    Ok((StatusCode::OK, [(axum::http::header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response())
}

/// A person's client presents its home realm (an enrollment link as the body) before logging in, so this server can fetch
/// their key log from it. Needs no session: the person cannot log in until the realm is known. Refused for a realm
/// this guild denies, and for addresses on private networks unless configured otherwise.
async fn introduce_realm<S: GuildBackend + 'static>(State(st): St<S>, body: Bytes) -> Api<Response> {
    let src = st.introductions.clone().ok_or_else(|| perr(ErrorCode::Forbidden, "this server does not learn new realms"))?;
    let link = String::from_utf8(body.to_vec()).map_err(badreq)?;
    let guild = st.guild.clone();
    let issuer = blocking(move || {
        let dir = guild.directory();
        src.introduce(link.trim(), |address, key| dir.introduce_realm(address, key).is_ok()).map_err(|m| perr(ErrorCode::Forbidden, &m))
    })
    .await?;
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Obj::new().put(0, issuer.as_bytes()).build())))
}

/// The signed invite for a code's id. No session: the person is not in the guild, and does not trust this server yet either; they check the invite against the code
/// (which is not sent) before they sign in. Nothing here is secret that the id did not already have to be known for.
async fn find_invite<S: GuildBackend + 'static>(State(st): St<S>, Path(id): Path<String>) -> Api<Response> {
    let id = cryptiom_invites::InviteId(id16(&id)?);
    let guild = st.guild.clone();
    let invite = blocking(move || guild.find_invite(&id)).await?;
    Ok(cbor_response(StatusCode::OK, invite.encode()))
}

/// The realms this Guild Server trusts: what a client needs to check members from other realms.
async fn realms<S: GuildBackend + 'static>(State(st): St<S>, headers: HeaderMap) -> Api<Response> {
    st.session(&headers).await?;
    let items = st.guild.directory().realms().into_iter().map(|(i, k)| Obj::new().put(0, i.as_bytes()).put(1, k.to_bytes()).build()).collect();
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Array(items))))
}

/// An account's key log and the realm's signed binding, fetched from the account's own realm by this server. A client
/// that shares a guild with someone from another realm gets their keys here, without needing to know that realm's
/// address, and checks the binding itself against the realm key from `/v1/realms`.
async fn account_log<S: GuildBackend + 'static>(State(st): St<S>, Path((issuer, subject)): Path<(String, String)>, headers: HeaderMap) -> Api<Response> {
    st.session(&headers).await?;
    let account = cryptiom_core::AccountRef::new(cryptiom_core::IssuerId::from_bytes(id16(&issuer)?), cryptiom_core::SubjectId::from_bytes(id16(&subject)?));
    let src = st.log_source.clone().ok_or_else(|| perr(ErrorCode::NotFound, "this server has no log source"))?;
    let (binding, events, _) = blocking(move || src.fetch(&account).ok_or_else(|| perr(ErrorCode::NotFound, "that account's realm did not answer"))).await?;
    let body = Obj::new().put(0, binding.as_slice()).put(1, Value::Array(events.into_iter().map(Value::Bytes).collect())).build();
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&body)))
}

/// Authorises the caller (already in the call) to use the media relay.
async fn voice_media<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, headers: HeaderMap) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let guild = st.guild.clone();
    let g = blocking(move || guild.voice_media_grant(&session, &gid, &cid)).await?;
    let body = Obj::new().put(0, g.relay_address.as_str()).put(1, g.participant).put(2, g.session_key).put(3, g.ticket.as_slice()).put_int(4, g.session_until.as_unix_micros()).build();
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&body)))
}

async fn voice_leave<S: GuildBackend + 'static>(State(st): St<S>, Path(gid): Path<String>, headers: HeaderMap) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let guild = st.guild.clone();
    let left = blocking(move || guild.voice_leave(&session, &gid)).await?;
    Ok(cbor_response(if left { StatusCode::OK } else { StatusCode::NOT_FOUND }, cbor::to_bytes(&Value::Map(vec![]))))
}

async fn voice_heartbeat<S: GuildBackend + 'static>(State(st): St<S>, Path(gid): Path<String>, headers: HeaderMap) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let guild = st.guild.clone();
    blocking(move || guild.voice_heartbeat(&session, &gid)).await?;
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Map(vec![]))))
}

async fn voice_state<S: GuildBackend + 'static>(State(st): St<S>, Path(gid): Path<String>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let v = cbor::decode(&body, Limits::new(256)).map_err(badreq)?;
    let r = Reader::new(&v, &[0, 1, 2, 3, 4]).map_err(badreq)?;
    let (muted, deafened) = (r.bool(0).map_err(badreq)?, r.bool(1).map_err(badreq)?);
    // Optional, so a client that does not know about it still works.
    let live = matches!(r.get(2), Some(Value::Bool(true)));
    let priority = matches!(r.get(3), Some(Value::Bool(true)));
    let camera = matches!(r.get(4), Some(Value::Bool(true)));
    let guild = st.guild.clone();
    blocking(move || guild.voice_update(&session, &gid, muted, deafened, live, priority, camera)).await?;
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Map(vec![]))))
}

/// A moderator mutes, deafens or moves someone in a call. Body: `{0: issuer, 1: subject, 2: action, 3: channel to move to}`, where the
/// action is 0 mute, 1 unmute, 2 deafen, 3 undeafen, 4 move.
async fn voice_moderate<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let v = cbor::decode(&body, Limits::new(512)).map_err(badreq)?;
    let r = Reader::new(&v, &[0, 1, 2, 3]).map_err(badreq)?;
    let target = cryptiom_core::AccountRef::new(cryptiom_core::IssuerId::from_bytes(r.bytes_n(0).map_err(badreq)?), cryptiom_core::SubjectId::from_bytes(r.bytes_n(1).map_err(badreq)?));
    let action = match r.u64(2).map_err(badreq)? {
        0 => cryptiom_guild_service::VoiceAction::Mute(true),
        1 => cryptiom_guild_service::VoiceAction::Mute(false),
        2 => cryptiom_guild_service::VoiceAction::Deafen(true),
        3 => cryptiom_guild_service::VoiceAction::Deafen(false),
        4 => cryptiom_guild_service::VoiceAction::Move(ChannelId::from_bytes(r.bytes_n(3).map_err(badreq)?)),
        _ => return Err(badreq("an unknown action")),
    };
    let guild = st.guild.clone();
    blocking(move || guild.voice_moderate(&session, &gid, &cid, &target, action)).await?;
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Map(vec![]))))
}

/// Where a moderator just sent the caller (asking clears it).
async fn voice_moved<S: GuildBackend + 'static>(State(st): St<S>, Path(gid): Path<String>, headers: HeaderMap) -> Api<Response> {
    let (session, gid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?));
    let guild = st.guild.clone();
    let to = blocking(move || guild.voice_moved(&session, &gid)).await?;
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Obj::new().put_opt(0, to.map(|c| c.as_bytes().to_vec())).build())))
}

/// Stores the file of an emoji or sound (raw bytes; the id in the path is their SHA-256).
async fn put_expression<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, hash)): Path<(String, String)>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (session, gid, hash) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), id32(&hash)?);
    let guild = st.guild.clone();
    blocking(move || guild.upload_expression(&session, &gid, hash, &body)).await?;
    Ok(cbor_response(StatusCode::CREATED, cbor::to_bytes(&Value::Map(vec![]))))
}

/// The file of an emoji or sound, as raw bytes.
async fn get_expression<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, hash)): Path<(String, String)>, headers: HeaderMap) -> Api<Response> {
    let (session, gid, hash) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), id32(&hash)?);
    let guild = st.guild.clone();
    let bytes = blocking(move || guild.download_expression(&session, &gid, &hash)).await?;
    Ok((StatusCode::OK, [(axum::http::header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response())
}

async fn stage_hand<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let v = cbor::decode(&body, Limits::new(256)).map_err(badreq)?;
    let raised = Reader::new(&v, &[0]).and_then(|r| r.bool(0)).map_err(badreq)?;
    let guild = st.guild.clone();
    blocking(move || guild.stage_raise_hand(&session, &gid, &cid, raised)).await?;
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Map(vec![]))))
}

async fn stage_speaker<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let v = cbor::decode(&body, Limits::new(256)).map_err(badreq)?;
    let r = Reader::new(&v, &[0, 1, 2]).map_err(badreq)?;
    let target = cryptiom_core::AccountRef::new(cryptiom_core::IssuerId::from_bytes(r.bytes_n(0).map_err(badreq)?), cryptiom_core::SubjectId::from_bytes(r.bytes_n(1).map_err(badreq)?));
    let speaker = r.bool(2).map_err(badreq)?;
    let guild = st.guild.clone();
    blocking(move || guild.stage_set_speaker(&session, &gid, &cid, &target, speaker)).await?;
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Map(vec![]))))
}

async fn post_epoch<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let guild = st.guild.clone();
    let epoch = blocking(move || guild.submit_channel_epoch(&session, &gid, &cid, &body)).await?;
    Ok(cbor_response(StatusCode::CREATED, cbor::to_bytes(&Obj::new().put(0, epoch).build())))
}

async fn latest_epoch<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, headers: HeaderMap) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let guild = st.guild.clone();
    let latest = blocking(move || guild.latest_channel_epoch(&session, &gid, &cid)).await?;
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Obj::new().put_opt(0, latest).build())))
}

async fn put_group_info<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid, epoch)): Path<(String, String, u64)>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let guild = st.guild.clone();
    blocking(move || guild.publish_group_info(&session, &gid, &cid, epoch, &body)).await?;
    Ok(cbor_response(StatusCode::CREATED, cbor::to_bytes(&Value::Map(vec![]))))
}

async fn get_group_info<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, headers: HeaderMap) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let guild = st.guild.clone();
    let (epoch, bytes) = blocking(move || guild.group_info(&session, &gid, &cid)).await?;
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Obj::new().put(0, epoch).put(1, bytes.as_slice()).build())))
}

async fn post_mls<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let guild = st.guild.clone();
    let seq = blocking(move || guild.post_mls_message(&session, &gid, &cid, &body)).await?;
    Ok(cbor_response(StatusCode::CREATED, cbor::to_bytes(&Obj::new().put(0, seq).build())))
}

async fn list_mls<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid)): Path<(String, String)>, Query(p): Query<Page>, headers: HeaderMap) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let guild = st.guild.clone();
    let msgs = blocking(move || guild.mls_messages(&session, &gid, &cid, p.after.unwrap_or(0), p.limit.unwrap_or(100))).await?;
    let items = msgs.into_iter().map(|(seq, b)| Obj::new().put(0, seq).put(1, b.as_slice()).build()).collect();
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Value::Array(items))))
}

async fn get_epoch<S: GuildBackend + 'static>(State(st): St<S>, Path((gid, cid, n)): Path<(String, String, u64)>, headers: HeaderMap) -> Api<Response> {
    let (session, gid, cid) = (st.session(&headers).await?, GuildId::from_bytes(id16(&gid)?), ChannelId::from_bytes(id16(&cid)?));
    let guild = st.guild.clone();
    let bytes = blocking(move || guild.channel_epoch_record(&session, &gid, &cid, n)).await?;
    Ok(cbor_response(StatusCode::OK, bytes))
}

use cryptiom_constants::backend::gateway::api::MAX_REPORT_BODY;
use cryptiom_constants::backend::gateway::api::MAX_WEBHOOK_BODY;

/// The request API under `/v1/`. Bodies are `application/cbor`.
/// The End User License Agreement, as Markdown, with its version in a header. Every Cryptiom server serves the same text.
pub(crate) async fn eula() -> Response {
    (
        StatusCode::OK,
        [("content-type", "text/markdown; charset=utf-8".to_owned()), ("x-eula-version", cryptiom_eula::VERSION.to_string())],
        cryptiom_eula::TEXT,
    )
        .into_response()
}

pub fn router<S: GuildBackend + 'static>(state: Arc<GatewayState<S>>) -> Router {
    transfer::routes(Router::new())
        .route("/v1/hello", get(hello::<S>))
        .route("/v1/policy", get(policy::<S>))
        .route("/v1/eula", get(eula))
        .route("/v1/gateway", get(crate::ws::upgrade::<S>))
        .route("/v1/login", post(login::<S>))
        .route("/v1/realms", get(realms::<S>))
        .route("/v1/realms/introduce", post(introduce_realm::<S>).layer(DefaultBodyLimit::max(8 * 1024)))
        .route("/v1/invites/{id}", get(find_invite::<S>))
        .route("/v1/accounts/{issuer}/{subject}/log", get(account_log::<S>))
        .route("/v1/account/refresh", post(refresh_account::<S>))
        .route("/v1/guilds", post(create_guild::<S>))
        .route("/v1/guilds/{gid}/events", post(submit_event::<S>))
        .route("/v1/guilds/{gid}/messages", post(submit_message::<S>))
        .route("/v1/guilds/{gid}/log", get(guild_log::<S>))
        .route("/v1/guilds/{gid}/channels/{cid}/attachments/{aid}", axum::routing::put(upload::<S>))
        .route("/v1/guilds/{gid}/channels/{cid}/epochs", post(post_epoch::<S>).get(latest_epoch::<S>).layer(DefaultBodyLimit::max(512 * 1024)))
        .route("/v1/guilds/{gid}/channels/{cid}/epochs/{n}", get(get_epoch::<S>))
        .route("/v1/guilds/{gid}/channels/{cid}/group-info", axum::routing::get(get_group_info::<S>).layer(DefaultBodyLimit::max(1024)))
        .route("/v1/guilds/{gid}/channels/{cid}/group-info/{epoch}", axum::routing::put(put_group_info::<S>).layer(DefaultBodyLimit::max(520 * 1024)))
        .route("/v1/guilds/{gid}/channels/{cid}/mls", post(post_mls::<S>).get(list_mls::<S>).layer(DefaultBodyLimit::max(264 * 1024)))
        .route("/v1/guilds/{gid}/attachments/{aid}/bind", post(bind::<S>))
        .route("/v1/guilds/{gid}/attachments/{aid}", get(download::<S>))
        .route("/v1/guilds/{gid}/reports", post(submit_report::<S>).get(list_reports::<S>).layer(DefaultBodyLimit::max(MAX_REPORT_BODY)))
        .route("/v1/guilds/{gid}/reports/{rid}", axum::routing::delete(delete_report::<S>))
        .route("/v1/guilds/{gid}/channels/{cid}/messages", get(list_messages::<S>))
        .route("/v1/guilds/{gid}/channels/{cid}/expired", get(expired_messages::<S>))
        .route("/v1/guilds/{gid}/profile", axum::routing::put(set_profile::<S>).layer(DefaultBodyLimit::max(cryptiom_guild_service::MAX_AVATAR_BYTES + cryptiom_guild_service::MAX_CARD_BYTES + 1024)))
        .route("/v1/guilds/{gid}/profiles", axum::routing::get(get_profiles::<S>))
        .route("/v1/guilds/{gid}/profiles/{issuer}/{subject}/avatar", axum::routing::get(get_avatar::<S>))
        .route("/v1/guilds/{gid}/pings", axum::routing::put(ping_subscribe::<S>).delete(ping_unsubscribe::<S>).layer(DefaultBodyLimit::max(128)))
        .route("/v1/guilds/{gid}/presence", axum::routing::put(set_presence::<S>).get(get_presence::<S>).layer(DefaultBodyLimit::max(64)))
        .route("/v1/guilds/{gid}/webhooks/{wid}/{token}", post(webhook_post::<S>).layer(DefaultBodyLimit::max(MAX_WEBHOOK_BODY)))
        .route("/v1/guilds/{gid}/channels/{cid}/webhook-posts", get(list_webhook_posts::<S>))
        .route("/v1/guilds/{gid}/channels/{cid}/typing", post(set_typing::<S>).get(get_typing::<S>).layer(DefaultBodyLimit::max(64)))
        .route("/v1/guilds/{gid}/voice", axum::routing::delete(voice_leave::<S>))
        .route("/v1/guilds/{gid}/voice/state", post(voice_state::<S>))
        .route("/v1/guilds/{gid}/voice/heartbeat", post(voice_heartbeat::<S>))
        .route("/v1/guilds/{gid}/voice/moved", axum::routing::get(voice_moved::<S>))
        .route("/v1/guilds/{gid}/voice/{cid}", post(voice_join::<S>).get(voice_participants::<S>).layer(DefaultBodyLimit::max(8 * 1024)))
        .route("/v1/guilds/{gid}/voice/{cid}/keys", post(voice_post_keys::<S>).get(voice_keys::<S>).layer(DefaultBodyLimit::max(300 * 1024)))
        .route("/v1/guilds/{gid}/voice/{cid}/media", post(voice_media::<S>))
        .route("/v1/guilds/{gid}/voice/{cid}/hand", post(stage_hand::<S>))
        .route("/v1/guilds/{gid}/expressions/{hash}", axum::routing::put(put_expression::<S>).get(get_expression::<S>).layer(DefaultBodyLimit::max(cryptiom_guild_service::MAX_EXPRESSION_BYTES + 1024)))
        .route("/v1/guilds/{gid}/voice/{cid}/moderate", post(voice_moderate::<S>))
        .route("/v1/guilds/{gid}/voice/{cid}/speakers", post(stage_speaker::<S>))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(state)
}

#[allow(dead_code)]
fn _unused(_: UtcMicros) {
    let _ = hex(&[]);
}

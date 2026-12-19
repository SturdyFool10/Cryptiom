//! The Identity Server's request API under `/v1/`.
//!
//! RFC 0001 sections 7, 8 and 13. Same transport rules as the guild API: TLS 1.3 only, and
//! `GET /v1/hello` offers the exporter-bound installation proof before any credential is sent.
//! There is deliberately no endpoint that replaces a credential, an ARK, or a recovery kit, and no
//! administrative endpoint at all: suspension and deletion are local operator commands.

use cryptiom_core::MutexExt;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::Router;
use cryptiom_account_vault::VaultEntry;
use cryptiom_auth_recovery::Verifier;
use cryptiom_core::{AccountRef, DeviceId, ErrorCode, IssuerId, SubjectId};
use cryptiom_crypto_suite::sign::Signature;
use cryptiom_identity_service::{IdentityService, Registration, RegistrationPolicy};
use cryptiom_server_trust::InstallationKey;
use cryptiom_sessions::{Token, Tokens};
use cryptiom_storage::{DmItem, DmPolicy, IdentityStore};
use cryptiom_wire::{Limits, Obj, Reader, Value, WireError, cbor};

use crate::api::{ApiError, ConnInfo, MAX_BODY, blocking, cbor_response, hex, id16, id32, perr};

pub struct IdentityState<S> {
    pub svc: Arc<IdentityService<S>>,
    pub installation: InstallationKey,
    pub policy: Arc<Vec<u8>>,
    /// Wakes long-polling clients when mail arrives for their account.
    waiters: Arc<std::sync::Mutex<std::collections::HashMap<AccountRef, Arc<tokio::sync::Notify>>>>,
}

impl<S: IdentityStore + 'static> IdentityState<S> {
    pub fn new(svc: Arc<IdentityService<S>>, installation: InstallationKey, policy: Arc<Vec<u8>>) -> Self {
        let waiters: Arc<std::sync::Mutex<std::collections::HashMap<AccountRef, Arc<tokio::sync::Notify>>>> = Arc::default();
        let w = waiters.clone();
        svc.set_dm_listener(Arc::new(move |a| {
            if let Some(n) = w.lock_or_recover().get(a) {
                n.notify_waiters();
            }
        }));
        Self { svc, installation, policy, waiters }
    }

    fn notifier(&self, a: AccountRef) -> Arc<tokio::sync::Notify> {
        self.waiters.lock_or_recover().entry(a).or_default().clone()
    }

    fn forget(&self, a: &AccountRef) {
        let mut w = self.waiters.lock_or_recover();
        if w.get(a).is_some_and(|n| Arc::strong_count(n) == 1) {
            w.remove(a);
        }
    }
}

use cryptiom_constants::backend::gateway::identity_api::MAX_WAIT_SECS;

type St<S> = State<Arc<IdentityState<S>>>;
type Api<T> = Result<T, ApiError>;

fn parse(body: &[u8], known: &[u64]) -> Api<(Value, ())> {
    let v = cbor::decode(body, Limits::new(MAX_BODY)).map_err(|e| perr(ErrorCode::Forbidden, &format!("malformed request: {e}")))?;
    Reader::new(&v, known).map_err(|e| perr(ErrorCode::UnsupportedCriticalField, &format!("this request has a field this server does not understand and must not ignore: {e}")))?;
    Ok((v, ()))
}

fn bad(_: WireError) -> ApiError {
    perr(ErrorCode::Forbidden, "malformed request")
}

fn ok(status: StatusCode, v: Value) -> Response {
    cbor_response(status, cbor::to_bytes(&v))
}

fn bearer(headers: &HeaderMap) -> Api<Token> {
    let v = headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).ok_or_else(|| perr(ErrorCode::Unauthenticated, "missing bearer token"))?;
    id32(v).map(Token)
}

fn verifiers(a: &[Value]) -> Api<Vec<Verifier>> {
    a.iter()
        .map(|v| {
            let r = Reader::new(v, &[0, 1, 2]).map_err(bad)?;
            Ok(Verifier { lookup: r.bytes_n(0).map_err(bad)?, auth_hash: r.bytes_n(1).map_err(bad)?, wrapped_rk: r.bytes(2).map_err(bad)?.to_vec() })
        })
        .collect()
}

fn bytes_list(a: &[Value]) -> Api<Vec<Vec<u8>>> {
    a.iter().map(|v| v.as_bytes().map(<[u8]>::to_vec).ok_or_else(|| perr(ErrorCode::Forbidden, "expected byte strings"))).collect()
}

fn tokens_value(t: &Tokens) -> Value {
    Obj::new().put(0, t.access.0).put_int(1, t.access_expires_at.as_unix_micros()).put(2, t.refresh.0).put_int(3, t.refresh_expires_at.as_unix_micros()).build()
}

// ---- handlers ------------------------------------------------------------------------------

/// The public policy document. How people may register is the one part that changes while the server runs (the team can switch it), so
/// it is read fresh and put over what the document was made with.
async fn policy<S: IdentityStore + 'static>(State(st): St<S>) -> Api<Response> {
    let svc = st.svc.clone();
    let (rules, questions) = blocking(move || Ok::<_, cryptiom_core::ProtocolError>((svc.registration_policy()?, svc.application_questions()?))).await?;
    let (mode, bits, params) = match &rules {
        RegistrationPolicy::InviteOnly => ("invite-only", 0, None),
        RegistrationPolicy::Open { pow_bits, pow_params, .. } => ("open", *pow_bits, Some(*pow_params)),
        RegistrationPolicy::Approval { pow_bits, pow_params, .. } => ("approval", *pow_bits, Some(*pow_params)),
    };
    let mut reg = Obj::new().put(0, mode).put(1, bits);
    if let Some(p) = params {
        reg = reg.put(2, p.memory_kib).put(3, p.iterations).put(4, p.parallelism);
    }
    if matches!(rules, RegistrationPolicy::Approval { .. }) && !questions.is_empty() {
        reg = reg.put(5, Value::Array(questions.into_iter().map(Value::Text).collect()));
    }
    let mut doc = cbor::decode(&st.policy, Limits::new(MAX_BODY)).map_err(|_| perr(ErrorCode::Forbidden, "the policy document is damaged"))?;
    if let Value::Map(entries) = &mut doc {
        entries.retain(|(k, _)| *k != Value::Uint(8));
        entries.push((Value::Uint(8), reg.build()));
    }
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&doc)))
}

async fn hello<S: IdentityStore + 'static>(State(st): St<S>, Extension(conn): Extension<ConnInfo>) -> Api<Response> {
    Ok(ok(
        StatusCode::OK,
        Obj::new()
            .put(0, st.installation.installation_id().as_bytes())
            .put(1, conn.proof.as_slice())
            .put_int(2, cryptiom_core::UtcMicros::now().as_unix_micros())
            .put(3, st.svc.issuer().as_bytes())
            .put(4, st.svc.realm_public_key().to_bytes())
            .put(5, st.svc.realm_address())
            // How hard clients must hash a password before sending it: [memory KiB, iterations, parallelism].
            .put(6, Value::Array({
                let c = st.svc.password_client_cost();
                vec![Value::Uint(c.memory_kib.into()), Value::Uint(c.iterations.into()), Value::Uint(c.parallelism.into())]
            }))
            // The installation's public key (the id above is a hash of it), for a client that knows this realm only from an invite.
            .put(7, st.installation.public().to_bytes())
            .build(),
    ))
}

async fn reserve<S: IdentityStore + 'static>(State(st): St<S>) -> Api<Response> {
    let svc = st.svc.clone();
    let (subject, challenge) = blocking(move || svc.reserve_account()).await?;
    Ok(ok(StatusCode::OK, Obj::new().put(0, subject.as_bytes()).put(1, challenge).build()))
}

async fn register<S: IdentityStore + 'static>(State(st): St<S>, Extension(conn): Extension<ConnInfo>, body: Bytes) -> Api<Response> {
    let (v, _) = parse(&body, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9])?;
    let r = Reader::new(&v, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]).map_err(bad)?;
    let req = Registration {
        subject: SubjectId::from_bytes(r.bytes_n(0).map_err(bad)?),
        handle: r.text(1).map_err(bad)?.to_owned(),
        log_events: bytes_list(r.array(2).map_err(bad)?)?,
        password_verifier: r.bytes_n(3).map_err(bad)?,
        sealed_asb: r.bytes(4).map_err(bad)?.to_vec(),
        verifiers: verifiers(r.array(5).map_err(bad)?)?,
        realm_invite_code: r.opt_bytes(6).map_err(bad)?.map(<[u8]>::to_vec),
        pow_nonce: r.opt_bytes(7).map_err(bad)?.map(<[u8]>::to_vec),
        // A request that does not say is taken to accept nothing.
        eula_version: r.opt_u64(8).map_err(bad)?.and_then(|n| u32::try_from(n).ok()).unwrap_or(0),
        application: r.opt_array(9).map_err(bad)?.unwrap_or_default().iter().map(|a| a.as_text().map(str::to_owned).ok_or_else(|| perr(ErrorCode::Forbidden, "malformed request: an application answer is not text"))).collect::<Result<_, _>>()?,
        ip_prefix_key: conn.ip_prefix_key,
    };
    let svc = st.svc.clone();
    let account = blocking(move || svc.register(req)).await?;
    Ok(ok(StatusCode::CREATED, Obj::new().put(0, account.issuer.as_bytes()).put(1, account.subject.as_bytes()).build()))
}

async fn challenge<S: IdentityStore + 'static>(State(st): St<S>) -> Api<Response> {
    let svc = st.svc.clone();
    let c = blocking(move || svc.login_challenge()).await?;
    Ok(ok(StatusCode::OK, Obj::new().put(0, c).build()))
}

/// Step one of signing in: username and the password's verifier. Answers with tokens, or (when the account has a
/// passkey) `{4: true, 5: ticket, 6: challenge, 7: [passkey ids]}` for step two.
async fn login<S: IdentityStore + 'static>(State(st): St<S>, body: Bytes) -> Api<Response> {
    let (v, _) = parse(&body, &[0, 1, 2, 3])?;
    let r = Reader::new(&v, &[0, 1, 2, 3]).map_err(bad)?;
    let (handle, verifier, device) = (r.text(0).map_err(bad)?.to_owned(), r.bytes_n::<32>(1).map_err(bad)?, DeviceId::from_bytes(r.bytes_n(2).map_err(bad)?));
    let enroll = r.opt_bytes_n::<32>(3).map_err(bad)?.map(|k| cryptiom_crypto_suite::sign::VerifyingKey::from_bytes(&k)).transpose().map_err(|_| perr(ErrorCode::Forbidden, "malformed request: the new computer's key is not valid"))?;
    let svc = st.svc.clone();
    match blocking(move || svc.login_password_as(&handle, &verifier, &device, enroll.as_ref())).await? {
        cryptiom_identity_service::PasswordLogin::Session(_, tokens) => Ok(ok(StatusCode::OK, tokens_value(&tokens))),
        cryptiom_identity_service::PasswordLogin::Mfa(m) => Ok(ok(
            StatusCode::OK,
            Obj::new().put(4, true).put(5, m.ticket).put(6, m.challenge).put(7, Value::Array(m.credential_ids.into_iter().map(Value::Bytes).collect())).build(),
        )),
    }
}

/// Step two: the passkey's assertion over the challenge from step one.
async fn login_mfa<S: IdentityStore + 'static>(State(st): St<S>, body: Bytes) -> Api<Response> {
    let (v, _) = parse(&body, &[0, 1, 2, 3, 4])?;
    let r = Reader::new(&v, &[0, 1, 2, 3, 4]).map_err(bad)?;
    let (ticket, cred) = (r.bytes_n::<32>(0).map_err(bad)?, r.bytes(1).map_err(bad)?.to_vec());
    let (cd, ad, sig) = (r.bytes(2).map_err(bad)?.to_vec(), r.bytes(3).map_err(bad)?.to_vec(), r.bytes(4).map_err(bad)?.to_vec());
    let svc = st.svc.clone();
    let (_, tokens) = blocking(move || svc.login_mfa(&ticket, &cred, &cryptiom_identity_service::PasskeyAssertion { client_data_json: &cd, authenticator_data: &ad, signature: &sig })).await?;
    Ok(ok(StatusCode::OK, tokens_value(&tokens)))
}

/// Sign-in with a passkey alone: `{0: challenge, 1: credential id, 2: client data, 3: authenticator data, 4: signature,
/// 5: device id, 6: new computer's key (optional)}`. Answers with the tokens and the account's username at key 8.
async fn login_passkey<S: IdentityStore + 'static>(State(st): St<S>, body: Bytes) -> Api<Response> {
    let (v, _) = parse(&body, &[0, 1, 2, 3, 4, 5, 6])?;
    let r = Reader::new(&v, &[0, 1, 2, 3, 4, 5, 6]).map_err(bad)?;
    let (challenge, cred) = (r.bytes_n::<32>(0).map_err(bad)?, r.bytes(1).map_err(bad)?.to_vec());
    let (cd, ad, sig) = (r.bytes(2).map_err(bad)?.to_vec(), r.bytes(3).map_err(bad)?.to_vec(), r.bytes(4).map_err(bad)?.to_vec());
    let device = DeviceId::from_bytes(r.bytes_n(5).map_err(bad)?);
    let enroll = r.opt_bytes_n::<32>(6).map_err(bad)?.map(|k| cryptiom_crypto_suite::sign::VerifyingKey::from_bytes(&k)).transpose().map_err(|_| perr(ErrorCode::Forbidden, "malformed request: the new computer's key is not valid"))?;
    let svc = st.svc.clone();
    let (handle, _, tokens) = blocking(move || svc.login_passkey(&challenge, &cred, &cryptiom_identity_service::PasskeyAssertion { client_data_json: &cd, authenticator_data: &ad, signature: &sig }, &device, enroll.as_ref())).await?;
    Ok(ok(StatusCode::OK, Obj::new().put(0, tokens.access.0).put_int(1, tokens.access_expires_at.as_unix_micros()).put(2, tokens.refresh.0).put_int(3, tokens.refresh_expires_at.as_unix_micros()).put(8, handle).build()))
}

/// Changes the signed-in account's password: `{0: current verifier, 1: new verifier}`.
async fn change_password<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let (v, _) = parse(&body, &[0, 1])?;
    let r = Reader::new(&v, &[0, 1]).map_err(bad)?;
    let (current, new) = (r.bytes_n::<32>(0).map_err(bad)?, r.bytes_n::<32>(1).map_err(bad)?);
    let svc = st.svc.clone();
    blocking(move || svc.change_password(&token, &current, &new)).await?;
    Ok(empty())
}

/// Leaves a note for an account of this server: `{0: issuer, 1: subject, 2: guild, 3: the link of the server the guild is on now}`.
async fn note_guild<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let (v, _) = parse(&body, &[0, 1, 2, 3])?;
    let r = Reader::new(&v, &[0, 1, 2, 3]).map_err(bad)?;
    let target = AccountRef::new(IssuerId::from_bytes(r.bytes_n::<16>(0).map_err(bad)?), SubjectId::from_bytes(r.bytes_n::<16>(1).map_err(bad)?));
    let (guild, link) = (r.bytes_n::<16>(2).map_err(bad)?, r.text(3).map_err(bad)?.to_owned());
    let svc = st.svc.clone();
    blocking(move || svc.note_guild(&token, &target, &guild, &link)).await?;
    Ok(empty())
}

/// What was left for the signed-in account: `[{0: guild, 1: link, 2: when}...]`, newest first.
async fn my_guild_notes<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap) -> Api<Response> {
    let token = bearer(&headers)?;
    let svc = st.svc.clone();
    let notes = blocking(move || svc.my_guild_notes(&token)).await?;
    let items = notes.into_iter().map(|n| Obj::new().put(0, n.guild).put(1, n.link.as_str()).put_int(2, n.at.as_unix_micros()).build()).collect();
    Ok(ok(StatusCode::OK, Value::Array(items)))
}

async fn forget_guild_notes<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, Path(guild): Path<String>) -> Api<Response> {
    let token = bearer(&headers)?;
    let guild = id16(&guild)?;
    let svc = st.svc.clone();
    blocking(move || svc.forget_guild_notes(&token, &guild)).await?;
    Ok(empty())
}

/// Ends the signed-in account: `{0: the password's hash}`. The server's owner is refused (they hand it over first).
async fn delete_my_account<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let (v, _) = parse(&body, &[0])?;
    let current = Reader::new(&v, &[0]).and_then(|r| r.bytes_n::<32>(0)).map_err(bad)?;
    let svc = st.svc.clone();
    blocking(move || svc.delete_own_account(&token, &current)).await?;
    Ok(empty())
}

async fn add_passkey<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let (v, _) = parse(&body, &[0, 1, 2])?;
    let r = Reader::new(&v, &[0, 1, 2]).map_err(bad)?;
    let (ch, cd, att) = (r.bytes_n::<32>(0).map_err(bad)?, r.bytes(1).map_err(bad)?.to_vec(), r.bytes(2).map_err(bad)?.to_vec());
    let svc = st.svc.clone();
    let id = blocking(move || svc.add_passkey(&token, &ch, &cd, &att)).await?;
    Ok(ok(StatusCode::CREATED, Obj::new().put(0, id).build()))
}

/// What a client needs to build a WebAuthn request, or 404 when this realm has no passkeys.
async fn passkey_rp<S: IdentityStore + 'static>(State(st): St<S>) -> Api<Response> {
    let rp = st.svc.passkey_relying_party().ok_or_else(|| perr(ErrorCode::NotFound, "passkeys are not enabled"))?;
    Ok(ok(StatusCode::OK, Obj::new().put(0, rp.rp_id.as_str()).put(1, Value::Array(rp.origins.iter().map(|o| Value::Text(o.clone())).collect())).build()))
}

async fn refresh<S: IdentityStore + 'static>(State(st): St<S>, body: Bytes) -> Api<Response> {
    let (v, _) = parse(&body, &[0, 1, 2])?;
    let r = Reader::new(&v, &[0, 1, 2]).map_err(bad)?;
    let (token, nonce, sig) = (Token(r.bytes_n(0).map_err(bad)?), r.bytes_n::<16>(1).map_err(bad)?, Signature::from_bytes(r.bytes_n(2).map_err(bad)?));
    let svc = st.svc.clone();
    let tokens = blocking(move || svc.refresh(&token, &nonce, &sig)).await?;
    Ok(ok(StatusCode::OK, tokens_value(&tokens)))
}

async fn assertion<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let (v, _) = parse(&body, &[0])?;
    let nonce = Reader::new(&v, &[0]).map_err(bad)?.bytes_n::<32>(0).map_err(bad)?;
    let svc = st.svc.clone();
    let a = blocking(move || svc.access_assertion(&token, nonce)).await?;
    Ok(ok(StatusCode::OK, Obj::new().put(0, a.encode()).build()))
}

async fn account_log<S: IdentityStore + 'static>(State(st): St<S>, Path((issuer, subject)): Path<(String, String)>) -> Api<Response> {
    let account = AccountRef::new(IssuerId::from_bytes(id16(&issuer)?), SubjectId::from_bytes(id16(&subject)?));
    let svc = st.svc.clone();
    let (binding, events, active) = blocking(move || svc.account_log(&account)).await?;
    Ok(ok(StatusCode::OK, Obj::new().put(0, binding).put(1, Value::Array(events.into_iter().map(Value::Bytes).collect())).put(2, active).build()))
}

async fn append_event<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let svc = st.svc.clone();
    let head = blocking(move || svc.append_log_event(&token, &body)).await?;
    Ok(ok(StatusCode::OK, Obj::new().put(0, head.seq).put(1, head.hash).build()))
}

async fn vault_put<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let (v, _) = parse(&body, &[0, 1])?;
    let r = Reader::new(&v, &[0, 1]).map_err(bad)?;
    let entry = VaultEntry::decode(r.bytes(0).map_err(bad)?).map_err(|e| perr(ErrorCode::Forbidden, &format!("malformed vault entry: {e}")))?;
    let expected = r.opt_u64(1).map_err(bad)?;
    let svc = st.svc.clone();
    blocking(move || svc.vault_put(&token, &entry, expected)).await?;
    Ok(ok(StatusCode::OK, Value::Map(vec![])))
}

/// Keeps the caller's picture (the raw file as the body; an empty body removes it).
async fn avatar_put<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let svc = st.svc.clone();
    let picture = if body.is_empty() { None } else { Some(body.to_vec()) };
    blocking(move || svc.set_avatar(&token, picture.as_deref())).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Someone's picture as raw bytes.
async fn avatar_get<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, Path((issuer, subject)): Path<(String, String)>) -> Api<Response> {
    let token = bearer(&headers)?;
    let whose = AccountRef::new(IssuerId::from_bytes(id16(&issuer)?), SubjectId::from_bytes(id16(&subject)?));
    let svc = st.svc.clone();
    let bytes = blocking(move || svc.avatar(&token, &whose)).await?;
    Ok((StatusCode::OK, [(axum::http::header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response())
}

async fn vault_get<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap) -> Api<Response> {
    let token = bearer(&headers)?;
    let svc = st.svc.clone();
    let entries = blocking(move || svc.vault_entries(&token)).await?;
    Ok(ok(StatusCode::OK, Value::Array(entries.iter().map(|e| Value::Bytes(e.encode())).collect())))
}

// ---- the team that runs this server ----

fn standing_value(s: &cryptiom_identity_service::team::Standing) -> Value {
    Obj::new().put(0, s.owner).put(1, s.permissions).build()
}

async fn team_me<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap) -> Api<Response> {
    let token = bearer(&headers)?;
    let svc = st.svc.clone();
    let standing = blocking(move || svc.team_me(&token)).await?;
    Ok(ok(StatusCode::OK, standing_value(&standing)))
}

/// The roles, and the people who hold them: `[owner, [role...], [member...]]`.
async fn team_list<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap) -> Api<Response> {
    let token = bearer(&headers)?;
    let svc = st.svc.clone();
    let (owner, roles, members) = blocking(move || svc.team_list(&token)).await?;
    let roles = roles.into_iter().map(|r| Obj::new().put(0, r.id).put(1, r.name.as_str()).put(2, r.permissions).put(3, u64::from(r.position)).build()).collect();
    let members = members
        .into_iter()
        .map(|(a, handle, roles)| Obj::new().put(0, a.issuer.as_bytes()).put(1, a.subject.as_bytes()).put(2, handle.as_str()).put(3, Value::Array(roles.into_iter().map(|r| Value::Bytes(r.to_vec())).collect())).build())
        .collect();
    let owner = owner.map_or(Value::Null, |o| Obj::new().put(0, o.issuer.as_bytes()).put(1, o.subject.as_bytes()).build());
    Ok(ok(StatusCode::OK, Value::Array(vec![owner, Value::Array(roles), Value::Array(members)])))
}

/// Makes or changes a role: `{0: id?, 1: name, 2: permissions, 3: position}`. Returns the id.
async fn team_role_save<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let (v, _) = parse(&body, &[0, 1, 2, 3])?;
    let r = Reader::new(&v, &[0, 1, 2, 3]).map_err(bad)?;
    let id = r.opt_bytes_n::<16>(0).map_err(bad)?;
    let name = r.text(1).map_err(bad)?.to_owned();
    let (permissions, position) = (r.u64(2).map_err(bad)?, u32::try_from(r.u64(3).map_err(bad)?).map_err(|_| perr(ErrorCode::Forbidden, "position is too large"))?);
    let svc = st.svc.clone();
    let id = blocking(move || svc.team_role_save(&token, id, &name, permissions, position)).await?;
    Ok(ok(StatusCode::OK, Value::Array(vec![Value::Bytes(id.to_vec())])))
}

async fn team_role_remove<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, Path(role): Path<String>) -> Api<Response> {
    let token = bearer(&headers)?;
    let role = id16(&role)?;
    let svc = st.svc.clone();
    blocking(move || svc.team_role_remove(&token, &role)).await?;
    Ok(ok(StatusCode::OK, Value::Map(vec![])))
}

/// Gives a role or takes it away: `{0: issuer, 1: subject, 2: role, 3: on}`.
async fn team_assign<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let (v, _) = parse(&body, &[0, 1, 2, 3])?;
    let r = Reader::new(&v, &[0, 1, 2, 3]).map_err(bad)?;
    let target = AccountRef::new(IssuerId::from_bytes(r.bytes_n(0).map_err(bad)?), SubjectId::from_bytes(r.bytes_n(1).map_err(bad)?));
    let (role, on) = (r.bytes_n::<16>(2).map_err(bad)?, r.bool(3).map_err(bad)?);
    let svc = st.svc.clone();
    blocking(move || svc.team_assign(&token, &target, &role, on)).await?;
    Ok(ok(StatusCode::OK, Value::Map(vec![])))
}

/// A page of the accounts on the server: `?q=` a part of a name, `?status=` active, suspended, deleted or pending, `?offset=`, `?limit=`. Returns `[total, [user...]]`, each user
/// `{0: issuer, 1: subject, 2: handle, 3: status, 4: created, 5: owner}`.
async fn team_users<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, Query(p): Query<UsersQuery>) -> Api<Response> {
    let token = bearer(&headers)?;
    let status = match p.status.as_deref() {
        None | Some("") => None,
        Some("active") => Some(cryptiom_storage::AccountStatus::Active),
        Some("suspended") => Some(cryptiom_storage::AccountStatus::Suspended),
        Some("deleted") => Some(cryptiom_storage::AccountStatus::Deleted),
        Some("pending") => Some(cryptiom_storage::AccountStatus::Pending),
        Some(_) => return Err(perr(ErrorCode::BadRequest, "unknown state")),
    };
    let (query, offset, limit) = (p.q.unwrap_or_default(), p.offset.unwrap_or(0), p.limit.unwrap_or(50));
    let svc = st.svc.clone();
    let (rows, total) = blocking(move || svc.team_users(&token, &query, status, offset, limit)).await?;
    let rows = rows
        .into_iter()
        .map(|r| {
            let state = match r.status {
                cryptiom_storage::AccountStatus::Active => "active",
                cryptiom_storage::AccountStatus::Suspended => "suspended",
                cryptiom_storage::AccountStatus::Deleted => "deleted",
                cryptiom_storage::AccountStatus::Pending => "pending",
            };
            Obj::new().put(0, r.account.issuer.as_bytes()).put(1, r.account.subject.as_bytes()).put(2, r.handle.as_str()).put(3, state).put_int(4, r.created_at.as_unix_micros()).put(5, r.owner).build()
        })
        .collect();
    Ok(ok(StatusCode::OK, Value::Array(vec![Value::Uint(total), Value::Array(rows)])))
}

#[derive(serde::Deserialize)]
struct UsersQuery {
    q: Option<String>,
    status: Option<String>,
    offset: Option<u64>,
    limit: Option<u64>,
}

/// Hands the server to another account: `{0: issuer, 1: subject}`. Only the owner.
async fn team_transfer_owner<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let (v, _) = parse(&body, &[0, 1])?;
    let r = Reader::new(&v, &[0, 1]).map_err(bad)?;
    let target = AccountRef::new(IssuerId::from_bytes(r.bytes_n::<16>(0).map_err(bad)?), SubjectId::from_bytes(r.bytes_n::<16>(1).map_err(bad)?));
    let svc = st.svc.clone();
    blocking(move || svc.team_transfer_owner(&token, &target)).await?;
    Ok(empty())
}

/// `suspend`, `unsuspend`, `delete`, `approve` or `reject` one account.
async fn team_account<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, Path((issuer, subject, action)): Path<(String, String, String)>) -> Api<Response> {
    let token = bearer(&headers)?;
    let target = AccountRef::new(IssuerId::from_bytes(id16(&issuer)?), SubjectId::from_bytes(id16(&subject)?));
    let svc = st.svc.clone();
    blocking(move || match action.as_str() {
        "suspend" => svc.team_suspend(&token, &target),
        "unsuspend" => svc.team_unsuspend(&token, &target),
        "delete" => svc.team_delete(&token, &target),
        "approve" => svc.team_approve(&token, &target),
        "reject" => svc.team_reject(&token, &target),
        _ => Err(cryptiom_core::ProtocolError { message: Some("unknown action".into()), ..cryptiom_core::ProtocolError::new(ErrorCode::NotFound) }),
    })
    .await?;
    Ok(ok(StatusCode::OK, Value::Map(vec![])))
}

async fn team_pending<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap) -> Api<Response> {
    let token = bearer(&headers)?;
    let svc = st.svc.clone();
    let waiting = blocking(move || svc.team_pending(&token)).await?;
    Ok(ok(
        StatusCode::OK,
        Value::Array(
            waiting
                .into_iter()
                .map(|w| Obj::new().put(0, w.account.issuer.as_bytes()).put(1, w.account.subject.as_bytes()).put(2, w.handle.as_str()).put_int(3, w.at.as_unix_micros()).put(4, Value::Array(w.answers.into_iter().map(Value::Text).collect())).build())
                .collect(),
        ),
    ))
}

/// How people may register now: `{0: mode, 1: [questions]}`.
async fn team_registration<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap) -> Api<Response> {
    let token = bearer(&headers)?;
    let svc = st.svc.clone();
    let (mode, questions) = blocking(move || svc.team_registration(&token)).await?;
    Ok(ok(StatusCode::OK, Obj::new().put(0, mode.as_str()).put(1, Value::Array(questions.into_iter().map(Value::Text).collect())).build()))
}

/// Changes how people may register: `{0: mode, 1: [questions]}`.
async fn team_set_registration<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let (v, _) = parse(&body, &[0, 1])?;
    let r = Reader::new(&v, &[0, 1]).map_err(bad)?;
    let mode = cryptiom_identity_service::registration::Mode::parse(r.text(0).map_err(bad)?).ok_or_else(|| perr(ErrorCode::Forbidden, "unknown registration mode"))?;
    let questions: Vec<String> = r.opt_array(1).map_err(bad)?.unwrap_or_default().iter().map(|q| q.as_text().map(str::to_owned).ok_or_else(|| perr(ErrorCode::Forbidden, "a question is not text"))).collect::<Result<_, _>>()?;
    let svc = st.svc.clone();
    blocking(move || svc.team_set_registration(&token, mode, &questions)).await?;
    Ok(empty())
}

/// Whether passkeys are on and for what: `{0: on, 1: relying-party id, 2: [origins], 3: the id to suggest, 4: the origin to suggest}`.
async fn team_passkeys<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap) -> Api<Response> {
    let token = bearer(&headers)?;
    let svc = st.svc.clone();
    let (policy, (suggested_id, suggested_origin)) = blocking(move || svc.team_passkeys(&token).map(|p| (p, svc.suggested_passkey_names()))).await?;
    Ok(ok(
        StatusCode::OK,
        Obj::new()
            .put(0, policy.enabled)
            .put(1, policy.rp_id.as_str())
            .put(2, Value::Array(policy.origins.into_iter().map(Value::Text).collect()))
            .put(3, suggested_id.as_str())
            .put(4, suggested_origin.as_str())
            .build(),
    ))
}

/// Turns passkeys on or off, or changes their id and origins: `{0: on, 1: relying-party id, 2: [origins]}`.
async fn team_set_passkeys<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let (v, _) = parse(&body, &[0, 1, 2])?;
    let r = Reader::new(&v, &[0, 1, 2]).map_err(bad)?;
    let enabled = r.bool(0).map_err(bad)?;
    let rp_id = r.text(1).map_err(bad)?.to_owned();
    let origins: Vec<String> = r.opt_array(2).map_err(bad)?.unwrap_or_default().iter().map(|o| o.as_text().map(str::to_owned).ok_or_else(|| perr(ErrorCode::Forbidden, "an origin is not text"))).collect::<Result<_, _>>()?;
    let svc = st.svc.clone();
    blocking(move || svc.team_set_passkeys(&token, &cryptiom_identity_service::passkeys::PasskeyPolicy { enabled, rp_id, origins })).await?;
    Ok(empty())
}

/// Makes a registration code: `{0: days, 1: uses}`. The code is in the reply and nowhere else.
async fn team_invite<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let (v, _) = parse(&body, &[0, 1])?;
    let r = Reader::new(&v, &[0, 1]).map_err(bad)?;
    let (days, uses) = (u32::try_from(r.u64(0).map_err(bad)?).unwrap_or(u32::MAX), u32::try_from(r.u64(1).map_err(bad)?).unwrap_or(u32::MAX));
    let svc = st.svc.clone();
    let code = blocking(move || svc.team_invite(&token, days, uses)).await?;
    Ok(ok(StatusCode::OK, Value::Array(vec![Value::Text(code)])))
}

// ---- direct messages (amendment 21) ----

use cryptiom_constants::backend::gateway::identity_api::DM_BODY;

#[derive(serde::Deserialize)]
struct DmPage {
    after: Option<u64>,
    limit: Option<u32>,
    /// Long-poll: if nothing is waiting, hold the request up to this many seconds (max 30) for new mail.
    wait: Option<u64>,
}

fn dm_items(items: Vec<DmItem>) -> Response {
    ok(StatusCode::OK, Value::Array(items.into_iter().map(|i| Obj::new().put(0, i.seq).put(1, i.sender.issuer.as_bytes()).put(2, i.sender.subject.as_bytes()).put(3, i.client_msg_id).put_int(4, i.received_at.as_unix_micros()).put(5, i.envelope).build()).collect()))
}

fn empty() -> Response {
    ok(StatusCode::OK, Value::Map(vec![]))
}

fn peer_account(body: &[u8]) -> Api<AccountRef> {
    let (v, _) = parse(body, &[0, 1])?;
    let r = Reader::new(&v, &[0, 1]).map_err(bad)?;
    Ok(AccountRef::new(IssuerId::from_bytes(r.bytes_n(0).map_err(bad)?), SubjectId::from_bytes(r.bytes_n(1).map_err(bad)?)))
}

async fn dm_send<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let svc = st.svc.clone();
    let status = blocking(move || svc.dm_send(&token, &body)).await?;
    let queued = matches!(status, cryptiom_identity_service::dm::SendStatus::Queued);
    Ok(ok(StatusCode::OK, Obj::new().put(0, u64::from(queued)).build()))
}

/// Lists mail, optionally waiting for some. The waiter is registered before the first look, so mail that
/// arrives in between is never missed.
async fn dm_list<S: IdentityStore + 'static>(st: Arc<IdentityState<S>>, p: DmPage, headers: HeaderMap, requests: bool) -> Api<Response> {
    let token = bearer(&headers)?;
    let (after, limit) = (p.after.unwrap_or(0), p.limit.unwrap_or(100));
    let wait = std::time::Duration::from_secs(p.wait.unwrap_or(0).min(MAX_WAIT_SECS));
    let fetch = |st: &Arc<IdentityState<S>>, token: Token| {
        let svc = st.svc.clone();
        async move { blocking(move || if requests { svc.dm_requests(&token, after, limit) } else { svc.dm_inbox(&token, after, limit) }).await }
    };
    if wait.is_zero() {
        return Ok(dm_items(fetch(&st, token).await?));
    }
    let svc = st.svc.clone();
    let t2 = Token(token.0);
    let account = blocking(move || svc.dm_account(&t2)).await?;
    let notify = st.notifier(account);
    let items = {
        let mut notified = std::pin::pin!(notify.notified());
        notified.as_mut().enable();
        let first = fetch(&st, Token(token.0)).await;
        if matches!(&first, Ok(v) if v.is_empty()) {
            let _ = tokio::time::timeout(wait, notified).await;
            fetch(&st, token).await
        } else {
            first
        }
    };
    drop(notify);
    st.forget(&account);
    Ok(dm_items(items?))
}

// ---- pings --------------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct PingPage {
    after: Option<u64>,
    /// The caller's declared status: 3 looks offline (anything else is online).
    status: Option<u64>,
    /// Long-poll: if nothing is waiting, hold the request up to this many seconds (max 30).
    wait: Option<u64>,
}

/// `POST /v1/pings/token` `{0: guild}`: the token the server of that guild needs to ping the caller.
async fn ping_token<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let (v, ()) = parse(&body, &[0])?;
    let guild = Reader::new(&v, &[0]).and_then(|r| r.bytes_n::<16>(0)).map_err(bad)?;
    let svc = st.svc.clone();
    let t = blocking(move || svc.ping_token(&token, &cryptiom_core::GuildId::from_bytes(guild))).await?;
    Ok(cbor_response(StatusCode::OK, cbor::to_bytes(&Obj::new().put(0, t.as_slice()).build())))
}

/// `POST /v1/pings`: a guild server's delivery, `[{0: subject, 1: token, 2: ping}, ...]`. Anyone may post; a parcel gets in only with the
/// token this realm made for that person and guild, so there is nothing to authenticate and nothing worth forging.
async fn ping_deliver<S: IdentityStore + 'static>(State(st): St<S>, body: Bytes) -> Api<Response> {
    let v = cbor::decode(&body, Limits::new(PING_BODY)).map_err(|e| perr(ErrorCode::Forbidden, &format!("malformed request: {e}")))?;
    let parcels = cryptiom_pings::parcels_from_value(&v).map_err(bad)?;
    let svc = st.svc.clone();
    blocking(move || {
        let (woken, _refused) = svc.ping_deliver(parcels);
        for a in &woken {
            svc.wake(a);
        }
        Ok::<(), cryptiom_core::ProtocolError>(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `GET /v1/pings?after=&wait=`: the caller's pings after a cursor, held up to `wait` seconds if there are none yet. The same wake-up
/// as the direct messages, so a device that waits here hears of either at once (and looks at its direct messages when this returns).
async fn ping_list<S: IdentityStore + 'static>(State(st): St<S>, Query(p): Query<PingPage>, headers: HeaderMap) -> Api<Response> {
    let token = bearer(&headers)?;
    let after = p.after.unwrap_or(0);
    let wait = std::time::Duration::from_secs(p.wait.unwrap_or(0).min(MAX_WAIT_SECS));
    let fetch = |st: &Arc<IdentityState<S>>, token: Token| {
        let svc = st.svc.clone();
        async move { blocking(move || svc.pings_after(&token, after, 200)).await }
    };
    let reply = |items: Vec<cryptiom_pings::Queued>| cbor_response(StatusCode::OK, cbor::to_bytes(&cryptiom_pings::queued_to_value(&items)));
    // Calling in is what makes someone online to their realm (and so to `@online`).
    let visible = p.status != Some(3);
    let again = token.0;
    let svc = st.svc.clone();
    let t2 = Token(token.0);
    let account = blocking(move || svc.pings_begin(&t2, visible)).await?;
    if wait.is_zero() {
        return Ok(reply(fetch(&st, token).await?));
    }
    let notify = st.notifier(account);
    let items = {
        let mut notified = std::pin::pin!(notify.notified());
        notified.as_mut().enable();
        let first = fetch(&st, Token(token.0)).await;
        if matches!(&first, Ok(v) if v.is_empty()) {
            let _ = tokio::time::timeout(wait, notified).await;
            fetch(&st, token).await
        } else {
            first
        }
    };
    drop(notify);
    st.forget(&account);
    // Still here: online for another minute.
    let (svc, t3) = (st.svc.clone(), Token(again));
    let _ = blocking(move || svc.pings_begin(&t3, visible)).await;
    Ok(reply(items?))
}

use cryptiom_constants::backend::gateway::identity_api::PING_BODY;


async fn dm_inbox<S: IdentityStore + 'static>(State(st): St<S>, Query(p): Query<DmPage>, headers: HeaderMap) -> Api<Response> {
    dm_list(st, p, headers, false).await
}

async fn dm_requests<S: IdentityStore + 'static>(State(st): St<S>, Query(p): Query<DmPage>, headers: HeaderMap) -> Api<Response> {
    dm_list(st, p, headers, true).await
}

async fn dm_purge<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let (v, _) = parse(&body, &[0])?;
    let up_to = Reader::new(&v, &[0]).and_then(|r| r.u64(0)).map_err(bad)?;
    let svc = st.svc.clone();
    let n = blocking(move || svc.dm_purge(&token, up_to)).await?;
    Ok(ok(StatusCode::OK, Obj::new().put(0, n).build()))
}

async fn lookup<S: IdentityStore + 'static>(State(st): St<S>, Path(handle): Path<String>, headers: HeaderMap) -> Api<Response> {
    let (token, svc) = (bearer(&headers)?, st.svc.clone());
    let account = blocking(move || svc.lookup_handle(&token, &handle)).await?;
    Ok(ok(StatusCode::OK, Obj::new().put(0, account.issuer.as_bytes()).put(1, account.subject.as_bytes()).build()))
}

async fn handle_of<S: IdentityStore + 'static>(State(st): St<S>, Path((issuer, subject)): Path<(String, String)>, headers: HeaderMap) -> Api<Response> {
    let token = bearer(&headers)?;
    let account = AccountRef::new(IssuerId::from_bytes(id16(&issuer)?), SubjectId::from_bytes(id16(&subject)?));
    let svc = st.svc.clone();
    let handle = blocking(move || svc.handle_of(&token, &account)).await?;
    Ok(ok(StatusCode::OK, Obj::new().put(0, handle.as_str()).build()))
}

async fn dm_accept<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (token, peer, svc) = (bearer(&headers)?, peer_account(&body)?, st.svc.clone());
    let n = blocking(move || svc.dm_accept(&token, &peer)).await?;
    Ok(ok(StatusCode::OK, Obj::new().put(0, n).build()))
}

async fn dm_decline<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (token, peer, svc) = (bearer(&headers)?, peer_account(&body)?, st.svc.clone());
    let n = blocking(move || svc.dm_decline(&token, &peer)).await?;
    Ok(ok(StatusCode::OK, Obj::new().put(0, n).build()))
}

async fn dm_block<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (token, peer, svc) = (bearer(&headers)?, peer_account(&body)?, st.svc.clone());
    blocking(move || svc.dm_block(&token, &peer)).await?;
    Ok(empty())
}

async fn dm_unblock<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let (token, peer, svc) = (bearer(&headers)?, peer_account(&body)?, st.svc.clone());
    blocking(move || svc.dm_unblock(&token, &peer)).await?;
    Ok(empty())
}

async fn dm_blocked<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap) -> Api<Response> {
    let (token, svc) = (bearer(&headers)?, st.svc.clone());
    let list = blocking(move || svc.dm_blocked(&token)).await?;
    Ok(ok(StatusCode::OK, Value::Array(list.into_iter().map(|a| Obj::new().put(0, a.issuer.as_bytes()).put(1, a.subject.as_bytes()).build()).collect())))
}

async fn dm_set_policy<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap, body: Bytes) -> Api<Response> {
    let token = bearer(&headers)?;
    let (v, _) = parse(&body, &[0])?;
    let policy = match Reader::new(&v, &[0]).and_then(|r| r.u64(0)).map_err(bad)? {
        0 => DmPolicy::Open,
        1 => DmPolicy::Requests,
        2 => DmPolicy::Closed,
        _ => return Err(perr(ErrorCode::Forbidden, "unknown dm policy")),
    };
    let svc = st.svc.clone();
    blocking(move || svc.dm_set_policy(&token, policy)).await?;
    Ok(empty())
}

async fn dm_policy<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap) -> Api<Response> {
    let (token, svc) = (bearer(&headers)?, st.svc.clone());
    let p = blocking(move || svc.dm_policy(&token)).await?;
    Ok(ok(StatusCode::OK, Obj::new().put(0, p as u8).build()))
}

/// Another Identity Server relaying a message. Authenticated by the frame's installation signature, not a session.
async fn federation_dm<S: IdentityStore + 'static>(State(st): St<S>, body: Bytes) -> Api<Response> {
    let svc = st.svc.clone();
    blocking(move || svc.dm_receive_relay(&body)).await?;
    Ok(empty())
}

async fn recover_start<S: IdentityStore + 'static>(State(st): St<S>, Extension(conn): Extension<ConnInfo>, body: Bytes) -> Api<Response> {
    let (v, _) = parse(&body, &[0, 1, 2])?;
    let r = Reader::new(&v, &[0, 1, 2]).map_err(bad)?;
    let (handle, lookup, auth) = (r.text(0).map_err(bad)?.to_owned(), r.bytes_n::<16>(1).map_err(bad)?, r.bytes_n::<32>(2).map_err(bad)?);
    let (svc, prefix) = (st.svc.clone(), conn.ip_prefix_key);
    let m = blocking(move || svc.recover_start(&handle, &lookup, &auth, prefix)).await?;
    Ok(ok(StatusCode::OK, Obj::new().put(0, m.ticket).put(1, m.wrapped_rk).put(2, m.sealed_asb).put(3, cryptiom_wire::account_to_value(&m.account)).build()))
}

async fn recover_finish<S: IdentityStore + 'static>(State(st): St<S>, body: Bytes) -> Api<Response> {
    let (v, _) = parse(&body, &[0, 1, 2, 3, 4])?;
    let r = Reader::new(&v, &[0, 1, 2, 3, 4]).map_err(bad)?;
    let ticket = r.bytes_n::<32>(0).map_err(bad)?;
    let events = bytes_list(r.array(1).map_err(bad)?)?;
    let new_password = r.bytes_n::<32>(2).map_err(bad)?;
    let (asb, vs) = (r.bytes(3).map_err(bad)?.to_vec(), verifiers(r.array(4).map_err(bad)?)?);
    let svc = st.svc.clone();
    let account = blocking(move || svc.recover_finish(&ticket, &events, &new_password, &asb, &vs)).await?;
    Ok(ok(StatusCode::OK, Obj::new().put(0, account.issuer.as_bytes()).put(1, account.subject.as_bytes()).build()))
}

fn pair_ids(id: &str, role: &str, kind: &str) -> Api<([u8; 8], cryptiom_identity_service::pairing::Role, cryptiom_identity_service::pairing::Kind)> {
    use cryptiom_identity_service::pairing::{Kind, Role};
    let id: [u8; 8] = cryptiom_core::hex::decode_array(id).ok_or_else(|| perr(ErrorCode::NotFound, "no such pairing session"))?;
    let role = match role {
        "existing" => Role::Existing,
        "new" => Role::New,
        _ => return Err(perr(ErrorCode::NotFound, "no such pairing role")),
    };
    let kind = match kind {
        "spake" => Kind::Spake,
        "confirm" => Kind::Confirm,
        "payload" => Kind::Payload,
        _ => return Err(perr(ErrorCode::NotFound, "no such pairing slot")),
    };
    Ok((id, role, kind))
}

async fn pair_open<S: IdentityStore + 'static>(State(st): St<S>, headers: HeaderMap) -> Api<Response> {
    let token = bearer(&headers)?;
    let svc = st.svc.clone();
    let id = blocking(move || svc.pair_open(&token)).await?;
    Ok(ok(StatusCode::CREATED, Obj::new().put(0, id).build()))
}

async fn pair_put<S: IdentityStore + 'static>(State(st): St<S>, Path((id, role, kind)): Path<(String, String, String)>, body: Bytes) -> Api<Response> {
    let (id, role, kind) = pair_ids(&id, &role, &kind)?;
    let svc = st.svc.clone();
    blocking(move || svc.pair_put(&id, role, kind, &body)).await?;
    Ok(ok(StatusCode::OK, Value::Map(vec![])))
}

async fn pair_get<S: IdentityStore + 'static>(State(st): St<S>, Path((id, role, kind)): Path<(String, String, String)>) -> Api<Response> {
    let (id, role, kind) = pair_ids(&id, &role, &kind)?;
    let svc = st.svc.clone();
    match blocking(move || svc.pair_get(&id, role, kind)).await? {
        Some(bytes) => Ok(cbor_response(StatusCode::OK, bytes)),
        None => Ok(cbor_response(StatusCode::NO_CONTENT, vec![])),
    }
}

async fn pair_burn<S: IdentityStore + 'static>(State(st): St<S>, Path(id): Path<String>) -> Api<Response> {
    let (id, _, _) = pair_ids(&id, "new", "spake")?;
    st.svc.pair_burn(&id);
    Ok(ok(StatusCode::OK, Value::Map(vec![])))
}

pub fn identity_router<S: IdentityStore + 'static>(state: Arc<IdentityState<S>>) -> Router {
    Router::new()
        .route("/v1/hello", get(hello::<S>))
        .route("/v1/policy", get(policy::<S>))
        .route("/v1/eula", get(crate::api::eula))
        .route("/v1/register/reserve", post(reserve::<S>))
        .route("/v1/register", post(register::<S>))
        .route("/v1/login/challenge", get(challenge::<S>))
        .route("/v1/login", post(login::<S>))
        .route("/v1/login/mfa", post(login_mfa::<S>))
        .route("/v1/login/passkey", post(login_passkey::<S>))
        .route("/v1/password", post(change_password::<S>))
        .route("/v1/account/delete", post(delete_my_account::<S>))
        .route("/v1/notes", post(note_guild::<S>).get(my_guild_notes::<S>))
        .route("/v1/notes/{guild}", axum::routing::delete(forget_guild_notes::<S>))
        .route("/v1/passkey/rp", get(passkey_rp::<S>))
        .route("/v1/credentials/passkey", post(add_passkey::<S>))
        .route("/v1/refresh", post(refresh::<S>))
        .route("/v1/access-assertion", post(assertion::<S>))
        .route("/v1/accounts/{issuer}/{subject}/log", get(account_log::<S>))
        .route("/v1/log/events", post(append_event::<S>))
        .route("/v1/vault", put(vault_put::<S>).get(vault_get::<S>))
        .route("/v1/team", get(team_list::<S>))
        .route("/v1/team/me", get(team_me::<S>))
        .route("/v1/team/users", get(team_users::<S>))
        .route("/v1/team/owner", post(team_transfer_owner::<S>))
        .route("/v1/team/pending", get(team_pending::<S>))
        .route("/v1/team/registration", get(team_registration::<S>).put(team_set_registration::<S>))
        .route("/v1/team/passkeys", get(team_passkeys::<S>).put(team_set_passkeys::<S>))
        .route("/v1/team/roles", put(team_role_save::<S>))
        .route("/v1/team/roles/{role}", axum::routing::delete(team_role_remove::<S>))
        .route("/v1/team/assign", post(team_assign::<S>))
        .route("/v1/team/invite", post(team_invite::<S>))
        .route("/v1/team/accounts/{issuer}/{subject}/{action}", post(team_account::<S>))
        .route("/v1/avatar", put(avatar_put::<S>).layer(DefaultBodyLimit::max(cryptiom_identity_service::IdentityService::<S>::MAX_AVATAR_BYTES + 1024)))
        .route("/v1/avatar/{issuer}/{subject}", get(avatar_get::<S>))
        .route("/v1/pair/open", post(pair_open::<S>))
        .route("/v1/pair/{id}/burn", post(pair_burn::<S>))
        .route("/v1/pair/{id}/{role}/{kind}", put(pair_put::<S>).get(pair_get::<S>))
        .route("/v1/dm", post(dm_send::<S>).layer(DefaultBodyLimit::max(DM_BODY)))
        .route("/v1/pings/token", post(ping_token::<S>).layer(DefaultBodyLimit::max(256)))
        .route("/v1/pings", post(ping_deliver::<S>).layer(DefaultBodyLimit::max(PING_BODY)).get(ping_list::<S>))
        .route("/v1/dm/inbox", get(dm_inbox::<S>))
        .route("/v1/dm/requests", get(dm_requests::<S>))
        .route("/v1/dm/purge", post(dm_purge::<S>))
        .route("/v1/lookup/{handle}", get(lookup::<S>))
        .route("/v1/handle/{issuer}/{subject}", get(handle_of::<S>))
        .route("/v1/dm/accept", post(dm_accept::<S>))
        .route("/v1/dm/decline", post(dm_decline::<S>))
        .route("/v1/dm/block", post(dm_block::<S>))
        .route("/v1/dm/unblock", post(dm_unblock::<S>))
        .route("/v1/dm/blocked", get(dm_blocked::<S>))
        .route("/v1/dm/policy", put(dm_set_policy::<S>).get(dm_policy::<S>))
        .route("/v1/federation/dm", post(federation_dm::<S>).layer(DefaultBodyLimit::max(DM_BODY)))
        .route("/v1/recover/start", post(recover_start::<S>))
        .route("/v1/recover/finish", post(recover_finish::<S>))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(state)
}

#[allow(dead_code)]
fn _keep(_: &[u8]) -> String {
    hex(&[])
}

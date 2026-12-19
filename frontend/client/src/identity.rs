//! Talking to an Identity Server: registration, login, sessions, and direct messages.

use cryptiom_account_keys::{AccountBinding, AccountKeyLog, DeviceKind, LogEvent};
use cryptiom_auth_recovery::{AccountSecretBundle, RecoveryKit};
use cryptiom_core::{AccountRef, DeviceId, ErrorCode, IssuerId, SubjectId, UtcMicros, InstallationId};
use cryptiom_crypto_suite::hpke;
use cryptiom_crypto_suite::passphrase::Argon2Params;
use cryptiom_crypto_suite::pow::solve_pow;
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_server_trust::verify_proof;
use cryptiom_sessions::{Token, sign_refresh};
use cryptiom_wire::error::decode_error;
use cryptiom_wire::{Obj, Value, cbor};

use crate::transport::{Response, Transport};
use crate::{ClientError, Result};

/// What an identity server's team sees of its passkey settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PasskeyPolicyView {
    pub enabled: bool,
    pub rp_id: String,
    pub origins: Vec<String>,
    /// What to offer when the team turns passkeys on: the domain of this server's address, and `https://` and that.
    pub suggested_id: String,
    pub suggested_origin: String,
}

use cryptiom_constants::frontend::client::identity::DAY_MICROS;
use cryptiom_constants::frontend::client::identity::DEVICE_CERT_DAYS;

/// What a registration is built from, whether the account is new or arrives from another server.
struct RegistrationParts<'a> {
    subject: SubjectId,
    challenge: [u8; 16],
    handle: &'a str,
    password: &'a str,
    ark: SigningKey,
    device: SigningKey,
    hpke_sk: hpke::HpkeSecretKey,
    vault_key: [u8; 32],
    log: AccountKeyLog,
}

/// Everything this device holds for one account. Persist it in the encrypted local vault; losing it
/// without a recovery kit means losing the account.
pub struct DeviceIdentity {
    pub account: AccountRef,
    pub handle: String,
    pub ark: SigningKey,
    pub device: SigningKey,
    pub device_hpke: hpke::HpkeSecretKey,
    /// Seals the account's vault entries (the list of communities). All zero when this identity predates it.
    pub vault_key: [u8; 32],
    pub log: AccountKeyLog,
    /// Shown to the person once at registration, then dropped: it is never stored on the device.
    pub recovery: Option<RecoveryKit>,
}

impl DeviceIdentity {
    /// The secrets this device must keep, for the encrypted local profile. The recovery kit is not part
    /// of it. Treat the bytes as key material.
    pub fn export(&self) -> Vec<u8> {
        let events = self.log.events().iter().map(|e| Value::Bytes(e.encode())).collect();
        let body = Obj::new()
            .put(0, self.account.issuer.as_bytes())
            .put(1, self.account.subject.as_bytes())
            .put(2, self.handle.as_str())
            .put(3, self.ark.to_bytes())
            .put(4, self.device.to_bytes())
            .put(5, *self.device_hpke.to_bytes())
            .put(9, self.vault_key)
            .put(8, Value::Array(events))
            .build();
        cbor::to_bytes(&body)
    }

    pub fn import(bytes: &[u8]) -> Result<Self> {
        let bad = |e: cryptiom_wire::WireError| ClientError::Local(format!("the saved identity is damaged: {e}"));
        let v = cbor::decode(bytes, cbor::Limits::new(1024 * 1024)).map_err(|e| ClientError::Local(e.to_string()))?;
        let r = cryptiom_wire::Reader::new(&v, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]).map_err(bad)?;
        let events = r.array(8).map_err(bad)?.iter().map(|e| LogEvent::decode(e.as_bytes().unwrap_or_default()).map_err(|e| ClientError::Local(e.to_string()))).collect::<Result<Vec<_>>>()?;
        let log = AccountKeyLog::from_events(events).map_err(|e| ClientError::Local(format!("the saved account log does not verify: {e}")))?;
        Ok(Self {
            account: AccountRef::new(IssuerId::from_bytes(r.bytes_n(0).map_err(bad)?), SubjectId::from_bytes(r.bytes_n(1).map_err(bad)?)),
            handle: r.text(2).map_err(bad)?.to_owned(),
            ark: SigningKey::from_bytes(&r.bytes_n(3).map_err(bad)?),
            device: SigningKey::from_bytes(&r.bytes_n(4).map_err(bad)?),
            device_hpke: hpke::HpkeSecretKey::from_bytes(&r.bytes_n(5).map_err(bad)?).map_err(|e| ClientError::Local(e.to_string()))?,
            vault_key: r.opt_bytes_n(9).map_err(bad)?.unwrap_or([0; 32]),
            log,
            recovery: None,
        })
    }

    pub fn device_id(&self) -> DeviceId {
        self.device.verifying_key().device_id()
    }
}

#[derive(Default)]
pub struct RegisterOptions<'a> {
    /// A realm invite code (invite-only realms).
    pub invite: Option<&'a [u8]>,
    /// Proof-of-work difficulty and Argon2 cost (open and approval realms).
    pub pow: Option<(u32, Argon2Params)>,
    /// The answers to the realm's application form, in the order of its questions (approval realms that ask any).
    pub application: &'a [String],
}

#[derive(Clone, Debug)]
pub struct Tokens {
    /// Hex of the 256-bit access token: the bearer value.
    pub access: String,
    pub access_expires_at: UtcMicros,
    pub refresh: [u8; 32],
    pub refresh_expires_at: UtcMicros,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmItem {
    pub seq: u64,
    pub sender: AccountRef,
    pub received_at: UtcMicros,
    /// The device-signed envelope; the caller verifies it against the sender's key log.
    pub envelope: Vec<u8>,
}

/// How this realm accepts new accounts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Registration {
    /// A realm invite code from an administrator is required.
    InviteOnly,
    /// Anyone may register after proof of work; an administrator must approve before they can sign in.
    /// `questions` is the application form (empty: none).
    Approval { pow_bits: u32, params: Argon2Params, questions: Vec<String> },
    /// Anyone may register after proof of work.
    Open { pow_bits: u32, params: Argon2Params },
}

/// What the realm answered to the password: a session, or a request for the account's passkey.
#[derive(Clone, Debug)]
pub enum LoginOutcome {
    Session(Tokens),
    /// The account has a passkey. The authenticator signs `challenge`; finish with [`IdentityServer::complete_passkey`].
    Passkey(PasskeyStep),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyStep {
    pub ticket: [u8; 32],
    pub challenge: [u8; 32],
    /// The account's passkeys, so the authenticator can offer the right one.
    pub credential_ids: Vec<Vec<u8>>,
}

/// A verified connection to an Identity Server.
pub struct IdentityServer<T: Transport> {
    t: T,
    pinned: VerifyingKey,
    verified_epoch: Option<u64>,
    pub installation: InstallationId,
    pub issuer: IssuerId,
    pub realm_key: VerifyingKey,
    /// The one address this realm is known by (it is hashed into the realm id, which is checked against it).
    pub realm_address: String,
    /// How hard to hash a password before sending it, as the realm asks and within what this app accepts.
    pub password_cost: cryptiom_crypto_suite::password::ClientCost,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn decode(body: &[u8]) -> Result<Value> {
    cbor::decode(body, cbor::Limits::new(8 * 1024 * 1024)).map_err(|e| ClientError::BadReply(e.to_string()))
}

fn field_bytes<const N: usize>(v: &Value, k: u64) -> Result<[u8; N]> {
    v.get(k).and_then(Value::as_bytes).and_then(|b| <[u8; N]>::try_from(b).ok()).ok_or_else(|| ClientError::BadReply(format!("field {k} is not {N} bytes")))
}

/// Text for the query part of an address: everything but letters, digits and `-._~` is written as `%XX`, so what is typed can only ever be a value.
fn percent(text: &str) -> String {
    text.bytes().map(|b| if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

fn field_u64(v: &Value, k: u64) -> Result<u64> {
    v.get(k).and_then(Value::as_u64).ok_or_else(|| ClientError::BadReply(format!("field {k} is not a number")))
}

fn field_i64(v: &Value, k: u64) -> Result<i64> {
    v.get(k).and_then(Value::as_i64).ok_or_else(|| ClientError::BadReply(format!("field {k} is not a number")))
}

/// Turns a non-success reply into a typed error.
pub(crate) fn check(r: Response, want: &[u16]) -> Result<Response> {
    if want.contains(&r.status) {
        return Ok(r);
    }
    match decode_error(&r.body) {
        Ok(e) => Err(ClientError::Server { status: r.status, code: e.code, message: e.message.unwrap_or_default() }),
        Err(_) => Err(ClientError::Server { status: r.status, code: ErrorCode::StateConflict, message: String::new() }),
    }
}

/// What the realm hands back for a recovery code: the account, a one-time ticket, the wrapped recovery key and the sealed secret bundle.
pub type RecoverStart = (AccountRef, [u8; 32], Vec<u8>, Vec<u8>);

impl<T: Transport> IdentityServer<T> {
    /// Connects and verifies the installation binding against `pinned` (the key from the invite or QR)
    /// before returning. Nothing sensitive is sent on a connection that has not passed this.
    pub fn open(mut t: T, pinned: VerifyingKey) -> Result<Self> {
        let epoch = t.connect()?;
        let r = check(t.call("GET", "/v1/hello", None, &[])?, &[200])?;
        let v = decode(&r.body)?;
        Self::finish_open(t, epoch, &v, pinned)
    }

    /// Connects to a realm known only by what it says about itself (an invite names a newcomer's home realm by address and installation id, not by key). The
    /// proof is checked against the key the realm offers; **the caller must compare [`IdentityServer::installation`] with what the invite says** before using it.
    pub fn open_offered(mut t: T) -> Result<Self> {
        let epoch = t.connect()?;
        let r = check(t.call("GET", "/v1/hello", None, &[])?, &[200])?;
        let v = decode(&r.body)?;
        let key = VerifyingKey::from_bytes(&field_bytes(&v, 7).map_err(|_| ClientError::BadReply("this realm did not offer its key".into()))?).map_err(|_| ClientError::BadReply("the key this realm offered is not valid".into()))?;
        Self::finish_open(t, epoch, &v, key)
    }

    fn finish_open(t: T, epoch: u64, v: &Value, pinned: VerifyingKey) -> Result<Self> {
        let v = v.clone();
        Self::verify_binding(&t, &pinned, &v)?;
        let installation = InstallationId::from_bytes(field_bytes(&v, 0)?);
        if installation != cryptiom_server_trust::installation_id(&pinned) {
            return Err(ClientError::WrongServer("the installation id does not match the pinned key"));
        }
        let issuer = IssuerId::from_bytes(field_bytes(&v, 3)?);
        let realm_address = v.get(5).and_then(Value::as_text).ok_or_else(|| ClientError::BadReply("the realm did not say its address".into()))?.to_owned();
        if IssuerId::from_address(&realm_address).map_err(|e| ClientError::BadReply(format!("the realm's address {realm_address:?} is not valid: {e}")))? != issuer {
            return Err(ClientError::WrongServer("the realm's id does not match the address it gives"));
        }
        let cost = v.get(6).and_then(|c| match c {
            Value::Array(items) => {
                let n = |i: usize| items.get(i).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok());
                Some(Argon2Params { memory_kib: n(0)?, iterations: n(1)?, parallelism: n(2)? })
            }
            _ => None,
        });
        let password_cost = cryptiom_crypto_suite::password::ClientCost::clamped(cost.ok_or_else(|| ClientError::BadReply("the realm did not say how to hash passwords".into()))?).map_err(|e| ClientError::WrongServer(match e { cryptiom_crypto_suite::CryptoError::Parameters(m) => m, _ => "this realm's password hashing settings are not acceptable" }))?;
        Ok(Self { t, pinned, verified_epoch: Some(epoch), installation, issuer, realm_key: VerifyingKey::from_bytes(&field_bytes(&v, 4)?).map_err(|_| ClientError::BadReply("realm key".into()))?, realm_address, password_cost })
    }

    fn verify_binding(t: &T, pinned: &VerifyingKey, hello: &Value) -> Result<()> {
        let exporter = t.exporter().ok_or_else(|| ClientError::Network("no TLS exporter".into()))?;
        let proof = Signature::from_bytes(field_bytes(hello, 1)?);
        verify_proof(pinned, &exporter, &proof).map_err(|_| ClientError::WrongServer("the binding proof does not verify"))
    }

    /// The key this connection was bound to.
    pub fn key(&self) -> VerifyingKey {
        self.pinned
    }

    /// Every call re-checks the binding if the connection was re-made.
    fn call(&mut self, method: &str, path: &str, bearer: Option<&str>, body: &[u8]) -> Result<Response> {
        let epoch = self.t.connect()?;
        if self.verified_epoch != Some(epoch) {
            let r = check(self.t.call("GET", "/v1/hello", None, &[])?, &[200])?;
            Self::verify_binding(&self.t, &self.pinned, &decode(&r.body)?)?;
            self.verified_epoch = Some(epoch);
        }
        self.t.call(method, path, bearer, body)
    }

    /// The realm's registration rules, from its public policy document. Older or minimal servers that do not
    /// say are treated as invite-only, the safe assumption.
    pub fn registration_policy(&mut self) -> Result<Registration> {
        let r = check(self.call("GET", "/v1/policy", None, &[])?, &[200])?;
        let v = decode(&r.body)?;
        let Some(reg) = v.get(8) else { return Ok(Registration::InviteOnly) };
        let mode = reg.get(0).and_then(Value::as_text).unwrap_or("invite-only");
        let n = |k: u64| reg.get(k).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).unwrap_or(0);
        let params = Argon2Params { memory_kib: n(2).clamp(8, 1024 * 1024), iterations: n(3).clamp(1, 16), parallelism: n(4).clamp(1, 16) };
        Ok(match mode {
            "open" | "public" => Registration::Open { pow_bits: n(1).min(32), params },
            "approval" => {
                let questions = match reg.get(5) {
                    Some(Value::Array(q)) => q.iter().filter_map(|q| q.as_text().map(str::to_owned)).collect(),
                    _ => vec![],
                };
                Registration::Approval { pow_bits: n(1).min(32), params, questions }
            }
            _ => Registration::InviteOnly,
        })
    }

    /// Creates an account: new keys, a key log with this device certified by the Account Root Key, a
    /// login credential, and a recovery kit. The returned identity must be saved before anything else.
    pub fn register(&mut self, handle: &str, password: &str, opts: &RegisterOptions<'_>) -> Result<DeviceIdentity> {
        let handle = handle.trim().to_lowercase();
        let handle = handle.as_str();
        let r = check(self.call("POST", "/v1/register/reserve", None, &[])?, &[200])?;
        let v = decode(&r.body)?;
        let subject = SubjectId::from_bytes(field_bytes(&v, 0)?);
        let challenge: [u8; 16] = field_bytes(&v, 1)?;
        let account = AccountRef::new(self.issuer, subject);

        let local = |e: String| ClientError::Local(e);
        let (ark, device) = (SigningKey::generate().map_err(|e| local(e.to_string()))?, SigningKey::generate().map_err(|e| local(e.to_string()))?);
        let (hpke_sk, hpke_pk) = hpke::generate_keypair();
        let now = UtcMicros::now();
        let mut log = AccountKeyLog::create(&ark, now);
        log.add_device(&ark, account, &device.verifying_key(), hpke_pk.to_bytes(), DeviceKind::Person, now, DEVICE_CERT_DAYS * DAY_MICROS).map_err(|e| local(e.to_string()))?;
        let vault_key = random32()?;
        self.finish_registration(RegistrationParts { subject, challenge, handle, password, ark, device, hpke_sk, vault_key, log }, opts)
    }

    /// Brings an existing account to this server: the same keys and the same log, which now says where the account lives. Nobody has to
    /// start over: servers and people who hold the old log can follow the move, and what the account vault holds still opens. The old server
    /// does not have to take part (or even still exist): the move is written with the account's own key.
    pub fn register_moved(&mut self, handle: &str, password: &str, from: &DeviceIdentity, opts: &RegisterOptions<'_>) -> Result<DeviceIdentity> {
        let handle = handle.trim().to_lowercase();
        let handle = handle.as_str();
        let r = check(self.call("POST", "/v1/register/reserve", None, &[])?, &[200])?;
        let v = decode(&r.body)?;
        let subject = SubjectId::from_bytes(field_bytes(&v, 0)?);
        let challenge: [u8; 16] = field_bytes(&v, 1)?;
        let account = AccountRef::new(self.issuer, subject);
        let local = |e: String| ClientError::Local(e);
        let ark = SigningKey::from_bytes(&from.ark.to_bytes());
        // A fresh device key: an encrypted channel does not accept the same key twice, and the old leaf is still in its groups.
        let device = SigningKey::generate().map_err(|e| local(e.to_string()))?;
        let (hpke_sk, hpke_pk) = hpke::generate_keypair();
        let now = UtcMicros::now();
        let mut log = from.log.clone();
        log.move_to(&ark, account, now).map_err(|e| local(e.to_string()))?;
        log.add_device(&ark, account, &device.verifying_key(), hpke_pk.to_bytes(), DeviceKind::Person, now, DEVICE_CERT_DAYS * DAY_MICROS).map_err(|e| local(e.to_string()))?;
        self.finish_registration(RegistrationParts { subject, challenge, handle, password, ark, device, hpke_sk, vault_key: from.vault_key, log }, opts)
    }

    fn finish_registration(&mut self, parts: RegistrationParts<'_>, opts: &RegisterOptions<'_>) -> Result<DeviceIdentity> {
        let RegistrationParts { subject, challenge, handle, password, ark, device, hpke_sk, vault_key, log } = parts;
        let local = |e: String| ClientError::Local(e);
        let account = AccountRef::new(self.issuer, subject);
        let verifier = self.password_verifier(handle, password)?;
        let kit = RecoveryKit::generate().map_err(|e| local(e.to_string()))?;
        let asb = AccountSecretBundle { ark_secret: ark.to_bytes(), vault_key, backup_key: random32()? };
        let verifiers = kit.verifiers().map_err(|e| local(e.to_string()))?.into_iter().map(|v| Obj::new().put(0, v.lookup).put(1, v.auth_hash).put(2, v.wrapped_rk).build()).collect();
        let mut body = Obj::new()
            .put(0, subject.as_bytes())
            .put(1, handle)
            .put(2, Value::Array(log.events().iter().map(|e| Value::Bytes(e.encode())).collect()))
            .put(3, verifier)
            .put(4, asb.seal(&kit.recovery_key).map_err(|e| local(e.to_string()))?)
            .put(5, Value::Array(verifiers));
        if let Some(code) = opts.invite {
            body = body.put(6, code);
        }
        // Registering is accepting the agreement the client showed; the server refuses any other version.
        body = body.put(8, u64::from(cryptiom_eula::VERSION));
        if !opts.application.is_empty() {
            body = body.put(9, Value::Array(opts.application.iter().map(|a| Value::Text(a.clone())).collect()));
        }
        if let Some((bits, params)) = opts.pow {
            body = body.put(7, solve_pow(&challenge, bits, params).ok_or_else(|| local("could not find a proof of work that satisfies this server (it asked for too much work)".to_owned()))?);
        }
        check(self.call("POST", "/v1/register", None, &cbor::encode(&body.build()).map_err(|e| local(e.to_string()))?)?, &[201])?;
        Ok(DeviceIdentity { account, handle: handle.into(), ark, device, device_hpke: hpke_sk, vault_key, log, recovery: Some(kit) })
    }

    fn tokens(v: &Value) -> Result<Tokens> {
        let access: [u8; 32] = field_bytes(v, 0)?;
        Ok(Tokens { access: hex(&access), access_expires_at: UtcMicros::from_unix_micros(field_i64(v, 1)?), refresh: field_bytes(v, 2)?, refresh_expires_at: UtcMicros::from_unix_micros(field_i64(v, 3)?) })
    }

    /// The hash of `password` that is sent to the realm instead of the password (see `cryptiom_crypto_suite::password`).
    /// Slow on purpose; it uses the cost this realm asked for, within the bounds this app accepts.
    pub fn password_verifier(&self, handle: &str, password: &str) -> Result<[u8; 32]> {
        cryptiom_crypto_suite::password::derive_verifier(password, &self.realm_address, handle, self.password_cost).map(|v| *v).map_err(|e| ClientError::Local(format!("hashing the password: {e}")))
    }

    /// The key that seals the account's secrets to the password (see `cryptiom_crypto_suite::password::derive_seal_key`).
    pub fn password_seal_key(&self, handle: &str, password: &str) -> Result<[u8; 32]> {
        cryptiom_crypto_suite::password::derive_seal_key(password, &self.realm_address, handle, self.password_cost).map(|k| *k).map_err(|e| ClientError::Local(format!("hashing the password: {e}")))
    }

    /// Signs in: the username and the password's verifier. An account with a passkey gets a [`LoginOutcome::Passkey`]
    /// step to finish; the password alone never opens it.
    pub fn login_with_verifier(&mut self, id: &DeviceIdentity, verifier: &[u8; 32]) -> Result<LoginOutcome> {
        self.login_as(&id.handle, &id.device_id(), verifier, None)
    }

    /// Like [`login_with_verifier`](Self::login_with_verifier) for a computer that has no identity yet, only a device key.
    pub fn login_as(&mut self, handle: &str, device: &cryptiom_core::DeviceId, verifier: &[u8; 32], enroll: Option<&VerifyingKey>) -> Result<LoginOutcome> {
        let handle = handle.trim().to_lowercase();
        let handle = handle.as_str();
        let body = Obj::new().put(0, handle).put(1, *verifier).put(2, device.as_bytes()).put_opt(3, enroll.map(|k| k.to_bytes())).build();
        let r = check(self.call("POST", "/v1/login", None, &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200])?;
        let v = decode(&r.body)?;
        if matches!(v.get(4), Some(Value::Bool(true))) {
            let credential_ids = match v.get(7) {
                Some(Value::Array(items)) => items.iter().filter_map(|i| i.as_bytes().map(<[u8]>::to_vec)).collect(),
                _ => vec![],
            };
            return Ok(LoginOutcome::Passkey(PasskeyStep { ticket: field_bytes(&v, 5)?, challenge: field_bytes(&v, 6)?, credential_ids }));
        }
        Ok(LoginOutcome::Session(Self::tokens(&v)?))
    }

    // ---- the account vault: small end-to-end encrypted records the realm keeps for you ----

    pub fn vault_entries(&mut self, access: &str) -> Result<Vec<cryptiom_account_vault::VaultEntry>> {
        let r = check(self.call("GET", "/v1/vault", Some(access), &[])?, &[200])?;
        let Value::Array(items) = decode(&r.body)? else { return Err(ClientError::BadReply("vault entries".into())) };
        items.iter().map(|i| cryptiom_account_vault::VaultEntry::decode(i.as_bytes().unwrap_or_default()).map_err(|e| ClientError::BadReply(format!("a vault entry: {e}")))).collect()
    }

    // ---- the team that runs this server ----

    /// What the signed-in account may do on this server: whether it is the owner, and its rights (bit 0 approve registrations, 1 manage
    /// accounts, 2 make registration codes, 3 manage the team, 4 administrator).
    pub fn team_me(&mut self, access: &str) -> Result<(bool, u64)> {
        let v = decode(&check(self.call("GET", "/v1/team/me", Some(access), &[])?, &[200])?.body)?;
        Ok((matches!(v.get(0), Some(Value::Bool(true))), v.get(1).and_then(Value::as_u64).unwrap_or(0)))
    }

    /// The team's roles `(id, name, rights, rank)` and who holds them `(account hex, username, role ids)`.
    #[allow(clippy::type_complexity)]
    pub fn team_list(&mut self, access: &str) -> Result<(Vec<([u8; 16], String, u64, u32)>, Vec<(String, String, Vec<[u8; 16]>)>)> {
        let Value::Array(parts) = decode(&check(self.call("GET", "/v1/team", Some(access), &[])?, &[200])?.body)? else { return Err(ClientError::BadReply("team".into())) };
        let list = |i: usize| match parts.get(i) {
            Some(Value::Array(items)) => items.clone(),
            _ => vec![],
        };
        let roles = list(1).iter().filter_map(|r| Some((field_bytes(r, 0).ok()?, r.get(1)?.as_text()?.to_owned(), r.get(2)?.as_u64()?, u32::try_from(r.get(3)?.as_u64()?).ok()?))).collect();
        let members = list(2)
            .iter()
            .filter_map(|m| {
                let (issuer, subject): ([u8; 16], [u8; 16]) = (field_bytes(m, 0).ok()?, field_bytes(m, 1).ok()?);
                let held = match m.get(3) {
                    Some(Value::Array(ids)) => ids.iter().filter_map(|i| i.as_bytes().and_then(|b| <[u8; 16]>::try_from(b).ok())).collect(),
                    _ => vec![],
                };
                Some((hex(&[issuer, subject].concat()), m.get(2)?.as_text()?.to_owned(), held))
            })
            .collect();
        Ok((roles, members))
    }

    /// Makes a role (`id` None) or changes one. Returns its id.
    pub fn team_save_role(&mut self, access: &str, id: Option<[u8; 16]>, name: &str, rights: u64, rank: u32) -> Result<[u8; 16]> {
        let body = Obj::new().put_opt(0, id).put(1, name).put(2, rights).put(3, u64::from(rank)).build();
        let v = decode(&check(self.call("PUT", "/v1/team/roles", Some(access), &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200])?.body)?;
        match &v {
            Value::Array(a) => a.first().and_then(Value::as_bytes).and_then(|b| <[u8; 16]>::try_from(b).ok()).ok_or_else(|| ClientError::BadReply("role id".into())),
            _ => Err(ClientError::BadReply("role id".into())),
        }
    }

    pub fn team_remove_role(&mut self, access: &str, id: &[u8; 16]) -> Result<()> {
        check(self.call("DELETE", &format!("/v1/team/roles/{}", hex(id)), Some(access), &[])?, &[200]).map(|_| ())
    }

    /// Gives a role to an account (hex issuer and subject, 64 characters), or takes it away.
    pub fn team_assign(&mut self, access: &str, account: AccountRef, role: &[u8; 16], on: bool) -> Result<()> {
        let body = Obj::new().put(0, account.issuer.as_bytes()).put(1, account.subject.as_bytes()).put(2, role).put(3, on).build();
        check(self.call("POST", "/v1/team/assign", Some(access), &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200]).map(|_| ())
    }

    /// A page of the accounts on the server, newest first: those whose name contains `query` and, if given, in one state (`active`, `suspended`, `deleted`, `pending`).
    /// Returns how many match in all, and the page as `(account, username, state, created in Unix microseconds, is the owner)`.
    #[allow(clippy::type_complexity)]
    pub fn team_users(&mut self, access: &str, query: &str, status: &str, offset: u64, limit: u64) -> Result<(u64, Vec<(AccountRef, String, String, i64, bool)>)> {
        let path = format!("/v1/team/users?q={}&status={status}&offset={offset}&limit={limit}", percent(query));
        let Value::Array(parts) = decode(&check(self.call("GET", &path, Some(access), &[])?, &[200])?.body)? else { return Err(ClientError::BadReply("users".into())) };
        let total = parts.first().and_then(Value::as_u64).unwrap_or(0);
        let rows = match parts.get(1) {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(|u| {
                    let who = AccountRef::new(IssuerId::from_bytes(field_bytes(u, 0).ok()?), SubjectId::from_bytes(field_bytes(u, 1).ok()?));
                    Some((who, u.get(2)?.as_text()?.to_owned(), u.get(3)?.as_text()?.to_owned(), u.get(4).and_then(Value::as_i64).unwrap_or(0), matches!(u.get(5), Some(Value::Bool(true)))))
                })
                .collect(),
            _ => vec![],
        };
        Ok((total, rows))
    }

    /// Hands the server to another account. Only the owner can.
    pub fn team_transfer_owner(&mut self, access: &str, account: AccountRef) -> Result<()> {
        let body = Obj::new().put(0, account.issuer.as_bytes()).put(1, account.subject.as_bytes()).build();
        check(self.call("POST", "/v1/team/owner", Some(access), &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200]).map(|_| ())
    }

    /// Leaves a note at an account's identity server (this one): the guild can be found at `link`. For those on this server only.
    pub fn note_guild(&mut self, access: &str, account: AccountRef, guild: &[u8; 16], link: &str) -> Result<()> {
        let body = Obj::new().put(0, account.issuer.as_bytes()).put(1, account.subject.as_bytes()).put(2, guild).put(3, link).build();
        check(self.call("POST", "/v1/notes", Some(access), &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200]).map(|_| ())
    }

    /// What was left at this server for the signed-in account: `(guild, link, when)`, newest first.
    pub fn guild_notes(&mut self, access: &str) -> Result<Vec<([u8; 16], String, i64)>> {
        let Value::Array(items) = decode(&check(self.call("GET", "/v1/notes", Some(access), &[])?, &[200])?.body)? else { return Err(ClientError::BadReply("notes".into())) };
        Ok(items.iter().filter_map(|n| Some((field_bytes(n, 0).ok()?, n.get(1)?.as_text()?.to_owned(), n.get(2).and_then(Value::as_i64).unwrap_or(0)))).collect())
    }

    /// Takes the notes about one guild away: this account has found it.
    pub fn forget_guild_notes(&mut self, access: &str, guild: &[u8; 16]) -> Result<()> {
        check(self.call("DELETE", &format!("/v1/notes/{}", hex(guild)), Some(access), &[])?, &[200]).map(|_| ())
    }

    /// Ends the signed-in account for good. The password is asked for again.
    pub fn delete_account(&mut self, access: &str, current: &[u8; 32]) -> Result<()> {
        let body = Obj::new().put(0, *current).build();
        check(self.call("POST", "/v1/account/delete", Some(access), &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200]).map(|_| ())
    }

    /// `suspend`, `unsuspend`, `delete`, `approve` or `reject`, on one account.
    pub fn team_act(&mut self, access: &str, account: AccountRef, action: &str) -> Result<()> {
        check(self.call("POST", &format!("/v1/team/accounts/{}/{}/{action}", hex(account.issuer.as_bytes()), hex(account.subject.as_bytes())), Some(access), &[])?, &[200]).map(|_| ())
    }

    /// Registrations waiting for approval: `(account, username, answers to the application form)`.
    pub fn team_pending(&mut self, access: &str) -> Result<Vec<(AccountRef, String, Vec<String>)>> {
        let Value::Array(items) = decode(&check(self.call("GET", "/v1/team/pending", Some(access), &[])?, &[200])?.body)? else { return Err(ClientError::BadReply("pending".into())) };
        Ok(items
            .iter()
            .filter_map(|i| {
                let answers = match i.get(4) {
                    Some(Value::Array(a)) => a.iter().filter_map(|a| a.as_text().map(str::to_owned)).collect(),
                    _ => vec![],
                };
                Some((AccountRef::new(IssuerId::from_bytes(field_bytes(i, 0).ok()?), SubjectId::from_bytes(field_bytes(i, 1).ok()?)), i.get(2)?.as_text()?.to_owned(), answers))
            })
            .collect())
    }

    /// How people may register now (`invite-only`, `public` or `approval`) and the application form's questions.
    pub fn team_registration(&mut self, access: &str) -> Result<(String, Vec<String>)> {
        let v = decode(&check(self.call("GET", "/v1/team/registration", Some(access), &[])?, &[200])?.body)?;
        let mode = v.get(0).and_then(Value::as_text).ok_or_else(|| ClientError::BadReply("registration mode".into()))?.to_owned();
        let questions = match v.get(1) {
            Some(Value::Array(q)) => q.iter().filter_map(|q| q.as_text().map(str::to_owned)).collect(),
            _ => vec![],
        };
        Ok((mode, questions))
    }

    /// Changes how people may register, and the application form (no questions: no form).
    pub fn team_set_registration(&mut self, access: &str, mode: &str, questions: &[String]) -> Result<()> {
        let body = Obj::new().put(0, mode).put(1, Value::Array(questions.iter().map(|q| Value::Text(q.clone())).collect())).build();
        check(self.call("PUT", "/v1/team/registration", Some(access), &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200]).map(|_| ())
    }

    /// Whether passkeys are on for this server, for which relying-party id and origins, and the id and origin to suggest (from the server's own address).
    pub fn team_passkeys(&mut self, access: &str) -> Result<PasskeyPolicyView> {
        let v = decode(&check(self.call("GET", "/v1/team/passkeys", Some(access), &[])?, &[200])?.body)?;
        let text = |key: u64| v.get(key).and_then(Value::as_text).map(str::to_owned).unwrap_or_default();
        let origins = match v.get(2) {
            Some(Value::Array(o)) => o.iter().filter_map(|o| o.as_text().map(str::to_owned)).collect(),
            _ => vec![],
        };
        Ok(PasskeyPolicyView { enabled: matches!(v.get(0), Some(Value::Bool(true))), rp_id: text(1), origins, suggested_id: text(3), suggested_origin: text(4) })
    }

    /// Turns passkeys on or off for this server, or changes their relying-party id and accepted origins.
    pub fn team_set_passkeys(&mut self, access: &str, enabled: bool, rp_id: &str, origins: &[String]) -> Result<()> {
        let body = Obj::new().put(0, enabled).put(1, rp_id).put(2, Value::Array(origins.iter().map(|o| Value::Text(o.clone())).collect())).build();
        check(self.call("PUT", "/v1/team/passkeys", Some(access), &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200]).map(|_| ())
    }

    /// A registration code good for `days` days and `uses` uses (0 for either: no end date, no limit on people). It is shown once; the server keeps only its hash.
    pub fn team_invite(&mut self, access: &str, days: u32, uses: u32) -> Result<String> {
        let body = Obj::new().put(0, u64::from(days)).put(1, u64::from(uses)).build();
        let v = decode(&check(self.call("POST", "/v1/team/invite", Some(access), &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200])?.body)?;
        match &v {
            Value::Array(a) => a.first().and_then(Value::as_text).map(str::to_owned).ok_or_else(|| ClientError::BadReply("code".into())),
            _ => Err(ClientError::BadReply("code".into())),
        }
    }

    /// Stores an entry if the realm still holds version `expected` (or none, for a first write).
    pub fn vault_put(&mut self, access: &str, entry: &cryptiom_account_vault::VaultEntry, expected: Option<u64>) -> Result<()> {
        let body = Obj::new().put(0, entry.encode()).put_opt(1, expected).build();
        check(self.call("PUT", "/v1/vault", Some(access), &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200]).map(|_| ())
    }

    /// Keeps `picture` as this account's picture on its realm, where other people of the realm can fetch it. `None` removes it.
    pub fn put_avatar(&mut self, access: &str, picture: Option<&[u8]>) -> Result<()> {
        check(self.call("PUT", "/v1/avatar", Some(access), picture.unwrap_or_default())?, &[204]).map(|_| ())
    }

    /// Someone's picture from this realm (only people of this realm are held here).
    pub fn avatar_of(&mut self, access: &str, who: &AccountRef) -> Result<Vec<u8>> {
        Ok(check(self.call("GET", &format!("/v1/avatar/{}/{}", hex(who.issuer.as_bytes()), hex(who.subject.as_bytes())), Some(access), &[])?, &[200])?.body)
    }

    // ---- recovery: getting back in with a recovery code when no computer is left ----

    /// Step one: presents a recovery code (as the lookup tag and auth value derived from it) and gets the sealed keys and a
    /// one-time ticket. A code works once.
    pub fn recover_start(&mut self, handle: &str, lookup: &[u8; 16], auth: &[u8; 32]) -> Result<RecoverStart> {
        let handle = handle.trim().to_lowercase();
        let handle = handle.as_str();
        let body = Obj::new().put(0, handle).put(1, *lookup).put(2, *auth).build();
        let r = check(self.call("POST", "/v1/recover/start", None, &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200]).map_err(|e| match e {
            ClientError::Server { code: ErrorCode::Unauthenticated, .. } => ClientError::Local("that recovery code is not right, or was already used".into()),
            ClientError::Server { code: ErrorCode::RateLimited, .. } => ClientError::Local("too many recovery attempts for this account; wait an hour before trying again".into()),
            other => other,
        })?;
        let v = decode(&r.body)?;
        let account = cryptiom_wire::account_from_value(v.get(3).ok_or_else(|| ClientError::BadReply("recovery account".into()))?, 3).map_err(|e| ClientError::BadReply(e.to_string()))?;
        let wrapped = v.get(1).and_then(Value::as_bytes).ok_or_else(|| ClientError::BadReply("wrapped key".into()))?.to_vec();
        let sealed = v.get(2).and_then(Value::as_bytes).ok_or_else(|| ClientError::BadReply("sealed bundle".into()))?.to_vec();
        Ok((account, field_bytes(&v, 0)?, wrapped, sealed))
    }

    /// Step two: the ARK-signed log events (rotation, new computer, revocations, kit replaced), the new password's
    /// verifier, the new sealed bundle and the new kit's verifiers.
    pub fn recover_finish(&mut self, ticket: &[u8; 32], events: &[Vec<u8>], new_verifier: &[u8; 32], sealed_asb: &[u8], verifiers: Vec<Value>) -> Result<()> {
        let body = Obj::new().put(0, *ticket).put(1, Value::Array(events.iter().map(|e| Value::Bytes(e.clone())).collect())).put(2, *new_verifier).put(3, sealed_asb).put(4, Value::Array(verifiers)).build();
        check(self.call("POST", "/v1/recover/finish", None, &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200]).map(|_| ())
    }

    // ---- adding a device (pairing relay) ----

    /// Opens a pairing session for the signed-in account and returns its 8-byte id.
    pub fn pair_open(&mut self, access: &str) -> Result<[u8; 8]> {
        let r = check(self.call("POST", "/v1/pair/open", Some(access), &[])?, &[201])?;
        field_bytes(&decode(&r.body)?, 0)
    }

    /// Writes one slot of a pairing session (`role` is `existing` or `new`, `kind` is `spake`, `confirm` or `payload`).
    /// No session is needed: the new device only knows the id and the code.
    pub fn pair_put(&mut self, id: &[u8; 8], role: &str, kind: &str, bytes: &[u8]) -> Result<()> {
        check(self.call("PUT", &format!("/v1/pair/{}/{role}/{kind}", hex(id)), None, bytes)?, &[200]).map(|_| ())
    }

    /// Reads one slot; `None` until the other side has written it.
    pub fn pair_get(&mut self, id: &[u8; 8], role: &str, kind: &str) -> Result<Option<Vec<u8>>> {
        let r = self.call("GET", &format!("/v1/pair/{}/{role}/{kind}", hex(id)), None, &[])?;
        if r.status == 204 {
            return Ok(None);
        }
        Ok(Some(check(r, &[200])?.body))
    }

    /// Ends a pairing session (a wrong code, or giving up).
    pub fn pair_burn(&mut self, id: &[u8; 8]) {
        let _ = self.call("POST", &format!("/v1/pair/{}/burn", hex(id)), None, &[]);
    }

    /// Appends an event the account root key signed to the account's log.
    pub fn append_log_event(&mut self, access: &str, event: &[u8]) -> Result<()> {
        check(self.call("POST", "/v1/log/events", Some(access), event)?, &[200]).map(|_| ())
    }

    /// The relying party id and the origins this realm accepts for passkeys, or an error saying it has them switched off.
    pub fn passkey_relying_party(&mut self) -> Result<(String, Vec<String>)> {
        let r = check(self.call("GET", "/v1/passkey/rp", None, &[])?, &[200]).map_err(|e| match e {
            ClientError::Server { status: 404, .. } => ClientError::Local("this server has passkeys switched off; ask its operator to enable them".into()),
            other => other,
        })?;
        let v = decode(&r.body)?;
        let id = v.get(0).and_then(Value::as_text).ok_or_else(|| ClientError::BadReply("passkey relying party id".into()))?.to_owned();
        let origins = match v.get(1) {
            Some(Value::Array(items)) => items.iter().filter_map(|o| o.as_text().map(str::to_owned)).collect(),
            _ => vec![],
        };
        Ok((id, origins))
    }

    /// A fresh one-use challenge from the realm (for making or using a passkey).
    pub fn login_challenge(&mut self) -> Result<[u8; 32]> {
        let r = check(self.call("GET", "/v1/login/challenge", None, &[])?, &[200])?;
        field_bytes(&decode(&r.body)?, 0)
    }

    /// Adds the passkey the authenticator just made to the signed-in account. `challenge` is the one it was made for.
    pub fn add_passkey(&mut self, access: &str, challenge: &[u8; 32], client_data_json: &[u8], attestation_object: &[u8]) -> Result<Vec<u8>> {
        let body = Obj::new().put(0, *challenge).put(1, client_data_json).put(2, attestation_object).build();
        let r = check(self.call("POST", "/v1/credentials/passkey", Some(access), &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[201])?;
        decode(&r.body)?.get(0).and_then(Value::as_bytes).map(<[u8]>::to_vec).ok_or_else(|| ClientError::BadReply("credential id".into()))
    }

    /// Signs in with a password and fails with a clear message if the account also needs its passkey (use
    /// [`login_with_verifier`](Self::login_with_verifier) to handle that step).
    pub fn login(&mut self, id: &DeviceIdentity, password: &str) -> Result<Tokens> {
        let verifier = self.password_verifier(&id.handle, password)?;
        match self.login_with_verifier(id, &verifier)? {
            LoginOutcome::Session(t) => Ok(t),
            LoginOutcome::Passkey(_) => Err(ClientError::Local("this account is protected by a passkey; finish signing in with it".into())),
        }
    }

    /// Finishes a sign-in with the authenticator's answer to the challenge in `step`.
    pub fn complete_passkey(&mut self, step: &PasskeyStep, credential_id: &[u8], client_data_json: &[u8], authenticator_data: &[u8], signature: &[u8]) -> Result<Tokens> {
        let body = Obj::new().put(0, step.ticket).put(1, credential_id).put(2, client_data_json).put(3, authenticator_data).put(4, signature).build();
        let r = check(self.call("POST", "/v1/login/mfa", None, &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200])?;
        Self::tokens(&decode(&r.body)?)
    }

    /// Signs in with a passkey alone (no username, no password): see `IdentityService::login_passkey`. Returns the tokens and
    /// the username of the account the passkey belongs to.
    pub fn login_with_passkey_alone(&mut self, challenge: &[u8; 32], signed: &crate::passkeys::SignedPasskey, device: &cryptiom_core::DeviceId, enroll: Option<&VerifyingKey>) -> Result<(Tokens, String)> {
        let body = Obj::new().put(0, *challenge).put(1, signed.credential_id.as_slice()).put(2, signed.client_data_json.as_slice()).put(3, signed.authenticator_data.as_slice()).put(4, signed.signature.as_slice()).put(5, device.as_bytes()).put_opt(6, enroll.map(|k| k.to_bytes())).build();
        let r = check(self.call("POST", "/v1/login/passkey", None, &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200])?;
        let v = decode(&r.body)?;
        let handle = v.get(8).and_then(Value::as_text).ok_or_else(|| ClientError::BadReply("the account's username".into()))?.to_owned();
        Ok((Self::tokens(&v)?, handle))
    }

    /// Changes the account password. Needs the current one again; other sessions are ended.
    pub fn change_password(&mut self, access: &str, current: &[u8; 32], new: &[u8; 32]) -> Result<()> {
        let body = Obj::new().put(0, *current).put(1, *new).build();
        check(self.call("POST", "/v1/password", Some(access), &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200])?;
        Ok(())
    }

    /// Rotates the session. The old refresh token stops working; reusing it would end the whole session family.
    pub fn refresh(&mut self, id: &DeviceIdentity, tokens: &Tokens) -> Result<Tokens> {
        let nonce: [u8; 16] = cryptiom_crypto_suite::random::array().map_err(|e| ClientError::Local(e.to_string()))?;
        let token = Token(tokens.refresh);
        let sig = sign_refresh(&id.device, &token, &nonce);
        let body = Obj::new().put(0, tokens.refresh).put(1, nonce).put(2, sig.to_bytes()).build();
        let r = check(self.call("POST", "/v1/refresh", None, &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200])?;
        Self::tokens(&decode(&r.body)?)
    }

    /// A realm-signed assertion for one Guild Server connection (RFC 0001 section 8.3).
    pub fn access_assertion(&mut self, access: &str, guild_nonce: &[u8; 32]) -> Result<Vec<u8>> {
        let body = cbor::encode(&Obj::new().put(0, *guild_nonce).build()).map_err(|e| ClientError::Local(e.to_string()))?;
        let r = check(self.call("POST", "/v1/access-assertion", Some(access), &body)?, &[200])?;
        decode(&r.body)?.get(0).and_then(Value::as_bytes).map(<[u8]>::to_vec).ok_or_else(|| ClientError::BadReply("assertion".into()))
    }

    /// Another account's key log, checked against this realm's signed binding and replayed locally.
    /// Only accounts of this server's own realm can be resolved here.
    pub fn account_log(&mut self, account: &AccountRef) -> Result<AccountKeyLog> {
        if account.issuer != self.issuer {
            return Err(ClientError::Local("that account belongs to another realm".into()));
        }
        let r = check(self.call("GET", &format!("/v1/accounts/{}/{}/log", hex(account.issuer.as_bytes()), hex(account.subject.as_bytes())), None, &[])?, &[200])?;
        let v = decode(&r.body)?;
        let binding = AccountBinding::decode(v.get(0).and_then(Value::as_bytes).ok_or_else(|| ClientError::BadReply("binding".into()))?).map_err(|e| ClientError::BadReply(e.to_string()))?;
        binding.verify(&self.realm_key).map_err(|_| ClientError::WrongServer("the account binding is not signed by this realm"))?;
        let Some(Value::Array(items)) = v.get(1) else { return Err(ClientError::BadReply("log".into())) };
        let events = items.iter().map(|i| LogEvent::decode(i.as_bytes().unwrap_or_default()).map_err(|e| ClientError::BadReply(e.to_string()))).collect::<Result<Vec<_>>>()?;
        let log = AccountKeyLog::from_events(events).map_err(|e| ClientError::BadReply(format!("the account log does not verify: {e}")))?;
        if binding.account != *account || binding.genesis_hash != log.genesis_hash() {
            return Err(ClientError::WrongServer("the binding is for a different log"));
        }
        Ok(log)
    }

    // ---- pings ------------------------------------------------------------------------------------

    /// The token this realm made for `guild`, which the guild's server needs in order to ping this account.
    pub fn ping_token(&mut self, access: &str, guild: &cryptiom_core::GuildId) -> Result<[u8; 32]> {
        let body = cbor::encode(&Obj::new().put(0, guild.as_bytes().as_slice()).build()).map_err(|e| ClientError::Local(e.to_string()))?;
        let r = check(self.call("POST", "/v1/pings/token", Some(access), &body)?, &[200])?;
        decode(&r.body)?.get(0).and_then(Value::as_bytes).and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or_else(|| ClientError::BadReply("ping token".into()))
    }

    /// The pings that arrived after `after`. `wait_secs` (at most 30) holds the call open for one to arrive, and while it is held this
    /// account counts as online unless `visible` is false.
    pub fn pings(&mut self, access: &str, after: u64, wait_secs: u64, visible: bool) -> Result<Vec<cryptiom_pings::Queued>> {
        let status = if visible { 0 } else { 3 };
        let r = check(self.call("GET", &format!("/v1/pings?after={after}&wait={wait_secs}&status={status}"), Some(access), &[])?, &[200])?;
        cryptiom_pings::queued_from_value(&decode(&r.body)?).map_err(|e| ClientError::BadReply(format!("pings: {e}")))
    }

    // ---- direct messages ------------------------------------------------------------------------

    /// Sends a device-signed envelope. Returns whether it was delivered (`true`) or queued for another realm.
    pub fn dm_send(&mut self, access: &str, envelope: &[u8]) -> Result<bool> {
        let r = check(self.call("POST", "/v1/dm", Some(access), envelope)?, &[200])?;
        Ok(field_u64(&decode(&r.body)?, 0)? == 0)
    }

    fn dm_list(&mut self, path: &str, access: &str, after: u64, wait_secs: u64) -> Result<Vec<DmItem>> {
        let r = check(self.call("GET", &format!("{path}?after={after}&wait={wait_secs}"), Some(access), &[])?, &[200])?;
        let Value::Array(items) = decode(&r.body)? else { return Err(ClientError::BadReply("not a list".into())) };
        items
            .iter()
            .map(|i| {
                Ok(DmItem {
                    seq: field_u64(i, 0)?,
                    sender: AccountRef::new(IssuerId::from_bytes(field_bytes(i, 1)?), SubjectId::from_bytes(field_bytes(i, 2)?)),
                    received_at: UtcMicros::from_unix_micros(field_i64(i, 4)?),
                    envelope: i.get(5).and_then(Value::as_bytes).map(<[u8]>::to_vec).ok_or_else(|| ClientError::BadReply("envelope".into()))?,
                })
            })
            .collect()
    }

    /// Messages from people you have accepted. `wait_secs` (at most 30) holds the call open for new mail.
    pub fn dm_inbox(&mut self, access: &str, after: u64, wait_secs: u64) -> Result<Vec<DmItem>> {
        self.dm_list("/v1/dm/inbox", access, after, wait_secs)
    }

    /// Messages from people you have not accepted yet.
    pub fn dm_requests(&mut self, access: &str, after: u64, wait_secs: u64) -> Result<Vec<DmItem>> {
        self.dm_list("/v1/dm/requests", access, after, wait_secs)
    }

    /// Finds a person of this realm by username.
    pub fn lookup(&mut self, access: &str, handle: &str) -> Result<AccountRef> {
        let r = check(self.call("GET", &format!("/v1/lookup/{handle}"), Some(access), &[])?, &[200])?;
        let v = decode(&r.body)?;
        Ok(AccountRef::new(IssuerId::from_bytes(field_bytes(&v, 0)?), SubjectId::from_bytes(field_bytes(&v, 1)?)))
    }

    /// The username of someone in this realm (for member lists).
    pub fn handle_of(&mut self, access: &str, account: &AccountRef) -> Result<String> {
        let r = check(self.call("GET", &format!("/v1/handle/{}/{}", hex(account.issuer.as_bytes()), hex(account.subject.as_bytes())), Some(access), &[])?, &[200])?;
        decode(&r.body)?.get(0).and_then(Value::as_text).map(str::to_owned).ok_or_else(|| ClientError::BadReply("handle".into()))
    }

    /// Blocks someone on the realm: their messages to you are refused, and they are told so.
    pub fn dm_block(&mut self, access: &str, who: &AccountRef) -> Result<()> {
        let body = Obj::new().put(0, who.issuer.as_bytes()).put(1, who.subject.as_bytes()).build();
        check(self.call("POST", "/v1/dm/block", Some(access), &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200]).map(|_| ())
    }

    pub fn dm_unblock(&mut self, access: &str, who: &AccountRef) -> Result<()> {
        let body = Obj::new().put(0, who.issuer.as_bytes()).put(1, who.subject.as_bytes()).build();
        check(self.call("POST", "/v1/dm/unblock", Some(access), &cbor::encode(&body).map_err(|e| ClientError::Local(e.to_string()))?)?, &[200]).map(|_| ())
    }

    pub fn dm_decline(&mut self, access: &str, sender: &AccountRef) -> Result<()> {
        let body = cbor::encode(&Obj::new().put(0, sender.issuer.as_bytes()).put(1, sender.subject.as_bytes()).build()).map_err(|e| ClientError::Local(e.to_string()))?;
        check(self.call("POST", "/v1/dm/decline", Some(access), &body)?, &[200]).map(|_| ())
    }

    /// Deletes delivered messages up to `up_to` from the server's mailbox, once this device has stored them.
    pub fn dm_purge(&mut self, access: &str, up_to: u64) -> Result<()> {
        let body = cbor::encode(&Obj::new().put(0, up_to).build()).map_err(|e| ClientError::Local(e.to_string()))?;
        check(self.call("POST", "/v1/dm/purge", Some(access), &body)?, &[200]).map(|_| ())
    }

    pub fn dm_accept(&mut self, access: &str, sender: &AccountRef) -> Result<()> {
        let body = cbor::encode(&Obj::new().put(0, sender.issuer.as_bytes()).put(1, sender.subject.as_bytes()).build()).map_err(|e| ClientError::Local(e.to_string()))?;
        check(self.call("POST", "/v1/dm/accept", Some(access), &body)?, &[200]).map(|_| ())
    }
}

fn random32() -> Result<[u8; 32]> {
    cryptiom_crypto_suite::random::array().map_err(|e| ClientError::Local(e.to_string()))
}

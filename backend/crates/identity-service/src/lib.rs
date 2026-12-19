//! The Identity Server's logic, independent of any transport.
//!
//! RFC 0001 sections 7, 8 and 13. The service stores and serves each account's key log but cannot
//! write to it: every appended event must already carry the ARK's signature, and this code only
//! verifies and persists. There is deliberately **no** operation that replaces a credential, an ARK,
//! or a recovery kit on a user's behalf; administrators can suspend or delete and nothing else
//! (section 7.6). A user who loses every device and every code loses the account.
//!
//! Sign-in is a username and a password, plus a passkey when the account has one (owner decision). The realm never
//! sees a password: the client sends a hash of it, and the realm stores a salted hash of that (see
//! `cryptiom_crypto_suite::password`). Sessions last by refresh token, which only the device's own key can use.

use cryptiom_core::MutexExt;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub mod dm;
pub mod notes;
pub mod pairing;
pub mod passkeys;
pub mod pings;
pub mod registration;
pub mod removal;
pub mod team;

use cryptiom_account_keys::{AccountBinding, AccountKeyLog, EventBody, LogEvent};
use cryptiom_account_vault::{DEFAULT_QUOTA_BYTES, VaultEntry};
use cryptiom_auth_native::ChallengeIssuer;
use cryptiom_auth_recovery::Verifier;
use cryptiom_core::{AccountRef, DeviceId, ErrorCode, InstallationId, IssuerId, ProtocolError, SubjectId, UtcMicros};
use cryptiom_crypto_suite::hash::sha256;
use cryptiom_crypto_suite::passphrase::Argon2Params;
use cryptiom_crypto_suite::password::StoredPassword;
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_crypto_suite::random;
use cryptiom_rate_limit::{Limit, RateLimiter};
use cryptiom_sessions::{AccessAssertion, AccountStatus as AssertStatus, Assurance, SessionInfo, SessionManager, Token, Tokens};
use cryptiom_storage::{AccountRecord, AccountStatus, Credential, CredentialKind, IdentityStore, RealmRecord, RecoveryUpdate, StoreError, TeamRole};

/// What the authenticator returned for a login.
pub struct PasskeyAssertion<'a> {
    pub client_data_json: &'a [u8],
    pub authenticator_data: &'a [u8],
    pub signature: &'a [u8],
}

pub type Clock = Arc<dyn Fn() -> UtcMicros + Send + Sync>;

/// Who may register (RFC 0001 section 8.5).
#[derive(Clone, Debug)]
pub enum RegistrationPolicy {
    /// Single-use realm invite codes issued by realm admins. Default for personal and small-community profiles.
    InviteOnly,
    /// Argon2id proof of work plus a per-IP-prefix daily cap.
    Open { pow_bits: u32, pow_params: Argon2Params, per_prefix_per_day: u32 },
    /// Registration waits in an admin queue; the account cannot log in until approved. Requests need the
    /// same proof of work as open registration so the queue cannot be flooded for free.
    Approval { pow_bits: u32, pow_params: Argon2Params, per_prefix_per_day: u32, max_pending: usize },
}

/// How passwords are hashed (see `cryptiom_crypto_suite::password`).
#[derive(Clone, Copy, Debug)]
pub struct PasswordConfig {
    /// The cost clients use to hash a password before sending it. Published in the realm's hello.
    pub client_cost: Argon2Params,
    /// The cost the realm uses to hash what it receives, paid on every login attempt.
    pub stored_cost: Argon2Params,
}

impl Default for PasswordConfig {
    fn default() -> Self {
        Self { client_cost: cryptiom_crypto_suite::password::DEFAULT_CLIENT_COST, stored_cost: cryptiom_crypto_suite::password::STORED_COST }
    }
}

pub struct IdentityConfig {
    pub password: PasswordConfig,
    /// The one address this realm is known by, chosen by its operator from the addresses people can reach it at
    /// (a DNS name is best). It is the realm's identity: it is hashed into every account's id, so it cannot change
    /// once accounts exist. Several access addresses may reach the realm; only this one names it.
    pub realm_address: String,
    pub realm_key: SigningKey,
    pub installation: InstallationId,
    pub policy: RegistrationPolicy,
}

fn perr(code: ErrorCode, msg: &str) -> ProtocolError {
    ProtocolError { message: Some(msg.to_owned()), ..ProtocolError::new(code) }
}
fn store_err(e: StoreError) -> ProtocolError {
    perr(e.code(), &e.to_string())
}

/// What a client sends to finish registration.
pub struct Registration {
    pub subject: SubjectId,
    pub handle: String,
    /// `[genesis, device_add]`, signed by the ARK. The certificate names the reserved account.
    pub log_events: Vec<Vec<u8>>,
    /// The device-side hash of the account password (`derive_verifier`). The password itself is never sent.
    pub password_verifier: [u8; 32],
    pub sealed_asb: Vec<u8>,
    pub verifiers: Vec<Verifier>,
    pub realm_invite_code: Option<Vec<u8>>,
    pub pow_nonce: Option<Vec<u8>>,
    /// The version of the End User License Agreement the person accepted. An account is only made for the current one.
    pub eula_version: u32,
    /// What the person answered to the server's application questions, in order (empty when it asks none).
    pub application: Vec<String>,
    /// Keyed HMAC of the client's IP prefix, never the address itself (section 8.5).
    pub ip_prefix_key: [u8; 16],
}

pub struct RecoveryMaterial {
    /// Whose account this is (the person typed a username, and needs the number to fetch the account's log).
    pub account: AccountRef,
    pub ticket: [u8; 32],
    pub wrapped_rk: Vec<u8>,
    pub sealed_asb: Vec<u8>,
}

struct Reservation {
    expires_at: UtcMicros,
    pow_challenge: [u8; 16],
}

struct Ticket {
    account: AccountRef,
    expires_at: UtcMicros,
}

pub use cryptiom_constants::backend::identity_service::PASSWORD_CREDENTIAL_ID;
use cryptiom_constants::backend::identity_service::MFA_TTL;
use cryptiom_constants::backend::identity_service::MAX_PENDING_MFA;

/// A password that was right for an account that has a passkey: waiting for the passkey.
struct PendingMfa {
    account: AccountRef,
    device: DeviceId,
    enroll: Option<VerifyingKey>,
    challenge: [u8; 32],
    expires_at: UtcMicros,
}

/// What the passkey step needs from the realm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MfaRequest {
    /// Presented back with the assertion; works once.
    pub ticket: [u8; 32],
    /// The authenticator signs this.
    pub challenge: [u8; 32],
    /// The account's passkeys, so the authenticator can pick one.
    pub credential_ids: Vec<Vec<u8>>,
}

/// The answer to the password step.
pub enum PasswordLogin {
    /// No passkey on the account: signed in.
    Session(SessionInfo, Tokens),
    /// A passkey is required next.
    Mfa(MfaRequest),
}

use cryptiom_constants::backend::identity_service::RESERVATION_TTL;
use cryptiom_constants::backend::identity_service::TICKET_TTL;
use cryptiom_constants::backend::identity_service::ASSERTION_TTL;

pub struct IdentityService<S> {
    /// The code the first account has to present, while the server has none. See [`IdentityService::arm_setup_code`].
    setup_code: Mutex<Option<String>>,
    store: Arc<S>,
    cfg: IdentityConfig,
    issuer: IssuerId,
    clock: Clock,
    sessions: Mutex<SessionManager>,
    challenges: Mutex<ChallengeIssuer>,
    reservations: Mutex<HashMap<SubjectId, Reservation>>,
    tickets: Mutex<HashMap<[u8; 32], Ticket>>,
    mfa: Mutex<HashMap<[u8; 32], PendingMfa>>,
    limiter: Mutex<RateLimiter<(u8, [u8; 16])>>,
    pairing: pairing::PairingRelay,
    federation: std::sync::OnceLock<dm::Federation>,
    dm_listener: std::sync::OnceLock<dm::Listener>,
    /// The relying party passkeys are scoped to, or none when passkeys are off. The team can change it while the server runs (see `passkey_policy`).
    passkeys: std::sync::RwLock<Option<cryptiom_auth_passkey::RelyingParty>>,
    /// What guild servers have told each person (see `pings`).
    pings: pings::Mailboxes,
}

fn valid_handle(h: &str) -> bool {
    (3..=32).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

impl<S: IdentityStore> IdentityService<S> {
    pub fn new(store: Arc<S>, cfg: IdentityConfig, clock: Clock) -> Result<Self, ProtocolError> {
        let public_key = cfg.realm_key.verifying_key().to_bytes();
        // One realm per service instance; its id comes from its address, so a restart finds the same realm.
        let realm_address = cryptiom_core::normalize_realm_address(&cfg.realm_address).map_err(|m| perr(ErrorCode::Forbidden, &format!("realm_address: {m}")))?;
        let issuer = IssuerId::from_address(&realm_address).map_err(|m| perr(ErrorCode::Forbidden, m))?;
        let cfg = IdentityConfig { realm_address, ..cfg };
        if let Some(existing) = store.only_realm().map_err(store_err)?
            && existing.issuer != issuer
        {
            return Err(perr(ErrorCode::Forbidden, "this database belongs to a realm with a different address: the realm address cannot change once accounts exist"));
        }
        match store.realm(&issuer).map_err(store_err)? {
            Some(r) if r.public_key == public_key => {}
            Some(_) => return Err(perr(ErrorCode::Forbidden, "stored realm key differs from the configured key")),
            None => store.create_realm(&RealmRecord { issuer, public_key }).map_err(store_err)?,
        }
        Ok(Self {
            setup_code: Mutex::new(None),
            store,
            cfg,
            issuer,
            clock,
            sessions: Mutex::new(SessionManager::default()),
            challenges: Mutex::new(ChallengeIssuer::default()),
            reservations: Mutex::new(HashMap::new()),
            tickets: Mutex::new(HashMap::new()),
            mfa: Mutex::new(HashMap::new()),
            limiter: Mutex::new(RateLimiter::default()),
            pairing: pairing::PairingRelay::default(),
            federation: std::sync::OnceLock::new(),
            dm_listener: std::sync::OnceLock::new(),
            passkeys: std::sync::RwLock::new(None),
            pings: Default::default(),
        })
    }

    pub fn issuer(&self) -> IssuerId {
        self.issuer
    }

    /// This realm's canonical address (normalised).
    pub fn realm_address(&self) -> &str {
        &self.cfg.realm_address
    }

    /// `/v1/realm`: the descriptor a Guild Server pins.
    pub fn realm_public_key(&self) -> VerifyingKey {
        self.cfg.realm_key.verifying_key()
    }

    fn now(&self) -> UtcMicros {
        (self.clock)()
    }

    fn rate(&self, op: u8, key: [u8; 16], limit: Limit) -> Result<(), ProtocolError> {
        self.limiter.lock_or_recover().check_all(self.now().as_unix_micros(), &(op, key), &[((op, key), limit)]).map_err(|d| ProtocolError { retry_after_ms: Some(d.retry_after_ms), ..perr(ErrorCode::RateLimited, "rate limited") })
    }

    fn load_log(&self, account: &AccountRef) -> Result<AccountKeyLog, ProtocolError> {
        let raw = self.store.account_log(account).map_err(store_err)?;
        if raw.is_empty() {
            return Err(perr(ErrorCode::NotFound, "unknown account"));
        }
        let events = raw.iter().map(|b| LogEvent::decode(b)).collect::<Result<Vec<_>, _>>().map_err(|e| perr(ErrorCode::Forbidden, &format!("stored log is corrupt: {e}")))?;
        AccountKeyLog::from_events(events).map_err(|e| perr(ErrorCode::Forbidden, &format!("stored log does not verify: {e}")))
    }

    fn account_by_handle(&self, handle: &str) -> Result<(AccountRef, AccountRecord), ProtocolError> {
        let handle = handle.to_lowercase();
        let handle = handle.as_str();
        let rec = self.store.account_by_handle(&self.issuer, handle).map_err(store_err)?.ok_or_else(|| perr(ErrorCode::Unauthenticated, "unknown account or credential"))?;
        Ok((AccountRef::new(self.issuer, rec.subject), rec))
    }

    // ---- registration (section 8.5) ----------------------------------------------------------

    /// A random 64-bit account number not used by an existing account or a pending reservation.
    fn fresh_subject(&self) -> Result<SubjectId, ProtocolError> {
        for _ in 0..16 {
            let s = SubjectId::random();
            let taken = self.reservations.lock_or_recover().contains_key(&s) || !self.store.account_log(&AccountRef::new(self.issuer, s)).map_err(store_err)?.is_empty();
            if !taken {
                return Ok(s);
            }
        }
        Err(perr(ErrorCode::StateConflict, "could not find a free account number"))
    }

    /// Phase 1: reserve an account id (the device certificate must name it) and get a PoW challenge.
    pub fn reserve_account(&self) -> Result<(SubjectId, [u8; 16]), ProtocolError> {
        let subject = self.fresh_subject()?;
        let challenge: [u8; 16] = random::array().map_err(|_| perr(ErrorCode::Forbidden, "no randomness"))?;
        let mut r = self.reservations.lock_or_recover();
        let now = self.now();
        r.retain(|_, v| v.expires_at > now);
        r.insert(subject, Reservation { expires_at: UtcMicros::from_unix_micros(now.as_unix_micros() + RESERVATION_TTL), pow_challenge: challenge });
        Ok((subject, challenge))
    }

    /// Makes a server that has no accounts yet ask for a one-time **setup code** before it makes the first one, whatever its registration
    /// policy. The code is random, never expires by the clock, and stops working the moment the first account exists (that account becomes
    /// the owner); from then on the policy decides, and with invite-only registration the owner has to make a code before anyone else can
    /// join. Returns the code for the operator's console, or `None` when the server already has accounts. Asked again before the first
    /// account exists (a restart), it makes a fresh code and the old one stops working.
    pub fn arm_setup_code(&self) -> Result<Option<String>, ProtocolError> {
        if self.store.account_count().map_err(store_err)? > 0 || self.store.team_owner(&self.issuer).map_err(store_err)?.is_some() {
            *self.setup_code.lock_or_recover() = None;
            return Ok(None);
        }
        let raw: [u8; 12] = random::array().map_err(|_| perr(ErrorCode::Forbidden, "no randomness"))?;
        let hex = cryptiom_core::hex::encode(&raw);
        let code = hex.as_bytes().chunks(6).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join("-");
        *self.setup_code.lock_or_recover() = Some(code.clone());
        Ok(Some(code))
    }

    /// Whether the server is still waiting for its first account (and so for the setup code).
    pub fn awaiting_first_account(&self) -> bool {
        self.setup_code.lock_or_recover().is_some()
    }

    /// Phase 2: verify everything and create the account. Every account must start with a public-key
    /// credential and a recovery kit; there is no email or phone to fall back on.
    pub fn register(&self, req: Registration) -> Result<AccountRef, ProtocolError> {
        // While the server waits for its first account, the setup code is the only way in. It is taken for the attempt (so two people
        // cannot both use it) and put back if the attempt fails.
        let held = {
            let mut slot = self.setup_code.lock_or_recover();
            match slot.as_deref() {
                None => None,
                Some(code) if req.realm_invite_code.as_deref() == Some(code.as_bytes()) => slot.take(),
                Some(_) => return Err(perr(ErrorCode::Forbidden, "this server is new: its first account needs the setup code shown in the server's console")),
            }
        };
        let setup = held.is_some();
        let result = self.register_account(req, setup);
        if result.is_err() && held.is_some() {
            *self.setup_code.lock_or_recover() = held;
        }
        result
    }

    fn register_account(&self, req: Registration, setup: bool) -> Result<AccountRef, ProtocolError> {
        // Usernames are not case sensitive: Sturdyfool10 and sturdyfool10 are the same account, stored in lower case.
        let req = Registration { handle: req.handle.to_lowercase(), ..req };
        if req.eula_version != cryptiom_eula::VERSION {
            return Err(perr(ErrorCode::Forbidden, &format!("the End User License Agreement (version {}) has to be accepted to make an account", cryptiom_eula::VERSION)));
        }
        let now = self.now();
        let reservation = self.reservations.lock_or_recover().remove(&req.subject).filter(|r| r.expires_at > now).ok_or_else(|| perr(ErrorCode::Forbidden, "unknown or expired reservation"))?;
        if !valid_handle(&req.handle) {
            return Err(perr(ErrorCode::Forbidden, "usernames are 3-32 characters: letters, digits, _ and - (capitals are allowed and treated as lower case)"));
        }
        if req.verifiers.is_empty() {
            return Err(perr(ErrorCode::Forbidden, "a recovery kit is required: it is the only way back into an account whose password is lost"));
        }
        let policy = self.registration_policy()?;
        match &policy {
            // The setup code was the proof of the first account: no other code or proof of work on top of it.
            _ if setup => {}
            RegistrationPolicy::InviteOnly => {
                let code = req.realm_invite_code.as_deref().ok_or_else(|| perr(ErrorCode::Forbidden, "this realm is invite-only"))?;
                if !self.store.consume_realm_invite(&self.issuer, &sha256(code), now).map_err(store_err)? {
                    return Err(perr(ErrorCode::Forbidden, "invalid or used invite code"));
                }
            }
            RegistrationPolicy::Open { pow_bits, pow_params, per_prefix_per_day } | RegistrationPolicy::Approval { pow_bits, pow_params, per_prefix_per_day, .. } => {
                let nonce = req.pow_nonce.as_deref().ok_or_else(|| perr(ErrorCode::Forbidden, "proof of work required"))?;
                if !pow_ok(&reservation.pow_challenge, nonce, *pow_bits, *pow_params) {
                    return Err(perr(ErrorCode::Forbidden, "proof of work is insufficient"));
                }
                // The cap counts registrations that got this far, not failed attempts.
                self.rate(1, req.ip_prefix_key, Limit::new(*per_prefix_per_day, 86_400, *per_prefix_per_day))?;
            }
        }
        let pending = matches!(policy, RegistrationPolicy::Approval { .. });
        if let RegistrationPolicy::Approval { max_pending, .. } = &policy
            && !setup
        {
            if self.store.pending_accounts(&self.issuer).map_err(store_err)?.len() >= *max_pending {
                return Err(perr(ErrorCode::RateLimited, "the approval queue is full; try again later"));
            }
            self.check_application(&req.application)?;
        }

        // The client-built log must be valid and the certificate must name exactly the reserved account.
        let account = AccountRef::new(self.issuer, req.subject);
        let events = req.log_events.iter().map(|b| LogEvent::decode(b)).collect::<Result<Vec<_>, _>>().map_err(|e| perr(ErrorCode::InvalidSignature, &e.to_string()))?;
        let log = AccountKeyLog::from_events(events).map_err(|e| perr(ErrorCode::InvalidSignature, &e.to_string()))?;
        // A log that moved here carries its earlier life, so certificates from before the move name the old account; they
        // are kept as history. At least one certificate must name this account, and without a move none may name another.
        let arrived = log.moved_to() == Some(account);
        if log.devices().all(|d| d.cert.account != account) || (!arrived && log.devices().any(|d| d.cert.account != account)) {
            return Err(perr(ErrorCode::Forbidden, "device certificates must name the reserved account"));
        }
        let binding = AccountBinding::issue(&self.cfg.realm_key, account, log.genesis_hash());
        let rec = AccountRecord { subject: req.subject, handle: req.handle, status: if pending { AccountStatus::Pending } else { AccountStatus::Active }, created_at: now };
        // The store keeps the whole log: genesis first (created with the account), the rest appended.
        self.store.create_account(&self.issuer, &rec, req.log_events.first().ok_or_else(|| perr(ErrorCode::Forbidden, "a registration must include the account log's genesis event"))?, &binding.encode()).map_err(|e| match e {
            StoreError::Conflict(_) => perr(ErrorCode::StateConflict, "handle is taken"),
            other => store_err(other),
        })?;
        for (i, ev) in req.log_events.iter().enumerate().skip(1) {
            self.store.append_account_log(&account, ev, i as u64).map_err(store_err)?;
        }
        self.store.add_credential(&account, &self.password_credential(&req.password_verifier, now)?).map_err(store_err)?;
        self.store.put_recovery_kit(&account, &req.sealed_asb, &req.verifiers).map_err(store_err)?;
        // The first person to register runs the server. They are never left waiting in their own approval queue.
        // Every code made before the admin existed (an operator's, by hand or by script) dies with this: from here the admin makes the codes.
        if setup {
            self.store.clear_realm_invites(&self.issuer).map_err(store_err)?;
        }
        if self.store.team_claim_owner(&account).map_err(store_err)? && pending {
            self.store.set_status(&account, AccountStatus::Active).map_err(store_err)?;
        } else if pending && !req.application.is_empty() {
            self.store.set_setting(&registration::answers_key(&account), Some(req.application.join("\n").as_bytes())).map_err(store_err)?;
        }
        Ok(account)
    }

    /// Realm admins issue single-use invite codes (the store keeps only hashes).
    pub fn create_realm_invite(&self, code: &[u8], expires_at: UtcMicros, uses: u32) -> Result<(), ProtocolError> {
        self.store.create_realm_invite(&self.issuer, &sha256(code), expires_at, uses).map_err(store_err)
    }

    // ---- login and sessions (section 8) --------------------------------------------------------

    pub fn login_challenge(&self) -> Result<[u8; 32], ProtocolError> {
        self.challenges.lock_or_recover().issue(self.now()).map_err(|e| perr(ErrorCode::Forbidden, &e.to_string()))
    }

    /// The stored form of an account password: a salted hash of the verifier the client computed.
    fn password_credential(&self, verifier: &[u8; 32], now: UtcMicros) -> Result<Credential, ProtocolError> {
        let stored = StoredPassword::create(verifier, self.cfg.password.stored_cost).map_err(|e| perr(ErrorCode::Forbidden, &format!("could not hash the password: {e}")))?;
        Ok(Credential { id: PASSWORD_CREDENTIAL_ID.to_vec(), kind: CredentialKind::Password, data: stored.as_bytes().to_vec(), user_verification: false, created_at: now })
    }

    /// The device-side hashing cost this realm asks clients to use (published in its hello).
    pub fn password_client_cost(&self) -> Argon2Params {
        self.cfg.password.client_cost
    }

    /// First step of signing in: the username and the password's verifier. A wrong password, an unknown username and a
    /// locked-out username all answer the same way and take the same time, so the answer reveals nothing about which
    /// usernames exist. With a passkey on the account the answer is [`PasswordLogin::Mfa`], and the session starts
    /// only after [`login_mfa`](Self::login_mfa). `device` must be certified in the account's log.
    pub fn login_password(&self, handle: &str, verifier: &[u8; 32], device: &DeviceId) -> Result<PasswordLogin, ProtocolError> {
        self.login_password_as(handle, verifier, device, None)
    }

    /// Like [`login_password`](Self::login_password). `enroll` is the key of a computer that is not on the account yet and is
    /// signing in only to be added (it must match `device`): the session is bound to that key, so the computer can refresh it,
    /// read the account vault and ask for its certificate to be recorded. Nothing else changes: the password (and the
    /// passkey, if any) is still required, and other servers will not accept the computer until its certificate is in the log.
    pub fn login_password_as(&self, handle: &str, verifier: &[u8; 32], device: &DeviceId, enroll: Option<&VerifyingKey>) -> Result<PasswordLogin, ProtocolError> {
        let handle = handle.to_lowercase();
        let handle = handle.as_str();
        let now = self.now();
        // Attempts are counted per username, so guessing one account's password is slow whoever is guessing.
        self.rate(5, cryptiom_core::prefix(&sha256(handle.as_bytes())), Limit::new(10, 600, 10))?;
        let wrong = || perr(ErrorCode::Unauthenticated, "wrong username or password");
        let Some(rec) = self.store.account_by_handle(&self.issuer, handle).map_err(store_err)? else {
            StoredPassword::dummy_verify(verifier, self.cfg.password.stored_cost);
            return Err(wrong());
        };
        let account = AccountRef::new(self.issuer, rec.subject);
        let credentials = self.store.credentials(&account).map_err(store_err)?;
        let Some(stored) = credentials.iter().find(|c| c.kind == CredentialKind::Password) else {
            StoredPassword::dummy_verify(verifier, self.cfg.password.stored_cost);
            return Err(wrong());
        };
        let matches = StoredPassword::from_bytes(&stored.data).and_then(|s| s.verify(verifier)).map_err(|e| perr(ErrorCode::Forbidden, &format!("this account's password record cannot be read ({e}); the operator may need to restore it from a backup")))?;
        if !matches {
            return Err(wrong());
        }
        // Only now, with the password right, say anything about the account.
        if rec.status != AccountStatus::Active {
            return Err(perr(ErrorCode::Forbidden, "this account is not active (it is waiting for approval, or was suspended)"));
        }
        let passkeys: Vec<Vec<u8>> = credentials.iter().filter(|c| c.kind == CredentialKind::Passkey).map(|c| c.id.clone()).collect();
        if passkeys.is_empty() {
            let (info, tokens) = self.open_session(account, device, enroll, false, now)?;
            return Ok(PasswordLogin::Session(info, tokens));
        }
        // The account has a passkey, so the password alone is not enough. If passkeys were switched off on this server
        // after the account added one, refuse rather than quietly letting the password through.
        self.passkey_rp().map_err(|_| perr(ErrorCode::Forbidden, "this account is protected by a passkey, but this server has passkeys switched off; ask its operator to enable them again"))?;
        let challenge = self.login_challenge()?;
        let ticket: [u8; 32] = random::array().map_err(|e| perr(ErrorCode::Forbidden, &format!("could not make a sign-in ticket: {e}")))?;
        let mut pending = self.mfa.lock_or_recover();
        pending.retain(|_, p| p.expires_at > now);
        if pending.len() >= MAX_PENDING_MFA {
            return Err(perr(ErrorCode::RateLimited, "too many sign-ins are waiting for their passkey; try again in a few minutes"));
        }
        pending.insert(sha256(&ticket), PendingMfa { account, device: *device, enroll: enroll.copied(), challenge, expires_at: UtcMicros::from_unix_micros(now.as_unix_micros() + MFA_TTL) });
        Ok(PasswordLogin::Mfa(MfaRequest { ticket, challenge, credential_ids: passkeys }))
    }

    /// Signs in with a passkey alone, no username and no password: the authenticator holds the account (it is a discoverable
    /// credential), the realm finds the account from the credential's id, and the passkey has to have been unlocked with its
    /// PIN or fingerprint, which is what makes it two factors by itself. Returns the account's username so the app can say who
    /// signed in. Like the password path, `enroll` lets a computer that is not on the account yet sign in to be added.
    #[allow(clippy::too_many_arguments)]
    pub fn login_passkey(&self, challenge: &[u8; 32], credential_id: &[u8], assertion: &PasskeyAssertion<'_>, device: &DeviceId, enroll: Option<&VerifyingKey>) -> Result<(String, SessionInfo, Tokens), ProtocolError> {
        let now = self.now();
        let rp = self.passkey_rp()?;
        // Counted per credential, so a stolen credential id cannot be used to flood one account, and per realm for unknown ids.
        self.rate(7, cryptiom_core::prefix(&sha256(credential_id)), Limit::new(20, 600, 20))?;
        self.challenges.lock_or_recover().consume(challenge, now).map_err(|_| perr(ErrorCode::Unauthenticated, "the passkey challenge expired; start the sign-in again"))?;
        let unknown = || perr(ErrorCode::Unauthenticated, "this passkey is not on any account on this server");
        let accounts = self.store.accounts_by_passkey(&self.issuer, credential_id).map_err(store_err)?;
        let account = match accounts.as_slice() {
            [one] => *one,
            [] => return Err(unknown()),
            _ => return Err(perr(ErrorCode::Forbidden, "more than one account on this server holds that passkey id, so it cannot be used to sign in alone; use a username and password")),
        };
        let cred = self.store.credentials(&account).map_err(store_err)?.into_iter().find(|c| c.id == credential_id && c.kind == CredentialKind::Passkey).ok_or_else(unknown)?;
        let stored = cryptiom_auth_passkey::StoredPasskey::decode(&cred.data).map_err(|e| perr(ErrorCode::Forbidden, &format!("the stored passkey cannot be read: {e}")))?;
        let outcome = cryptiom_auth_passkey::verify_assertion(&rp, challenge, &stored, assertion.client_data_json, assertion.authenticator_data, assertion.signature).map_err(|e| perr(ErrorCode::Unauthenticated, &e.to_string()))?;
        if !outcome.user_verified {
            return Err(perr(ErrorCode::Unauthenticated, "signing in with a passkey alone needs the passkey unlocked with its PIN or fingerprint; enter the key's PIN when asked, or sign in with your username and password"));
        }
        let updated = cryptiom_auth_passkey::StoredPasskey { sign_count: outcome.new_sign_count, ..stored }.encode();
        if !self.store.replace_credential_data(&account, credential_id, &cred.data, &updated).map_err(store_err)? {
            return Err(perr(ErrorCode::Unauthenticated, "the passkey was used at the same moment elsewhere (a copied passkey?)"));
        }
        let rec = self.store.account(&account.issuer, &account.subject).map_err(store_err)?.ok_or_else(unknown)?;
        if rec.status != AccountStatus::Active {
            return Err(perr(ErrorCode::Forbidden, "this account is not active (it is waiting for approval, or was suspended)"));
        }
        let (info, tokens) = self.open_session(account, device, enroll, true, now)?;
        Ok((rec.handle, info, tokens))
    }

    /// Second step, for an account with a passkey: the authenticator signed `authenticator_data || SHA-256(client_data_json)`
    /// over the challenge from [`login_password`](Self::login_password). The ticket works once; a failed attempt burns
    /// it, and the person starts again from the password.
    pub fn login_mfa(&self, ticket: &[u8; 32], credential_id: &[u8], assertion: &PasskeyAssertion<'_>) -> Result<(SessionInfo, Tokens), ProtocolError> {
        let now = self.now();
        let rp = self.passkey_rp()?;
        let pending = self.mfa.lock_or_recover().remove(&sha256(ticket)).filter(|p| p.expires_at > now).ok_or_else(|| perr(ErrorCode::Unauthenticated, "this sign-in expired or was already used; enter the password again"))?;
        self.challenges.lock_or_recover().consume(&pending.challenge, now).map_err(|_| perr(ErrorCode::Unauthenticated, "the passkey challenge expired; enter the password again"))?;
        let cred = self.store.credentials(&pending.account).map_err(store_err)?.into_iter().find(|c| c.id == credential_id && c.kind == CredentialKind::Passkey).ok_or_else(|| perr(ErrorCode::Unauthenticated, "that passkey is not on this account"))?;
        let stored = cryptiom_auth_passkey::StoredPasskey::decode(&cred.data).map_err(|e| perr(ErrorCode::Forbidden, &format!("the stored passkey cannot be read: {e}")))?;
        let outcome = cryptiom_auth_passkey::verify_assertion(&rp, &pending.challenge, &stored, assertion.client_data_json, assertion.authenticator_data, assertion.signature).map_err(|e| perr(ErrorCode::Unauthenticated, &e.to_string()))?;
        // Advance the counter atomically; if another sign-in raced us with the same counter, refuse (cloned credential).
        let updated = cryptiom_auth_passkey::StoredPasskey { sign_count: outcome.new_sign_count, ..stored }.encode();
        if !self.store.replace_credential_data(&pending.account, credential_id, &cred.data, &updated).map_err(store_err)? {
            return Err(perr(ErrorCode::Unauthenticated, "the passkey was used at the same moment elsewhere (a copied passkey?)"));
        }
        self.open_session(pending.account, &pending.device, pending.enroll.as_ref(), outcome.user_verified, now)
    }

    /// Changes the signed-in account's password. The current password is required again, so a stolen session cannot
    /// lock the owner out. Other sessions are ended.
    pub fn change_password(&self, access: &Token, current: &[u8; 32], new: &[u8; 32]) -> Result<(), ProtocolError> {
        let info = self.authenticate(access)?;
        self.rate(5, cryptiom_core::prefix(&sha256(info.account.subject.as_bytes())), Limit::new(10, 600, 10))?;
        let creds = self.store.credentials(&info.account).map_err(store_err)?;
        let old = creds.iter().find(|c| c.kind == CredentialKind::Password).ok_or_else(|| perr(ErrorCode::NotFound, "this account has no password to change"))?;
        let ok = StoredPassword::from_bytes(&old.data).and_then(|s| s.verify(current)).map_err(|e| perr(ErrorCode::Forbidden, &format!("the stored password cannot be read: {e}")))?;
        if !ok {
            return Err(perr(ErrorCode::Unauthenticated, "the current password is wrong"));
        }
        let fresh = self.password_credential(new, self.now())?;
        if !self.store.replace_credential_data(&info.account, &old.id, &old.data, &fresh.data).map_err(store_err)? {
            return Err(perr(ErrorCode::StateConflict, "the password was changed at the same moment elsewhere; try again"));
        }
        self.sessions.lock_or_recover().revoke_account_except(&info.account, &info.device);
        Ok(())
    }

    fn open_session(&self, account: AccountRef, device: &DeviceId, enroll: Option<&VerifyingKey>, user_verified: bool, now: UtcMicros) -> Result<(SessionInfo, Tokens), ProtocolError> {
        let log = self.load_log(&account)?;
        let device_key = match (log.active_device(device, now), enroll) {
            (Ok(cert), _) => cert.verifying_key().map_err(|e| perr(ErrorCode::Forbidden, &e.to_string()))?,
            // A computer being added: only if the key really is the one the id names, and it was never on the account (a
            // revoked or expired computer does not get back in this way).
            (Err(_), Some(key)) if key.device_id() == *device && log.devices().all(|d| d.cert.device_id != *device) => *key,
            // A computer whose certificate ran out a while ago (it was off) may sign in with its password so it can renew the certificate: never one that was revoked, and
            // not one that has been out of date for years. Every guild server still holds the old certificate to its dates until the renewal is in the log.
            (Err(cryptiom_account_keys::AccountKeyError::CertExpired), _) => match log.device(device) {
                Some(entry) if entry.revoked_at.is_none() && now.since(entry.cert.expires_at) <= cryptiom_constants::backend::identity_service::certs::EXPIRED_SIGN_IN_GRACE_MICROS => entry.cert.verifying_key().map_err(|e| perr(ErrorCode::Forbidden, &e.to_string()))?,
                _ => return Err(perr(ErrorCode::Unauthenticated, "device certificate is not valid at this time")),
            },
            (Err(e), _) => return Err(perr(ErrorCode::Unauthenticated, &e.to_string())),
        };
        let assurance = if user_verified { Assurance::A2 } else { Assurance::A1 };
        let (_, tokens) = self.sessions.lock_or_recover().issue(account, device_key, assurance, now).map_err(|e| perr(ErrorCode::Forbidden, &e.to_string()))?;
        let info = self.sessions.lock_or_recover().authenticate(&tokens.access, now).map_err(|e| perr(ErrorCode::InvalidSession, &e.to_string()))?;
        Ok((info, tokens))
    }

    // ---- passkeys (WebAuthn, browser or native platform API) ----

    /// Turns passkeys on for this realm. Call once at start-up with the relying-party id and every accepted origin.
    pub fn enable_passkeys(&self, rp: cryptiom_auth_passkey::RelyingParty) {
        *self.passkeys.write().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(rp);
    }

    /// `(rp_id, origins)` for clients deciding whether this realm offers passkeys.
    pub fn passkey_relying_party(&self) -> Option<cryptiom_auth_passkey::RelyingParty> {
        self.passkeys.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    fn passkey_rp(&self) -> Result<cryptiom_auth_passkey::RelyingParty, ProtocolError> {
        self.passkey_relying_party().ok_or_else(|| perr(ErrorCode::Forbidden, "passkeys are not enabled on this server"))
    }

    /// Adds a passkey to the signed-in account. `challenge` came from [`login_challenge`](Self::login_challenge).
    /// Attestation is ignored: only the key is kept.
    pub fn add_passkey(&self, access: &Token, challenge: &[u8; 32], client_data_json: &[u8], attestation_object: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        let info = self.authenticate(access)?;
        let rp = self.passkey_rp()?;
        self.challenges.lock_or_recover().consume(challenge, self.now()).map_err(|_| perr(ErrorCode::Unauthenticated, "bad challenge"))?;
        let reg = cryptiom_auth_passkey::verify_registration(&rp, challenge, client_data_json, attestation_object).map_err(|e| perr(ErrorCode::Forbidden, &e.to_string()))?;
        let credential = Credential { id: reg.credential_id.clone(), kind: CredentialKind::Passkey, data: reg.passkey.encode(), user_verification: reg.user_verified, created_at: self.now() };
        self.add_credential_checked(&info.account, &credential)?;
        Ok(reg.credential_id)
    }

    pub fn authenticate(&self, access: &Token) -> Result<SessionInfo, ProtocolError> {
        self.sessions.lock_or_recover().authenticate(access, self.now()).map_err(|e| perr(ErrorCode::InvalidSession, &e.to_string()))
    }

    /// Rotates tokens. Reuse of a rotated token revokes the whole family (the caller notifies the account's devices).
    pub fn refresh(&self, refresh: &Token, nonce: &[u8; 16], sig: &Signature) -> Result<Tokens, ProtocolError> {
        self.sessions.lock_or_recover().refresh(refresh, nonce, sig, self.now()).map_err(|e| perr(ErrorCode::InvalidSession, &e.to_string()))
    }

    /// An audience-less, realm-signed statement for one Guild Server connection (section 8.3). The
    /// Identity Server never learns which server the user is visiting.
    pub fn access_assertion(&self, access: &Token, guild_nonce: [u8; 32]) -> Result<AccessAssertion, ProtocolError> {
        let info = self.authenticate(access)?;
        let rec = self.store.account(&info.account.issuer, &info.account.subject).map_err(store_err)?.ok_or_else(|| perr(ErrorCode::NotFound, "unknown account"))?;
        let status = match rec.status {
            AccountStatus::Active => AssertStatus::Active,
            _ => return Err(perr(ErrorCode::Forbidden, "account is not active")),
        };
        AccessAssertion::issue(&self.cfg.realm_key, info.account, info.device, info.assurance, status, self.now(), ASSERTION_TTL, guild_nonce).map_err(|e| perr(ErrorCode::Forbidden, &e.to_string()))
    }

    // ---- key log and vault ---------------------------------------------------------------------

    /// What a Guild Server or a contact fetches: the binding and every event. Public by design; the log is signed and hash-chained.
    pub fn account_log(&self, account: &AccountRef) -> Result<(Vec<u8>, Vec<Vec<u8>>, bool), ProtocolError> {
        let binding = self.store.account_binding(account).map_err(store_err)?.ok_or_else(|| perr(ErrorCode::NotFound, "unknown account"))?;
        let record = self.store.account(&account.issuer, &account.subject).map_err(store_err)?.ok_or_else(|| perr(ErrorCode::NotFound, "unknown account"))?;
        Ok((binding, self.store.account_log(account).map_err(store_err)?, record.status == AccountStatus::Active))
    }

    /// Appends an ARK-signed event. The service verifies it extends the current log and cannot create or
    /// alter one: the signatures are the user's. Revoking a device ends its sessions immediately.
    pub fn append_log_event(&self, access: &Token, event: &[u8]) -> Result<cryptiom_core::Head, ProtocolError> {
        let info = self.authenticate(access)?;
        self.append_verified(&info.account, event)
    }

    fn append_verified(&self, account: &AccountRef, event: &[u8]) -> Result<cryptiom_core::Head, ProtocolError> {
        let mut log = self.load_log(account)?;
        let ev = LogEvent::decode(event).map_err(|e| perr(ErrorCode::InvalidSignature, &e.to_string()))?;
        let seq = ev.seq;
        let revoked = if let EventBody::DeviceRevoke { device_id } = &ev.body { Some(*device_id) } else { None };
        if let EventBody::DeviceAdd { cert } = &ev.body
            && cert.account != *account
        {
            return Err(perr(ErrorCode::Forbidden, "certificate names another account"));
        }
        log.append(ev).map_err(|e| perr(ErrorCode::InvalidSignature, &e.to_string()))?;
        self.store.append_account_log(account, event, seq).map_err(store_err)?;
        if let Some(d) = revoked {
            self.sessions.lock_or_recover().revoke_device(&d);
        }
        Ok(log.head())
    }

    pub fn vault_put(&self, access: &Token, entry: &VaultEntry, expected: Option<u64>) -> Result<(), ProtocolError> {
        let info = self.authenticate(access)?;
        let log = self.load_log(&info.account)?;
        let key = log.active_device(&info.device, self.now()).map_err(|e| perr(ErrorCode::Unauthenticated, &e.to_string()))?.verifying_key().map_err(|e| perr(ErrorCode::Forbidden, &e.to_string()))?;
        entry.verify_signature(&key).map_err(|_| perr(ErrorCode::InvalidSignature, "vault entry is not signed by this device"))?;
        self.store.vault_put(&info.account, entry, expected, DEFAULT_QUOTA_BYTES).map_err(store_err)
    }

    pub fn vault_entries(&self, access: &Token) -> Result<Vec<VaultEntry>, ProtocolError> {
        let info = self.authenticate(access)?;
        self.store.vault_entries(&info.account).map_err(store_err)
    }

    /// Most bytes of a picture the realm keeps for an account.
    pub const MAX_AVATAR_BYTES: usize = 192 * 1024;

    /// Keeps the caller's picture so other people can fetch it from this realm (`None` removes it). The realm only checks size
    /// and that it starts like a PNG, JPEG, GIF or WebP file; it is not encrypted, the same as the rest of a profile card.
    pub fn set_avatar(&self, access: &Token, picture: Option<&[u8]>) -> Result<(), ProtocolError> {
        let info = self.authenticate(access)?;
        if let Some(p) = picture {
            if p.len() > Self::MAX_AVATAR_BYTES {
                return Err(perr(ErrorCode::Forbidden, &format!("a picture may be at most {} KiB; this one is {} KiB", Self::MAX_AVATAR_BYTES / 1024, p.len() / 1024)));
            }
            let png = p.starts_with(&[0x89, b'P', b'N', b'G']);
            let jpeg = p.starts_with(&[0xFF, 0xD8, 0xFF]);
            let gif = p.starts_with(b"GIF8");
            let webp = p.starts_with(b"RIFF") && p.get(8..12) == Some(b"WEBP".as_slice());
            if !(png || jpeg || gif || webp) {
                return Err(perr(ErrorCode::Forbidden, "that is not a PNG, JPEG, GIF or WebP picture"));
            }
        }
        self.store.set_avatar(&info.account, picture).map_err(store_err)
    }

    /// Someone's picture, for anyone signed in to this realm. People of other realms are reached through the servers they share.
    pub fn avatar(&self, access: &Token, whose: &AccountRef) -> Result<Vec<u8>, ProtocolError> {
        self.authenticate(access)?;
        if whose.issuer != self.issuer {
            return Err(perr(ErrorCode::NotFound, "that account belongs to another realm"));
        }
        self.store.avatar(whose).map_err(store_err)?.ok_or_else(|| perr(ErrorCode::NotFound, "no picture"))
    }

    // ---- recovery (section 7.6) ------------------------------------------------------------------

    /// Step 1: present one code's lookup tag and derived auth value. Limited to 5 attempts per account
    /// and 20 per IP prefix per hour. Returns the wrapped keys and a one-time ticket for step 2.
    pub fn recover_start(&self, handle: &str, lookup: &[u8; 16], auth: &[u8; 32], ip_prefix_key: [u8; 16]) -> Result<RecoveryMaterial, ProtocolError> {
        self.rate(2, ip_prefix_key, Limit::new(20, 3600, 20))?;
        let (account, rec) = self.account_by_handle(handle)?;
        self.rate(3, account.subject.as_bytes().to_owned(), Limit::new(5, 3600, 5))?;
        if rec.status == AccountStatus::Deleted {
            return Err(perr(ErrorCode::Forbidden, "account was deleted"));
        }
        let (verifier, used) = self.store.find_recovery_code(&account, lookup).map_err(store_err)?.ok_or_else(|| perr(ErrorCode::Unauthenticated, "invalid recovery code"))?;
        if used || !verifier.check_auth(auth) {
            return Err(perr(ErrorCode::Unauthenticated, "invalid recovery code"));
        }
        if !self.store.use_recovery_code(&account, lookup).map_err(store_err)? {
            return Err(perr(ErrorCode::Unauthenticated, "invalid recovery code"));
        }
        let asb = self.store.sealed_asb(&account).map_err(store_err)?.ok_or_else(|| perr(ErrorCode::NotFound, "no recovery kit"))?;
        let ticket: [u8; 32] = random::array().map_err(|_| perr(ErrorCode::Forbidden, "no randomness"))?;
        self.tickets.lock_or_recover().insert(sha256(&ticket), Ticket { account, expires_at: UtcMicros::from_unix_micros(self.now().as_unix_micros() + TICKET_TTL) });
        Ok(RecoveryMaterial { account, ticket, wrapped_rk: verifier.wrapped_rk, sealed_asb: asb })
    }

    /// Step 2: the client has opened the kit, so it holds the ARK. It submits the ARK-signed events
    /// (`ark_rotate`, the new `device_add`, `recovery_used`, `kit_replaced`, and optional revocations
    /// of every other device), a new credential, and a fresh kit. Old codes become worthless.
    pub fn recover_finish(&self, ticket: &[u8; 32], events: &[Vec<u8>], new_password_verifier: &[u8; 32], sealed_asb: &[u8], new_verifiers: &[Verifier]) -> Result<AccountRef, ProtocolError> {
        // Keep the ticket reserved until the durable commit succeeds. In particular, malformed or
        // non-extending events must not burn the only recovery attempt.
        let mut tickets = self.tickets.lock_or_recover();
        let account = tickets.get(&sha256(ticket)).filter(|t| t.expires_at > self.now()).map(|t| t.account).ok_or_else(|| perr(ErrorCode::Unauthenticated, "unknown or expired recovery ticket"))?;
        let mut log = self.load_log(&account)?;
        let expected_seq = log.events().len() as u64;
        let mut rotated = false;
        let mut kit_replaced = false;
        let mut revoked = Vec::new();
        for ev in events {
            let decoded = LogEvent::decode(ev).map_err(|e| perr(ErrorCode::InvalidSignature, &e.to_string()))?;
            rotated |= matches!(decoded.body, EventBody::ArkRotate { .. });
            kit_replaced |= matches!(decoded.body, EventBody::KitReplaced { .. });
            if let EventBody::DeviceAdd { cert } = &decoded.body && cert.account != account {
                return Err(perr(ErrorCode::Forbidden, "certificate names another account"));
            }
            if let EventBody::DeviceRevoke { device_id } = decoded.body {
                revoked.push(device_id);
            }
            log.append(decoded).map_err(|e| perr(ErrorCode::InvalidSignature, &e.to_string()))?;
        }
        if !rotated || !kit_replaced || new_verifiers.is_empty() {
            return Err(perr(ErrorCode::Forbidden, "recovery must rotate the ARK and replace the kit"));
        }
        let fresh = self.password_credential(new_password_verifier, self.now())?;
        let old_password = self.store.credentials(&account).map_err(store_err)?.into_iter().find(|c| c.kind == CredentialKind::Password);
        self.store.complete_recovery(&account, RecoveryUpdate {
            expected_seq,
            events: events.to_vec(),
            password: fresh,
            old_password,
            sealed_asb: sealed_asb.to_vec(),
            verifiers: new_verifiers.to_vec(),
        }).map_err(store_err)?;
        tickets.remove(&sha256(ticket));
        drop(tickets);
        for device in revoked {
            self.sessions.lock_or_recover().revoke_device(&device);
        }
        self.sessions.lock_or_recover().revoke_account(&account);
        Ok(account)
    }

    fn add_credential_checked(&self, account: &AccountRef, credential: &Credential) -> Result<(), ProtocolError> {
        if self.store.credentials(account).map_err(store_err)?.len() >= 8 {
            return Err(perr(ErrorCode::Forbidden, "too many credentials"));
        }
        self.store.add_credential(account, credential).map_err(|e| match e {
            StoreError::Conflict(_) => perr(ErrorCode::StateConflict, "credential id already in use"),
            other => store_err(other),
        })
    }

    // ---- device pairing relay (section 7.5) ----------------------------------------------------

    /// An authenticated device opens a pairing session and gets its public id (10 per hour per account).
    pub fn pair_open(&self, access: &Token) -> Result<[u8; 8], ProtocolError> {
        let info = self.authenticate(access)?;
        self.rate(4, info.account.subject.as_bytes().to_owned(), Limit::new(10, 3600, 10))?;
        let id: [u8; 8] = random::array().map_err(|_| perr(ErrorCode::Forbidden, "no randomness"))?;
        self.pairing.open(info.account, id, self.now());
        Ok(id)
    }

    fn relay_err(e: pairing::RelayError) -> ProtocolError {
        use pairing::RelayError::*;
        match e {
            Unknown | Expired | Burned => perr(ErrorCode::NotFound, "no such pairing session"),
            SlotTaken => perr(ErrorCode::StateConflict, "already written: one attempt per pairing session"),
            TooLarge => perr(ErrorCode::PayloadTooLarge, "pairing message too large"),
        }
    }

    /// The new device has no session yet, so the relay is open to anyone who knows the (random) session id.
    /// It carries only data the peers authenticate to each other with SPAKE2.
    pub fn pair_put(&self, id: &[u8; 8], role: pairing::Role, kind: pairing::Kind, bytes: &[u8]) -> Result<(), ProtocolError> {
        self.pairing.put(id, role, kind, bytes, self.now()).map_err(Self::relay_err)
    }

    pub fn pair_get(&self, id: &[u8; 8], role: pairing::Role, kind: pairing::Kind) -> Result<Option<Vec<u8>>, ProtocolError> {
        self.pairing.get(id, role, kind, self.now()).map_err(Self::relay_err)
    }

    pub fn pair_burn(&self, id: &[u8; 8]) {
        self.pairing.burn(id);
    }

    // ---- the approval queue (section 8.5) --------------------------------------------------------

    /// Registrations waiting for an admin, oldest first: `(account, handle, requested_at)`.
    pub fn pending_registrations(&self) -> Result<Vec<(AccountRef, String, UtcMicros)>, ProtocolError> {
        Ok(self.store.pending_accounts(&self.issuer).map_err(store_err)?.into_iter().map(|r| (AccountRef::new(self.issuer, r.subject), r.handle, r.created_at)).collect())
    }

    fn pending_record(&self, account: &AccountRef) -> Result<(), ProtocolError> {
        match self.store.account(&account.issuer, &account.subject).map_err(store_err)? {
            Some(r) if r.status == AccountStatus::Pending => Ok(()),
            Some(_) => Err(perr(ErrorCode::StateConflict, "that account is not waiting for approval")),
            None => Err(perr(ErrorCode::NotFound, "unknown account")),
        }
    }

    /// Lets a waiting registration log in. An admin can only switch the account on: the credential, the
    /// key log and the recovery kit are the user's own, exactly as submitted.
    pub fn approve_registration(&self, account: &AccountRef) -> Result<(), ProtocolError> {
        self.pending_record(account)?;
        self.store.set_setting(&registration::answers_key(account), None).map_err(store_err)?;
        self.store.set_status(account, AccountStatus::Active).map_err(store_err)
    }

    /// Turns a waiting registration down (the account is tombstoned; the handle stays reserved).
    pub fn reject_registration(&self, account: &AccountRef) -> Result<(), ProtocolError> {
        self.pending_record(account)?;
        self.store.set_setting(&registration::answers_key(account), None).map_err(store_err)?;
        self.store.set_status(account, AccountStatus::Deleted).map_err(store_err)
    }

    // ---- administration: suspend and delete, and nothing else -----------------------------------

    pub fn suspend(&self, account: &AccountRef) -> Result<(), ProtocolError> {
        self.store.set_status(account, AccountStatus::Suspended).map_err(store_err)?;
        self.sessions.lock_or_recover().revoke_account(account);
        Ok(())
    }

    pub fn unsuspend(&self, account: &AccountRef) -> Result<(), ProtocolError> {
        self.store.set_status(account, AccountStatus::Active).map_err(store_err)
    }

    /// Ends the account permanently: what the server holds for it that is not public is deleted, its name is freed, and it is tombstoned.
    pub fn delete(&self, account: &AccountRef) -> Result<(), ProtocolError> {
        // However it is asked for (the person, the team, the operator): the owner of the server is not ended, so the server is never left without one.
        if self.store.team_owner(&self.issuer).map_err(store_err)? == Some(*account) {
            return Err(perr(ErrorCode::Forbidden, "that account owns this server: it has to be handed to someone else first"));
        }
        self.store.purge_account(account).map_err(store_err)?;
        self.sessions.lock_or_recover().revoke_account(account);
        Ok(())
    }
}

pub use cryptiom_crypto_suite::pow::{pow_ok, solve_pow};

#[cfg(test)]
mod tests;

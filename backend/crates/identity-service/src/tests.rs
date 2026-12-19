use cryptiom_core::MutexExt;

use std::sync::atomic::{AtomicI64, Ordering};

use cryptiom_account_keys::{AccountKeyLog, DeviceKind};

use cryptiom_account_vault::VaultEntry;

use cryptiom_adapter_sqlite::SqliteStore;

use cryptiom_auth_recovery::{AccountSecretBundle, RecoveryCode, RecoveryKit, unwrap_recovery_key};

use cryptiom_crypto_suite::hpke;

use cryptiom_wire::Value;

use cryptiom_auth_passkey::RelyingParty;

use super::*;

const DAY: i64 = 86_400_000_000;

/// Cheap password hashing, so tests are fast. Production costs are in `PasswordConfig::default()`.
const FAST_HASH: Argon2Params = Argon2Params { memory_kib: 64, iterations: 1, parallelism: 1 };

/// The device-side hash of a test account's password (what a client would send).
fn verifier_for(handle: &str, password: &str) -> [u8; 32] {
    cryptiom_crypto_suite::password::derive_verifier(password, "test", handle, cryptiom_crypto_suite::password::ClientCost::clamped(FAST_HASH).unwrap()).map(|v| *v).unwrap()
}

struct Fixture {
    svc: Arc<IdentityService<SqliteStore>>,
    clock: Arc<AtomicI64>,
}

/// Every test realm has its own address, so two realms in one test are two different realms.
fn unique_address() -> String {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    format!("realm-{}.test:7443", N.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
}

fn fixture(policy: RegistrationPolicy) -> Fixture {
    let clock = Arc::new(AtomicI64::new(1_700_000_000_000_000));
    let c = clock.clone();
    let installation = InstallationId::from_installation_key(b"identity-server");
    let svc = Arc::new(
        IdentityService::new(
            Arc::new(SqliteStore::open_identity_in_memory().unwrap()),
            IdentityConfig { password: PasswordConfig { client_cost: FAST_HASH, stored_cost: FAST_HASH }, realm_address: unique_address(), realm_key: SigningKey::generate().unwrap(), installation, policy },
            Arc::new(move || UtcMicros::from_unix_micros(c.load(Ordering::SeqCst))),
        )
        .unwrap(),
    );
    Fixture { svc, clock }
}

impl Fixture {
    fn now(&self) -> UtcMicros {
        UtcMicros::from_unix_micros(self.clock.load(Ordering::SeqCst))
    }
    fn tick(&self, secs: i64) {
        self.clock.fetch_add(secs * 1_000_000, Ordering::SeqCst);
    }
}

/// Everything a user's device holds.
struct Client {
    handle: String,
    account: AccountRef,
    ark: SigningKey,
    dev: SigningKey,
    /// The verifier of the account's password.
    password: [u8; 32],
    kit: RecoveryKit,
    log: AccountKeyLog,
}

fn register(f: &Fixture, handle: &str, invite: Option<&[u8]>, pow: Option<(u32, Argon2Params)>) -> Result<Client, ProtocolError> {
    register_with_answers(f, handle, invite, pow, vec![])
}

fn register_with_answers(f: &Fixture, handle: &str, invite: Option<&[u8]>, pow: Option<(u32, Argon2Params)>, application: Vec<String>) -> Result<Client, ProtocolError> {
    let (subject, challenge) = f.svc.reserve_account()?;
    let account = AccountRef::new(f.svc.issuer(), subject);
    let ark = SigningKey::generate().unwrap();
    let dev = SigningKey::generate().unwrap();
    let password = verifier_for(handle, "correct horse battery");
    let mut log = AccountKeyLog::create(&ark, f.now());
    log.add_device(&ark, account, &dev.verifying_key(), hpke::generate_keypair().1.to_bytes(), DeviceKind::Person, f.now(), 90 * DAY).unwrap();
    let kit = RecoveryKit::generate().unwrap();
    let asb = AccountSecretBundle { ark_secret: ark.to_bytes(), vault_key: [5; 32], backup_key: [6; 32] };
    f.svc.register(Registration {
        subject,
        handle: handle.into(),
        log_events: log.events().iter().map(|e| e.encode()).collect(),
        password_verifier: password,
        sealed_asb: asb.seal(&kit.recovery_key).unwrap(),
        verifiers: kit.verifiers().unwrap(),
        realm_invite_code: invite.map(<[u8]>::to_vec),
        pow_nonce: pow.map(|(bits, p)| solve_pow(&challenge, bits, p).unwrap()),
        eula_version: cryptiom_eula::VERSION,
        application,
        ip_prefix_key: [9; 16],
    })?;
    Ok(Client { handle: handle.into(), account, ark, dev, password, kit, log })
}

impl Client {
    /// Signs in with the password. An account with a passkey needs the second step, which this does not do.
    fn login(&self, f: &Fixture) -> Result<(SessionInfo, Tokens), ProtocolError> {
        match f.svc.login_password(&self.handle, &self.password, &self.dev.verifying_key().device_id())? {
            PasswordLogin::Session(info, tokens) => Ok((info, tokens)),
            PasswordLogin::Mfa(_) => Err(perr(ErrorCode::Forbidden, "a passkey is required next")),
        }
    }
}

fn code<T>(r: Result<T, ProtocolError>) -> ErrorCode {
    match r {
        Err(e) => e.code,
        Ok(_) => panic!("should have been rejected"),
    }
}

fn invite_only() -> Fixture {
    let f = fixture(RegistrationPolicy::InviteOnly);
    f.svc.create_realm_invite(b"welcome", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 1).unwrap();
    f
}

// ---- pings -------------------------------------------------------------------------------

fn a_ping(guild: cryptiom_core::GuildId, sender: AccountRef) -> cryptiom_pings::Ping {
    cryptiom_pings::Ping { guild, channel: cryptiom_core::ChannelId::from_bytes([2; 16]), message: cryptiom_core::MessageId::from_bytes([3; 16]), channel_seq: 5, sender, reason: cryptiom_pings::Reason::Mention, at: f_now() }
}

fn f_now() -> UtcMicros {
    UtcMicros::from_unix_micros(1_700_000_000_000_000)
}

/// A server with an admin, so that the team can change its rules.
fn with_admin() -> (Fixture, Client, Token) {
    // Started as open with a cheap proof of work, which the team's later choices keep; each test says what it wants first.
    let f = fixture(RegistrationPolicy::Open { pow_bits: 0, pow_params: FAST_HASH, per_prefix_per_day: 50 });
    let setup = f.svc.arm_setup_code().unwrap().unwrap();
    let admin = register(&f, "admin", Some(setup.as_bytes()), None).unwrap();
    let token = admin.login(&f).unwrap().1.access;
    (f, admin, token)
}

/// The proof of work the server asks of newcomers now.
fn pow_of(f: &Fixture) -> (u32, Argon2Params) {
    match f.svc.registration_policy().unwrap() {
        RegistrationPolicy::Open { pow_bits, pow_params, .. } | RegistrationPolicy::Approval { pow_bits, pow_params, .. } => (pow_bits, pow_params),
        RegistrationPolicy::InviteOnly => (0, FAST_HASH),
    }
}

mod accounts_tests;
mod credential_tests;
mod dm_tests;
mod keys_tests;
mod notes_tests;
mod passkeys_tests;
mod pings_tests;
mod removal_tests;
mod team_tests;

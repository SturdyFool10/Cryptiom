//! Which devices may act for which accounts, built only from verified Account Key Logs.
//!
//! The Guild Server never trusts a device because the Identity Server says so: it verifies the
//! account's hash-chained log, the realm's binding of that log to the account, and the realm's key
//! against its realm policy (RFC 0001 sections 7.4, 8.3, 8.4). An account whose log it has not
//! verified simply has no devices, so every request from it fails closed.

use cryptiom_core::RwLockExt;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use cryptiom_account_keys::{AccountBinding, AccountKeyError, AccountKeyLog, LogEvent, PinCheck, check_pin};
use cryptiom_core::{AccountRef, DeviceId, Head, IssuerId, UtcMicros};
use cryptiom_crypto_suite::sign::VerifyingKey;
use cryptiom_guild_state::DeviceKeys;
use thiserror::Error;

pub type Clock = Arc<dyn Fn() -> UtcMicros + Send + Sync>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DirectoryError {
    #[error(transparent)]
    Log(#[from] AccountKeyError),
    #[error("realm is not trusted by this installation")]
    UntrustedRealm,
    #[error("realm binding does not match the account log")]
    BadBinding,
    #[error("the log forks from a head already seen for this account")]
    Fork,
    #[error("the log is behind a head already seen for this account")]
    Behind,
    #[error("the account's log could not be fetched")]
    Unavailable,
}

/// Where a Guild Server learns an account's log: the account's Identity Server (over HTTPS), or the
/// in-process identity service in the all-in-one binary. Whatever it returns is verified from scratch.
pub trait LogSource: Send + Sync {
    /// `(realm binding, encoded events, account is active)`, received through the realm's pinned TLS connection.
    fn fetch(&self, account: &AccountRef) -> Option<(Vec<u8>, Vec<Vec<u8>>, bool)>;
}

/// Which realms this installation accepts (RFC 0001 section 8.4).
pub enum RealmPolicy {
    /// Only realms an admin has enrolled.
    Allowlist(HashMap<IssuerId, VerifyingKey>),
    /// Every realm except the ones named in `denied`. A realm is learned the first time it is introduced, by the
    /// address it names itself with and its key, and that pair is then fixed: a different key claiming the same
    /// address is refused, so only the first realm seen at an address can hold it on this server.
    Open { pinned: HashMap<IssuerId, VerifyingKey>, denied: HashSet<IssuerId> },
}

impl RealmPolicy {
    fn lookup(&self, issuer: &IssuerId) -> Option<VerifyingKey> {
        match self {
            Self::Allowlist(m) => m.get(issuer).copied(),
            Self::Open { pinned, denied } => (!denied.contains(issuer)).then(|| pinned.get(issuer).copied()).flatten(),
        }
    }

    fn key_for(&mut self, issuer: &IssuerId, offered: Option<(&str, &VerifyingKey)>) -> Option<VerifyingKey> {
        match self {
            Self::Allowlist(m) => m.get(issuer).copied(),
            Self::Open { pinned, denied } => {
                if denied.contains(issuer) {
                    return None;
                }
                match (pinned.get(issuer), offered) {
                    // Someone offering a different key for an address already pinned is not that realm.
                    (Some(k), Some((_, offered))) if offered.to_bytes() != k.to_bytes() => None,
                    (Some(k), _) => Some(*k),
                    (None, Some((address, k))) if IssuerId::from_address(address).is_ok_and(|id| id == *issuer) => {
                        pinned.insert(*issuer, *k);
                        Some(*k)
                    }
                    _ => None,
                }
            }
        }
    }

    /// Whether this realm may be used at all (not denied; on the list, for an allowlist).
    pub fn permits(&self, issuer: &IssuerId) -> bool {
        match self {
            Self::Allowlist(m) => m.contains_key(issuer),
            Self::Open { denied, .. } => !denied.contains(issuer),
        }
    }

    /// Every realm this installation currently trusts, with its key.
    pub fn list(&self) -> Vec<(IssuerId, VerifyingKey)> {
        match self {
            Self::Allowlist(m) => m.iter().map(|(i, k)| (*i, *k)).collect(),
            Self::Open { pinned, denied } => pinned.iter().filter(|(i, _)| !denied.contains(i)).map(|(i, k)| (*i, *k)).collect(),
        }
    }
}

pub struct DeviceDirectory {
    logs: RwLock<HashMap<AccountRef, AccountKeyLog>>,
    /// Pinned heads: a log must always extend what was verified before (fork detection).
    pins: RwLock<HashMap<AccountRef, Head>>,
    suspended: RwLock<HashSet<AccountRef>>,
    refreshed: RwLock<HashMap<AccountRef, Instant>>,
    realms: RwLock<RealmPolicy>,
    clock: Clock,
}

impl DeviceDirectory {
    pub fn new(policy: RealmPolicy, clock: Clock) -> Self {
        Self { logs: RwLock::new(HashMap::new()), pins: RwLock::new(HashMap::new()), suspended: RwLock::new(HashSet::new()), refreshed: RwLock::new(HashMap::new()), realms: RwLock::new(policy), clock }
    }

    pub fn now(&self) -> UtcMicros {
        (self.clock)()
    }

    /// Verifies and stores an account's log. `offered_realm_key` is only used by the Open policy's
    /// first contact. A log that forks from, or falls behind, a previously verified head is refused.
    pub fn ingest(&self, account: AccountRef, binding: &[u8], events: &[Vec<u8>], offered_realm_key: Option<(&str, &VerifyingKey)>) -> Result<Head, DirectoryError> {
        let realm_key = self.realms.write_or_recover().key_for(&account.issuer, offered_realm_key).ok_or(DirectoryError::UntrustedRealm)?;
        let decoded = events.iter().map(|b| LogEvent::decode(b)).collect::<Result<Vec<_>, _>>()?;
        let log = AccountKeyLog::from_events(decoded)?;
        let binding = AccountBinding::decode(binding)?;
        binding.verify(&realm_key)?;
        if binding.account != account || binding.genesis_hash != log.genesis_hash() {
            return Err(DirectoryError::BadBinding);
        }
        if let Some(pin) = self.pins.read_or_recover().get(&account) {
            match check_pin(pin, &log) {
                PinCheck::Fork => return Err(DirectoryError::Fork),
                PinCheck::Behind => return Err(DirectoryError::Behind),
                PinCheck::Same | PinCheck::Extends => {}
            }
        }
        let head = log.head();
        self.pins.write_or_recover().insert(account, head);
        self.logs.write_or_recover().insert(account, log);
        Ok(head)
    }

    /// The realms this installation trusts and their keys (what a client needs to check other members' account bindings).
    pub fn realms(&self) -> Vec<(IssuerId, VerifyingKey)> {
        self.realms.read_or_recover().list()
    }

    /// Learns a realm (under an open policy) from the address and key it presented; refuses a denied realm, a realm an
    /// allowlist does not name, and a different key for an address already pinned.
    pub fn introduce_realm(&self, address: &str, key: &VerifyingKey) -> Result<IssuerId, DirectoryError> {
        let issuer = IssuerId::from_address(address).map_err(|_| DirectoryError::UntrustedRealm)?;
        let mut realms = self.realms.write_or_recover();
        if !realms.permits(&issuer) {
            return Err(DirectoryError::UntrustedRealm);
        }
        realms.key_for(&issuer, Some((address, key))).map(|_| issuer).ok_or(DirectoryError::UntrustedRealm)
    }

    /// The pinned key of a trusted realm, used to verify access assertions.
    pub fn realm_key(&self, issuer: &IssuerId) -> Option<VerifyingKey> {
        self.realms.read_or_recover().lookup(issuer)
    }

    /// Re-fetches and re-verifies an account's log. A Guild Server calls this at every login, which
    /// also meets the rule to re-fetch at least every 24 hours and honors a revocation as soon as the
    /// Identity Server serves it (RFC 0001 section 7.4).
    pub fn refresh(&self, source: &dyn LogSource, account: &AccountRef) -> Result<Head, DirectoryError> {
        let (binding, events, active) = source.fetch(account).ok_or(DirectoryError::Unavailable)?;
        let head = self.ingest(*account, &binding, &events, None)?;
        {
            let mut s = self.suspended.write_or_recover();
            if active { s.remove(account); } else { s.insert(*account); }
        }
        self.refreshed.write_or_recover().insert(*account, Instant::now());
        Ok(head)
    }

    /// Refreshes status when needed, bounding standalone-server suspension latency while avoiding
    /// a realm lookup on every message poll. Login calls `refresh` directly for an immediate check.
    pub fn refresh_if_stale(&self, source: &dyn LogSource, account: &AccountRef) -> Result<Head, DirectoryError> {
        const STATUS_MAX_AGE: Duration = Duration::from_secs(10);
        if self.refreshed.read_or_recover().get(account).is_some_and(|at| at.elapsed() < STATUS_MAX_AGE)
            && let Some(head) = self.head(account)
        {
            return Ok(head);
        }
        self.refresh(source, account)
    }

    /// Honors a suspension the realm has signed (RFC 0001 section 7.6).
    pub fn set_suspended(&self, account: AccountRef, suspended: bool) {
        let mut s = self.suspended.write_or_recover();
        if suspended { s.insert(account); } else { s.remove(&account); }
        self.refreshed.write_or_recover().remove(&account);
    }

    pub fn is_suspended(&self, account: &AccountRef) -> bool {
        self.suspended.read_or_recover().contains(account)
    }

    /// The key of a device that is usable right now: certified, unexpired, unrevoked, account not suspended.
    pub fn active_key(&self, account: &AccountRef, device: &DeviceId) -> Option<VerifyingKey> {
        if self.suspended.read_or_recover().contains(account) {
            return None;
        }
        let logs = self.logs.read_or_recover();
        let cert = logs.get(account)?.active_device(device, self.now()).ok()?;
        cert.verifying_key().ok()
    }

    /// The key of any device the log ever recorded, for re-verifying historical events whose
    /// validity at the time was already checked when they were accepted.
    pub fn historical_key(&self, account: &AccountRef, device: &DeviceId) -> Option<VerifyingKey> {
        self.logs.read_or_recover().get(account)?.device(device)?.cert.verifying_key().ok()
    }

    pub fn head(&self, account: &AccountRef) -> Option<Head> {
        self.pins.read_or_recover().get(account).copied()
    }

    /// A [`DeviceKeys`] view for validating new events (active devices only).
    pub fn active_view(&self) -> impl DeviceKeys + '_ {
        View { dir: self, historical: false }
    }

    /// A [`DeviceKeys`] view for replaying the stored log.
    pub fn historical_view(&self) -> impl DeviceKeys + '_ {
        View { dir: self, historical: true }
    }
}

struct View<'a> {
    dir: &'a DeviceDirectory,
    historical: bool,
}

impl DeviceKeys for View<'_> {
    fn device_key(&self, account: &AccountRef, device: &DeviceId) -> Option<VerifyingKey> {
        if self.historical { self.dir.historical_key(account, device) } else { self.dir.active_key(account, device) }
    }

    fn trusts_unknown(&self) -> bool {
        self.historical
    }
}

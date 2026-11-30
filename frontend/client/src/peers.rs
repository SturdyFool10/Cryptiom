//! Other people's certified device keys, from their Account Key Logs.
//!
//! Everything a client trusts about another person's devices comes from here: the log is fetched from the
//! realm that owns the account, checked against the realm's signed binding, and replayed on this device.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use cryptiom_account_keys::{AccountKeyLog, DeviceCert};
use cryptiom_core::{AccountRef, DeviceId, IssuerId, UtcMicros};
use cryptiom_crypto_suite::sign::VerifyingKey;
use cryptiom_guild_state::DeviceKeys;

use crate::identity::IdentityServer;
use crate::transport::Transport;
use crate::Result;

#[derive(Default)]
pub struct PeerKeys {
    logs: HashMap<AccountRef, AccountKeyLog>,
    fetched: HashMap<AccountRef, Instant>,
    /// The key of each realm, pinned the first time it is seen. A realm whose key later changes is refused: it is
    /// either an attack or a rotation, and a rotation needs the old key's signature (not built), so refuse either way.
    realm_keys: HashMap<IssuerId, VerifyingKey>,
}

/// A log fetched this recently is not fetched again (revocations still take effect within this time).
const FRESH: Duration = Duration::from_secs(30);

impl PeerKeys {
    pub fn insert_log(&mut self, account: AccountRef, log: AccountKeyLog) {
        self.fetched.insert(account, Instant::now());
        self.logs.insert(account, log);
    }

    /// A copy of the account's log, if known.
    pub fn log_of(&self, account: &AccountRef) -> Option<AccountKeyLog> {
        self.logs.get(account).cloned()
    }

    /// Pins a realm's key on first sight; errors if it differs from the one already pinned.
    pub fn pin_realm(&mut self, issuer: IssuerId, key: VerifyingKey) -> Result<()> {
        match self.realm_keys.get(&issuer) {
            Some(known) if known.to_bytes() != key.to_bytes() => Err(crate::ClientError::WrongServer("a realm's key changed since it was first seen")),
            Some(_) => Ok(()),
            None => {
                self.realm_keys.insert(issuer, key);
                Ok(())
            }
        }
    }

    pub fn realm_key(&self, issuer: &IssuerId) -> Option<VerifyingKey> {
        self.realm_keys.get(issuer).copied()
    }

    /// Whether this account's log should be fetched now (unknown, or last fetched a while ago).
    pub fn needs_refresh(&self, account: &AccountRef) -> bool {
        self.fetched.get(account).is_none_or(|t| t.elapsed() >= FRESH)
    }

    /// Forgets when this account's log was fetched, so the next lookup fetches it again. Used when something names a
    /// device the cached log does not list (a person added a computer since).
    pub fn mark_stale(&mut self, account: &AccountRef) {
        self.fetched.remove(account);
    }

    /// Makes every cached key log count as old, so the next lookup of each fetches it again.
    pub fn mark_all_stale(&mut self) {
        self.fetched.clear();
    }

    pub fn knows(&self, account: &AccountRef) -> bool {
        self.logs.contains_key(account)
    }

    /// Fetches the current log of each account from `identity` (accounts of other realms are skipped: a
    /// cross-realm lookup needs that realm's server, which this client does not have yet). Returns how
    /// many accounts could not be resolved.
    pub fn refresh<T: Transport>(&mut self, identity: &mut IdentityServer<T>, accounts: impl IntoIterator<Item = AccountRef>) -> Result<usize> {
        let mut missing = 0;
        for a in accounts {
            if a.issuer != identity.issuer {
                missing += 1;
                continue;
            }
            if self.fetched.get(&a).is_some_and(|t| t.elapsed() < FRESH) {
                continue;
            }
            let log = identity.account_log(&a)?;
            self.insert_log(a, log);
        }
        Ok(missing)
    }

    /// Whether a certificate presented in an MLS credential is valid now: recorded in its account's log,
    /// signed by that account's root key, in date, and not revoked.
    pub fn check_cert(&self, cert: &DeviceCert) -> bool {
        self.logs.get(&cert.account).is_some_and(|l| l.verify_cert(cert, UtcMicros::now()).is_ok())
    }
}

impl PeerKeys {
    /// The certified key of one device, if its account's log is known and lists it.
    pub fn device_key_for(&self, account: &AccountRef, device: &DeviceId) -> Option<VerifyingKey> {
        <Self as DeviceKeys>::device_key(self, account, device)
    }
}

impl DeviceKeys for PeerKeys {
    fn device_key(&self, account: &AccountRef, device: &DeviceId) -> Option<VerifyingKey> {
        let cert = self.logs.get(account)?.devices().find(|d| &d.cert.device_id == device)?.cert.clone();
        VerifyingKey::from_bytes(&cert.signing_key).ok()
    }
}

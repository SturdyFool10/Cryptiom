//! Other people's certified device keys, from their Account Key Logs.
//!
//! Everything a client trusts about another person's devices comes from here: the log is fetched from the
//! realm that owns the account, checked against the realm's signed binding, and replayed on this device.

use std::collections::HashMap;
use std::time::Instant;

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
    /// The newest point of each account's key log this device has seen: its position and the hash of the event there. A log that does not pass through it is not
    /// the log that was seen, and is refused (an account key log only ever grows).
    pins: HashMap<AccountRef, (u64, [u8; 32])>,
}

use cryptiom_constants::frontend::client::peers::FRESH;

impl PeerKeys {
    /// Takes a person's log, unless it contradicts what this device saw of it before (an older history, or another one): then the old one is kept, and `false` returned.
    pub fn insert_log(&mut self, account: AccountRef, log: AccountKeyLog) -> bool {
        if let Some((seq, hash)) = self.pins.get(&account)
            && !log.events().iter().any(|e| e.seq == *seq && e.hash() == *hash)
        {
            tracing::warn!(?account, "a key log does not continue the one seen before: it was refused");
            self.fetched.insert(account, Instant::now());
            return false;
        }
        let head = log.head();
        let newest = self.pins.get(&account).is_none_or(|(seq, _)| head.seq >= *seq);
        if newest {
            self.pins.insert(account, (head.seq, head.hash));
        }
        self.fetched.insert(account, Instant::now());
        self.logs.insert(account, log);
        true
    }

    /// The newest point of this account's key log this device has seen: its position and the hash of the event there.
    pub fn pin_of(&self, account: &AccountRef) -> Option<(u64, [u8; 32])> {
        self.pins.get(account).copied()
    }

    /// What this device has pinned, to keep across restarts.
    pub fn pins(&self) -> Vec<(AccountRef, u64, [u8; 32])> {
        self.pins.iter().map(|(a, (s, h))| (*a, *s, *h)).collect()
    }

    /// A cache with no logs and the given pins.
    pub fn with_pins(pins: impl IntoIterator<Item = (AccountRef, u64, [u8; 32])>) -> Self {
        Self { pins: pins.into_iter().map(|(a, s, h)| (a, (s, h))).collect(), ..Self::default() }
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
            let _ = self.insert_log(a, log);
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

#[cfg(test)]
mod pin_tests {
    use super::*;
    use cryptiom_account_keys::DeviceKind;
    use cryptiom_core::SubjectId;
    use cryptiom_crypto_suite::sign::SigningKey;

    const DAY: i64 = 86_400_000_000;

    fn grown(ark: &SigningKey, account: AccountRef, devices: usize) -> AccountKeyLog {
        let mut log = AccountKeyLog::create(ark, UtcMicros::from_unix_micros(1_700_000_000_000_000));
        for _ in 0..devices {
            let dev = SigningKey::generate().unwrap();
            log.add_device(ark, account, &dev.verifying_key(), [0; 32], DeviceKind::Person, UtcMicros::from_unix_micros(1_700_000_000_000_000), 30 * DAY).unwrap();
        }
        log
    }

    #[test]
    fn a_log_may_grow_but_never_be_replaced_or_rolled_back_and_the_pin_survives_a_restart() {
        let ark = SigningKey::generate().unwrap();
        let who = AccountRef::new(IssuerId::random(), SubjectId::random());
        let mut peers = PeerKeys::default();
        let one = grown(&ark, who, 1);
        assert!(peers.insert_log(who, one.clone()));
        let two = {
            // The same history with one more event: made by extending the first, not by starting again.
            let mut l = one.clone();
            let dev = SigningKey::generate().unwrap();
            l.add_device(&ark, who, &dev.verifying_key(), [0; 32], DeviceKind::Person, UtcMicros::from_unix_micros(1_700_000_000_000_000), 30 * DAY).unwrap();
            l
        };
        assert!(peers.insert_log(who, two.clone()), "a log that continues the one seen is taken");
        assert!(peers.insert_log(who, two.clone()), "so is the same one again");
        // Another history for the same account (another genesis), and an older one (a rollback), are refused, and what was known stays.
        let other = grown(&SigningKey::generate().unwrap(), who, 3);
        assert!(!peers.insert_log(who, other), "a different history is refused");
        assert!(!peers.insert_log(who, one), "so is a rollback");
        assert_eq!(peers.log_of(&who).unwrap().head(), two.head());
        // After a restart (the pins saved and given back) the same holds, with nothing cached.
        let mut again = PeerKeys::with_pins(peers.pins());
        assert!(again.log_of(&who).is_none());
        assert!(!again.insert_log(who, grown(&SigningKey::generate().unwrap(), who, 5)), "refused after a restart too");
        assert!(again.insert_log(who, two), "and the real one is still welcome");
    }
}

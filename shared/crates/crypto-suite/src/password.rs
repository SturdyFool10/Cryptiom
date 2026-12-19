//! Account passwords (owner decision: username + password, with a passkey as a second step when the account has one).
//!
//! The realm must be able to tell whether a password is right without ever learning it, and a stolen database must
//! not hand over passwords. Two salted, memory-hard hashes do that:
//!
//! 1. **On the person's device**, the password is stretched with Argon2id using a salt that is unique to this realm and
//!    this username ([`password_salt`]). The result, the *verifier*, is all the realm ever receives; the password itself
//!    never leaves the device. The cost is chosen by the realm and published in its hello, and the client refuses
//!    absurd values ([`ClientCost::clamped`]).
//! 2. **On the realm**, the verifier is hashed again with a fresh random salt ([`StoredPassword`]) before it is stored,
//!    so what sits in the database cannot be replayed as a login, and guessing a password from it means redoing the
//!    device-side hash for every guess.
//!
//! Checking is constant time, and an unknown username costs the same as a wrong password ([`StoredPassword::dummy_verify`])
//! so the answer does not reveal which usernames exist.

use zeroize::Zeroizing;

use crate::CryptoError;
use crate::hash::sha256;
use crate::kdf::ct_eq;
use crate::passphrase::{Argon2Params, derive_key};

/// The cost the realm hashes the verifier with before storing it. Modest: it is paid on every login attempt.
pub const STORED_COST: Argon2Params = Argon2Params { memory_kib: 19 * 1024, iterations: 2, parallelism: 1 };

/// The default cost of the device-side hash. Heavy, because it is the one that slows guessing.
pub const DEFAULT_CLIENT_COST: Argon2Params = Argon2Params { memory_kib: 64 * 1024, iterations: 3, parallelism: 1 };

use cryptiom_constants::shared::crypto_suite::password::SALT_DOMAIN;
use cryptiom_constants::shared::crypto_suite::password::RECORD_VERSION;
use cryptiom_constants::shared::crypto_suite::password::RECORD_LEN;

/// What a client will accept as the device-side cost. A realm cannot make a phone allocate gigabytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientCost(pub Argon2Params);

impl ClientCost {
    pub const MAX_MEMORY_KIB: u32 = 512 * 1024;
    pub const MAX_ITERATIONS: u32 = 10;
    /// The least the app will do to a password for a realm: the smallest setting OWASP recommends for Argon2id (19 MiB, 2 passes). A realm that asks for less, or one that was
    /// broken into and made to ask for less, cannot make the sealed copy of an account's keys cheap to guess at. Tests of the protocol, which make many accounts, build with
    /// `weak-costs-for-tests` and may go lower.
    pub const MIN_MEMORY_KIB: u32 = if cfg!(any(test, feature = "weak-costs-for-tests")) { 8 } else { 19 * 1024 };
    pub const MIN_ITERATIONS: u32 = if cfg!(any(test, feature = "weak-costs-for-tests")) { 1 } else { 2 };

    /// The realm's cost if it is within bounds, else an error saying which bound it broke.
    pub fn clamped(p: Argon2Params) -> Result<Self, CryptoError> {
        if p.memory_kib > Self::MAX_MEMORY_KIB {
            return Err(CryptoError::Parameters("this realm asks for more memory than the app will use to check a password"));
        }
        if p.iterations > Self::MAX_ITERATIONS || p.iterations < Self::MIN_ITERATIONS || p.parallelism == 0 || p.parallelism > 4 || p.memory_kib < Self::MIN_MEMORY_KIB {
            return Err(CryptoError::Parameters("this realm's password hashing settings are outside what the app accepts"));
        }
        Ok(Self(p))
    }
}

/// The salt for one account: unique to the realm and the username, so the same password on two realms, or for two
/// people, gives unrelated verifiers, and it can be computed before the first request (no round trip, and no endpoint
/// that reveals whether a username exists).
pub fn password_salt(realm_address: &str, handle: &str) -> [u8; 16] {
    let mut input = SALT_DOMAIN.to_vec();
    input.extend_from_slice(realm_address.as_bytes());
    input.push(0);
    input.extend_from_slice(handle.to_lowercase().as_bytes());
    cryptiom_core::prefix(&sha256(&input))
}

/// The device-side hash of the password: the only password-derived value that leaves the device.
pub fn derive_verifier(password: &str, realm_address: &str, handle: &str, cost: ClientCost) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    derive_key(password.as_bytes(), &password_salt(realm_address, handle), cost.0)
}

use cryptiom_constants::shared::crypto_suite::password::SEAL_DOMAIN;

/// A second key from the same password, unrelated to the verifier (different salt), used on the person's devices to seal the
/// account's secret keys so a new computer can open them with the password alone. The realm never receives it, but anyone
/// who can guess the password can compute it, so it is only as strong as the password and the cost.
pub fn derive_seal_key(password: &str, realm_address: &str, handle: &str, cost: ClientCost) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut input = SEAL_DOMAIN.to_vec();
    input.extend_from_slice(realm_address.as_bytes());
    input.push(0);
    input.extend_from_slice(handle.to_lowercase().as_bytes());
    let salt: [u8; 16] = cryptiom_core::prefix(&sha256(&input));
    derive_key(password.as_bytes(), &salt, cost.0)
}

/// How the realm keeps a password: the second hash, with its own random salt and the cost it used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPassword(Vec<u8>);

impl StoredPassword {
    /// Hashes `verifier` with a new random salt.
    pub fn create(verifier: &[u8; 32], cost: Argon2Params) -> Result<Self, CryptoError> {
        let salt: [u8; 16] = crate::random::array()?;
        let hash = derive_key(verifier, &salt, cost)?;
        let mut record = Vec::with_capacity(RECORD_LEN);
        record.push(RECORD_VERSION);
        record.extend_from_slice(&cost.memory_kib.to_be_bytes());
        record.extend_from_slice(&cost.iterations.to_be_bytes());
        record.extend_from_slice(&cost.parallelism.to_be_bytes());
        record.extend_from_slice(&salt);
        record.extend_from_slice(&*hash);
        Ok(Self(record))
    }

    /// Reads a stored record back. Refuses anything that is not exactly what [`create`](Self::create) writes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != RECORD_LEN || bytes.first() != Some(&RECORD_VERSION) {
            return Err(CryptoError::Parameters("the stored password record is damaged or from a newer version"));
        }
        Ok(Self(bytes.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn parts(&self) -> Option<(Argon2Params, [u8; 16], [u8; 32])> {
        let rest = self.0.get(1..)?;
        let (m, rest) = rest.split_first_chunk::<4>()?;
        let (t, rest) = rest.split_first_chunk::<4>()?;
        let (p, rest) = rest.split_first_chunk::<4>()?;
        let (salt, hash) = rest.split_first_chunk::<16>()?;
        Some((Argon2Params { memory_kib: u32::from_be_bytes(*m), iterations: u32::from_be_bytes(*t), parallelism: u32::from_be_bytes(*p) }, *salt, <[u8; 32]>::try_from(hash).ok()?))
    }

    /// Whether `verifier` is the one this record was made from. Constant time in the hash comparison.
    pub fn verify(&self, verifier: &[u8; 32]) -> Result<bool, CryptoError> {
        let (cost, salt, want) = self.parts().ok_or(CryptoError::Parameters("the stored password record is damaged"))?;
        let got = derive_key(verifier, &salt, cost)?;
        Ok(ct_eq(&*got, &want))
    }

    /// Does the same work as [`verify`](Self::verify) against nothing, for a username that does not exist, so that the
    /// time taken does not tell an attacker which usernames are real.
    pub fn dummy_verify(verifier: &[u8; 32], cost: Argon2Params) {
        let _ = derive_key(verifier, &[0x5a; 16], cost);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: Argon2Params = Argon2Params { memory_kib: 64, iterations: 1, parallelism: 1 };

    #[test]
    fn the_verifier_depends_on_the_password_the_realm_and_the_username() {
        let c = ClientCost::clamped(FAST).unwrap();
        let v = derive_verifier("correct horse", "chat.example:7443", "alice", c).unwrap();
        assert_eq!(*v, *derive_verifier("correct horse", "chat.example:7443", "alice", c).unwrap());
        assert_ne!(*v, *derive_verifier("correct horsf", "chat.example:7443", "alice", c).unwrap());
        assert_ne!(*v, *derive_verifier("correct horse", "other.example:7443", "alice", c).unwrap(), "another realm: unrelated verifier");
        assert_ne!(*v, *derive_verifier("correct horse", "chat.example:7443", "bob", c).unwrap(), "another person: unrelated verifier");
    }

    #[test]
    fn a_stored_password_checks_the_verifier_but_is_not_it() {
        let v = [7u8; 32];
        let stored = StoredPassword::create(&v, FAST).unwrap();
        assert!(stored.verify(&v).unwrap());
        assert!(!stored.verify(&[8u8; 32]).unwrap());
        assert!(!stored.as_bytes().windows(32).any(|w| w == v), "the verifier itself is not in what is stored");
        let again = StoredPassword::create(&v, FAST).unwrap();
        assert_ne!(stored, again, "each record has its own salt");
        assert_eq!(StoredPassword::from_bytes(stored.as_bytes()).unwrap(), stored);
        assert!(StoredPassword::from_bytes(&stored.as_bytes()[1..]).is_err());
        assert!(StoredPassword::from_bytes(&[]).is_err());
    }

    #[test]
    fn a_client_refuses_a_realm_that_asks_for_too_much() {
        assert!(ClientCost::clamped(DEFAULT_CLIENT_COST).is_ok());
        assert!(ClientCost::clamped(Argon2Params { memory_kib: 4 * 1024 * 1024, ..FAST }).is_err());
        assert!(ClientCost::clamped(Argon2Params { iterations: 1000, ..FAST }).is_err());
        assert!(ClientCost::clamped(Argon2Params { iterations: 0, ..FAST }).is_err());
    }
}

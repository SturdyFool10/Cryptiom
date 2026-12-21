//! Sessions, token rotation, and access assertions.
//!
//! RFC 0001 sections 8.2 and 8.3. Access tokens are opaque 256-bit values with a 15-minute life.
//! Refresh tokens last 30 days (sliding) and rotate on every use; a refresh request must carry a
//! device-key signature over the token's hash, so a stolen refresh token alone is useless, and reuse
//! of a rotated token revokes the whole session family. Only SHA-256 hashes of tokens are stored.

use std::collections::HashMap;

use shared_core::{AccountRef, DeviceId, InstallationId, IssuerId, SubjectId, UtcMicros};
use crypto_suite::hash::sha256;
use crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use crypto_suite::{CryptoError, random};
use wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, WireError, cbor};
use thiserror::Error;

pub use constants::shared::sessions::ACCESS_TTL_MICROS;
pub use constants::shared::sessions::REFRESH_TTL_MICROS;
pub use constants::shared::sessions::ASSERTION_MAX_TTL_MICROS;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SessionError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("invalid session")]
    Invalid,
    #[error("token expired")]
    Expired,
    #[error("session was revoked")]
    Revoked,
    #[error("refresh signature is invalid")]
    BadRefreshSignature,
    /// A rotated refresh token was presented again: the family has been revoked. Notify every device.
    #[error("refresh token reuse detected; session family revoked")]
    ReuseDetected { family: FamilyId, account: AccountRef },
    #[error("assertion is invalid: {0}")]
    BadAssertion(&'static str),
}

/// Assurance level carried by every session (section 8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Assurance {
    /// One public-key credential.
    A1 = 1,
    /// A credential with user verification (PIN or biometric), or with TOTP.
    A2 = 2,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FamilyId(pub [u8; 16]);

/// A bearer token. Shown once; the server keeps only its hash.
#[derive(Clone, PartialEq, Eq)]
pub struct Token(pub [u8; 32]);

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(..)")
    }
}

impl Token {
    fn generate() -> Result<Self, CryptoError> {
        random::array().map(Self)
    }
    fn hash(&self) -> [u8; 32] {
        sha256(&self.0)
    }
}

#[derive(Clone, Debug)]
pub struct Tokens {
    pub access: Token,
    pub access_expires_at: UtcMicros,
    pub refresh: Token,
    pub refresh_expires_at: UtcMicros,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    pub family: FamilyId,
    pub account: AccountRef,
    pub device: DeviceId,
    pub assurance: Assurance,
    pub created_at: UtcMicros,
    pub last_used_at: UtcMicros,
}

struct Family {
    account: AccountRef,
    device: DeviceId,
    device_key: VerifyingKey,
    assurance: Assurance,
    created_at: UtcMicros,
    last_used_at: UtcMicros,
    access_hash: [u8; 32],
    access_expires_at: UtcMicros,
    refresh_hash: [u8; 32],
    refresh_expires_at: UtcMicros,
    revoked: bool,
}

/// Session state machine. A persistent adapter stores the same fields; this is the reference logic.
#[derive(Default)]
pub struct SessionManager {
    families: HashMap<FamilyId, Family>,
    by_access: HashMap<[u8; 32], FamilyId>,
    by_refresh: HashMap<[u8; 32], FamilyId>,
    /// Hashes of rotated-out refresh tokens, to detect reuse.
    retired_refresh: HashMap<[u8; 32], FamilyId>,
}

fn t(base: UtcMicros, plus: i64) -> UtcMicros {
    UtcMicros::from_unix_micros(base.as_unix_micros() + plus)
}

/// What a client signs to refresh: `SHA-256(refresh_token) || nonce` (label `session-refresh`).
pub fn refresh_proof_body(refresh: &Token, nonce: &[u8; 16]) -> Vec<u8> {
    [&refresh.hash()[..], nonce].concat()
}

pub fn sign_refresh(device_key: &SigningKey, refresh: &Token, nonce: &[u8; 16]) -> Signature {
    device_key.sign(V, Label::SessionRefresh, &refresh_proof_body(refresh, nonce))
}

impl SessionManager {
    fn mint(&mut self, id: FamilyId, now: UtcMicros) -> Result<Tokens, SessionError> {
        let (access, refresh) = (Token::generate()?, Token::generate()?);
        let fam = self.families.get_mut(&id).ok_or(SessionError::Invalid)?;
        self.by_access.remove(&fam.access_hash);
        self.by_refresh.remove(&fam.refresh_hash);
        fam.access_hash = access.hash();
        fam.access_expires_at = t(now, ACCESS_TTL_MICROS);
        fam.refresh_hash = refresh.hash();
        fam.refresh_expires_at = t(now, REFRESH_TTL_MICROS);
        fam.last_used_at = now;
        self.by_access.insert(fam.access_hash, id);
        self.by_refresh.insert(fam.refresh_hash, id);
        Ok(Tokens { access, access_expires_at: fam.access_expires_at, refresh, refresh_expires_at: fam.refresh_expires_at })
    }

    /// Starts a session after a successful login. `device_key` is the device's certified signing key.
    pub fn issue(&mut self, account: AccountRef, device_key: VerifyingKey, assurance: Assurance, now: UtcMicros) -> Result<(FamilyId, Tokens), SessionError> {
        let id = FamilyId(random::array()?);
        self.families.insert(
            id,
            Family {
                account,
                device: device_key.device_id(),
                device_key,
                assurance,
                created_at: now,
                last_used_at: now,
                access_hash: [0; 32],
                access_expires_at: now,
                refresh_hash: [0; 32],
                refresh_expires_at: now,
                revoked: false,
            },
        );
        Ok((id, self.mint(id, now)?))
    }

    pub fn authenticate(&mut self, access: &Token, now: UtcMicros) -> Result<SessionInfo, SessionError> {
        let id = *self.by_access.get(&access.hash()).ok_or(SessionError::Invalid)?;
        let fam = self.families.get_mut(&id).ok_or(SessionError::Invalid)?;
        if fam.revoked {
            return Err(SessionError::Revoked);
        }
        if now >= fam.access_expires_at {
            return Err(SessionError::Expired);
        }
        fam.last_used_at = now;
        Ok(SessionInfo { family: id, account: fam.account, device: fam.device, assurance: fam.assurance, created_at: fam.created_at, last_used_at: now })
    }

    /// Rotates tokens. Fails if the signature is not from the session's device key, and revokes the
    /// whole family if the presented refresh token was already rotated out.
    pub fn refresh(&mut self, refresh: &Token, nonce: &[u8; 16], sig: &Signature, now: UtcMicros) -> Result<Tokens, SessionError> {
        let h = refresh.hash();
        if let Some(&id) = self.retired_refresh.get(&h) {
            let account = self.families.get(&id).map(|f| f.account).ok_or(SessionError::Invalid)?;
            self.revoke_family(id);
            return Err(SessionError::ReuseDetected { family: id, account });
        }
        let id = *self.by_refresh.get(&h).ok_or(SessionError::Invalid)?;
        let fam = self.families.get(&id).ok_or(SessionError::Invalid)?;
        if fam.revoked {
            return Err(SessionError::Revoked);
        }
        fam.device_key
            .verify(V, Label::SessionRefresh, &refresh_proof_body(refresh, nonce), sig)
            .map_err(|_| SessionError::BadRefreshSignature)?;
        if now >= fam.refresh_expires_at {
            return Err(SessionError::Expired);
        }
        self.retired_refresh.insert(h, id);
        self.mint(id, now)
    }

    pub fn revoke_family(&mut self, id: FamilyId) {
        if let Some(f) = self.families.get_mut(&id) {
            f.revoked = true;
            self.by_access.remove(&f.access_hash);
            self.by_refresh.remove(&f.refresh_hash);
        }
    }

    /// Revokes every session of an account (suspension, deletion, recovery).
    pub fn revoke_account(&mut self, account: &AccountRef) -> usize {
        let ids: Vec<_> = self.families.iter().filter(|(_, f)| f.account == *account && !f.revoked).map(|(i, _)| *i).collect();
        ids.iter().for_each(|i| self.revoke_family(*i));
        ids.len()
    }

    /// Revokes every session of an account except those of `keep` (a password change ends all the other sessions).
    pub fn revoke_account_except(&mut self, account: &AccountRef, keep: &DeviceId) -> usize {
        let ids: Vec<_> = self.families.iter().filter(|(_, f)| f.account == *account && f.device != *keep && !f.revoked).map(|(i, _)| *i).collect();
        ids.iter().for_each(|i| self.revoke_family(*i));
        ids.len()
    }

    /// Revokes one device's sessions (device revocation in the Account Key Log).
    pub fn revoke_device(&mut self, device: &DeviceId) -> usize {
        let ids: Vec<_> = self.families.iter().filter(|(_, f)| f.device == *device && !f.revoked).map(|(i, _)| *i).collect();
        ids.iter().for_each(|i| self.revoke_family(*i));
        ids.len()
    }
}

// ---- access assertions (section 8.3) ------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountStatus {
    Active = 0,
    Suspended = 1,
}

/// A realm-signed statement that this device of this account is logged in, bound to one Guild Server
/// connection through `guild_nonce`. It names no audience, so the Identity Server never learns which
/// Guild Server the user is visiting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessAssertion {
    pub account: AccountRef,
    pub device: DeviceId,
    pub assurance: Assurance,
    pub status: AccountStatus,
    pub issued_at: UtcMicros,
    pub expires_at: UtcMicros,
    pub guild_nonce: [u8; 32],
    pub sig: [u8; 64],
    ext: Vec<(wire::Value, wire::Value)>,
}

impl AccessAssertion {
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        realm_key: &SigningKey,
        account: AccountRef,
        device: DeviceId,
        assurance: Assurance,
        status: AccountStatus,
        issued_at: UtcMicros,
        lifetime_micros: i64,
        guild_nonce: [u8; 32],
    ) -> Result<Self, SessionError> {
        if lifetime_micros <= 0 || lifetime_micros > ASSERTION_MAX_TTL_MICROS {
            return Err(SessionError::BadAssertion("lifetime must be positive and at most 5 minutes"));
        }
        let mut a = Self { account, device, assurance, status, issued_at, expires_at: t(issued_at, lifetime_micros), guild_nonce, sig: [0; 64], ext: vec![] };
        a.sig = realm_key.sign(V, Label::AccessAssertion, &a.signing_body()).to_bytes();
        Ok(a)
    }

    fn unsigned(&self) -> Obj {
        Obj::new()
            .put(0, self.account.issuer.as_bytes())
            .put(1, self.account.subject.as_bytes())
            .put(2, self.device.as_bytes())
            .put(3, self.assurance as u8)
            .put(4, self.status as u8)
            .put_int(5, self.issued_at.as_unix_micros())
            .put_int(6, self.expires_at.as_unix_micros())
            .put(7, self.guild_nonce)
            .ext(&self.ext)
    }

    fn signing_body(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().build())
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().put(8, self.sig).build())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SessionError> {
        let v = cbor::decode(bytes, cbor::Limits::new(512)).map_err(WireError::from)?;
        let r = Reader::new(&v, &[0, 1, 2, 3, 4, 5, 6, 7, 8])?;
        Ok(Self {
            account: AccountRef::new(IssuerId::from_bytes(r.bytes_n(0)?), SubjectId::from_bytes(r.bytes_n(1)?)),
            device: DeviceId::from_bytes(r.bytes_n(2)?),
            assurance: match r.u64(3)? {
                1 => Assurance::A1,
                2 => Assurance::A2,
                _ => return Err(SessionError::BadAssertion("unknown assurance level")),
            },
            status: match r.u64(4)? {
                0 => AccountStatus::Active,
                1 => AccountStatus::Suspended,
                _ => return Err(SessionError::BadAssertion("unknown account status")),
            },
            issued_at: UtcMicros::from_unix_micros(r.i64(5)?),
            expires_at: UtcMicros::from_unix_micros(r.i64(6)?),
            guild_nonce: r.bytes_n(7)?,
            sig: r.bytes_n(8)?,
            ext: r.ext(&[0, 1, 2, 3, 4, 5, 6, 7, 8]),
        })
    }

    /// Guild Server side: realm signature, freshness, this connection's nonce, and an active account.
    /// The caller separately checks the device certificate chain and revocation (section 8.3 step 4).
    pub fn verify(&self, realm_key: &VerifyingKey, expected_nonce: &[u8; 32], now: UtcMicros) -> Result<(), SessionError> {
        realm_key
            .verify(V, Label::AccessAssertion, &self.signing_body(), &Signature::from_bytes(self.sig))
            .map_err(|_| SessionError::BadAssertion("bad realm signature"))?;
        if self.guild_nonce != *expected_nonce {
            return Err(SessionError::BadAssertion("issued for a different connection"));
        }
        if now >= self.expires_at || self.issued_at.since(now) > ASSERTION_MAX_TTL_MICROS {
            return Err(SessionError::BadAssertion("expired or not yet valid"));
        }
        if self.status != AccountStatus::Active {
            return Err(SessionError::BadAssertion("account is suspended"));
        }
        Ok(())
    }
}

fn guild_login_body(guild_nonce: &[u8; 32], installation: &InstallationId, assertion_hash: &[u8; 32]) -> Vec<u8> {
    [&guild_nonce[..], installation.as_bytes(), assertion_hash].concat()
}

/// The device signs `guild_nonce || guild installation_id || SHA-256(assertion)` (label `guild-login`),
/// binding the login to this server. A malicious server cannot replay it elsewhere.
pub fn sign_guild_login(device_key: &SigningKey, guild_nonce: &[u8; 32], installation: &InstallationId, assertion: &AccessAssertion) -> Signature {
    device_key.sign(V, Label::GuildLogin, &guild_login_body(guild_nonce, installation, &sha256(&assertion.encode())))
}

pub fn verify_guild_login(
    device_key: &VerifyingKey,
    guild_nonce: &[u8; 32],
    installation: &InstallationId,
    assertion: &AccessAssertion,
    sig: &Signature,
) -> Result<(), SessionError> {
    device_key
        .verify(V, Label::GuildLogin, &guild_login_body(guild_nonce, installation, &sha256(&assertion.encode())), sig)
        .map_err(|_| SessionError::BadAssertion("bad guild-login signature"))
}

#[cfg(test)]
mod tests;

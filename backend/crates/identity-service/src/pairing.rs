//! The pairing relay (RFC 0001 section 7.5).
//!
//! It carries SPAKE2 messages, confirmations, and sealed payloads between an existing device and a new
//! one. It never sees the pairing code or the session key, so a malicious relay cannot read the
//! payloads or add a device. Each pairing session lives ten minutes and allows one attempt: every
//! `(role, kind)` slot can be written once, and a failed confirmation burns the session.

use cryptiom_core::MutexExt;
use std::collections::HashMap;
use std::sync::Mutex;

use cryptiom_core::{AccountRef, UtcMicros};

pub use cryptiom_constants::backend::identity_service::pairing::PAIRING_TTL_MICROS;
use cryptiom_constants::backend::identity_service::pairing::MAX_SLOT_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    Existing,
    New,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// The sender's SPAKE2 message.
    Spake,
    /// The sender's key confirmation tag.
    Confirm,
    /// The sender's sealed payload.
    Payload,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RelayError {
    Unknown,
    Expired,
    Burned,
    /// This slot was already written: one attempt per session.
    SlotTaken,
    TooLarge,
}

struct Session {
    owner: AccountRef,
    expires_at: UtcMicros,
    burned: bool,
    slots: HashMap<(Role, Kind), Vec<u8>>,
}

#[derive(Default)]
pub struct PairingRelay {
    sessions: Mutex<HashMap<[u8; 8], Session>>,
}

impl PairingRelay {
    /// Opens a session for `owner` (an authenticated device of the account). Returns its public id.
    pub fn open(&self, owner: AccountRef, id: [u8; 8], now: UtcMicros) {
        let mut s = self.sessions.lock_or_recover();
        s.retain(|_, v| v.expires_at > now);
        s.insert(id, Session { owner, expires_at: UtcMicros::from_unix_micros(now.as_unix_micros() + PAIRING_TTL_MICROS), burned: false, slots: HashMap::new() });
    }

    fn live<'a>(s: &'a mut HashMap<[u8; 8], Session>, id: &[u8; 8], now: UtcMicros) -> Result<&'a mut Session, RelayError> {
        let sess = s.get_mut(id).ok_or(RelayError::Unknown)?;
        if sess.burned {
            return Err(RelayError::Burned);
        }
        if sess.expires_at <= now {
            return Err(RelayError::Expired);
        }
        Ok(sess)
    }

    pub fn put(&self, id: &[u8; 8], role: Role, kind: Kind, bytes: &[u8], now: UtcMicros) -> Result<(), RelayError> {
        if bytes.len() > MAX_SLOT_BYTES {
            return Err(RelayError::TooLarge);
        }
        let mut s = self.sessions.lock_or_recover();
        let sess = Self::live(&mut s, id, now)?;
        if sess.slots.contains_key(&(role, kind)) {
            return Err(RelayError::SlotTaken);
        }
        sess.slots.insert((role, kind), bytes.to_vec());
        Ok(())
    }

    pub fn get(&self, id: &[u8; 8], role: Role, kind: Kind, now: UtcMicros) -> Result<Option<Vec<u8>>, RelayError> {
        let mut s = self.sessions.lock_or_recover();
        Ok(Self::live(&mut s, id, now)?.slots.get(&(role, kind)).cloned())
    }

    /// Ends the session for good (a failed confirmation, or the user cancelling). Idempotent.
    pub fn burn(&self, id: &[u8; 8]) {
        if let Some(sess) = self.sessions.lock_or_recover().get_mut(id) {
            sess.burned = true;
            sess.slots.clear();
        }
    }

    pub fn owner(&self, id: &[u8; 8]) -> Option<AccountRef> {
        self.sessions.lock_or_recover().get(id).map(|s| s.owner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_core::{IssuerId, SubjectId};

    fn at(s: i64) -> UtcMicros {
        UtcMicros::from_unix_micros(s * 1_000_000)
    }

    #[test]
    fn slots_are_write_once_sessions_expire_and_burning_is_final() {
        let r = PairingRelay::default();
        let a = AccountRef::new(IssuerId::random(), SubjectId::random());
        let id = [1u8; 8];
        assert_eq!(r.put(&id, Role::New, Kind::Spake, b"x", at(0)), Err(RelayError::Unknown));
        r.open(a, id, at(0));
        assert_eq!(r.owner(&id), Some(a));
        assert_eq!(r.get(&id, Role::New, Kind::Spake, at(1)), Ok(None));
        r.put(&id, Role::New, Kind::Spake, b"hello", at(1)).unwrap();
        assert_eq!(r.get(&id, Role::New, Kind::Spake, at(2)), Ok(Some(b"hello".to_vec())));
        assert_eq!(r.put(&id, Role::New, Kind::Spake, b"again", at(2)), Err(RelayError::SlotTaken), "one attempt: a second message cannot replace the first");
        assert_eq!(r.put(&id, Role::Existing, Kind::Spake, &vec![0; 300_000], at(2)), Err(RelayError::TooLarge));
        r.put(&id, Role::Existing, Kind::Spake, b"mine", at(2)).unwrap();
        assert_eq!(r.get(&id, Role::New, Kind::Spake, at(600)), Err(RelayError::Expired));

        let id2 = [2u8; 8];
        r.open(a, id2, at(0));
        r.put(&id2, Role::New, Kind::Confirm, b"tag", at(1)).unwrap();
        r.burn(&id2);
        assert_eq!(r.get(&id2, Role::New, Kind::Confirm, at(2)), Err(RelayError::Burned), "burning clears the session");
        assert_eq!(r.put(&id2, Role::Existing, Kind::Payload, b"x", at(2)), Err(RelayError::Burned));
        r.burn(&id2);
        r.burn(&[9; 8]); // unknown ids are ignored
    }
}

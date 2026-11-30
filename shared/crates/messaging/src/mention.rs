//! Mentions, declared to the server.
//!
//! A message names whom it is for in its signed header, in the clear. The server needs to know in order to tell the people named: a
//! device cannot keep a connection open to every server it has an account on, so the server sends the person a short ping instead (see
//! `guild-service::pings`). What this gives away is small and already visible in the text of any message that names someone: that this
//! person was pinged, in this channel, at this time. It is not the message.
//!
//! The server also enforces who may do it: naming accounts is for everyone, but naming roles, `@everyone` or `@online` needs the
//! permission to mention everyone.

use cryptiom_core::AccountRef;
use cryptiom_wire::{Reader, Value, WireError, account_from_value, account_to_value};

/// The most accounts one message can name. For more, use a role or `@everyone`.
pub const MAX_MENTIONED_ACCOUNTS: usize = 32;
/// The most roles one message can name.
pub const MAX_MENTIONED_ROLES: usize = 8;

/// Whom a message names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mentions {
    pub accounts: Vec<AccountRef>,
    /// Role ids.
    pub roles: Vec<[u8; 16]>,
    /// Everyone who may read the channel.
    pub everyone: bool,
    /// Everyone who is online when the server accepts the message.
    pub online: bool,
}

impl Mentions {
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty() && self.roles.is_empty() && !self.everyone && !self.online
    }

    /// Whether this names more than particular accounts (so it needs the permission to mention everyone).
    pub fn is_broadcast(&self) -> bool {
        !self.roles.is_empty() || self.everyone || self.online
    }

    /// Whether the lists are within their limits.
    pub fn within_limits(&self) -> bool {
        self.accounts.len() <= MAX_MENTIONED_ACCOUNTS && self.roles.len() <= MAX_MENTIONED_ROLES
    }

    pub fn to_value(&self) -> Value {
        let mut entries = Vec::new();
        if !self.accounts.is_empty() {
            entries.push((Value::Uint(0), Value::Array(self.accounts.iter().map(account_to_value).collect())));
        }
        if !self.roles.is_empty() {
            entries.push((Value::Uint(1), Value::Array(self.roles.iter().map(|r| Value::Bytes(r.to_vec())).collect())));
        }
        if self.everyone {
            entries.push((Value::Uint(2), Value::Bool(true)));
        }
        if self.online {
            entries.push((Value::Uint(3), Value::Bool(true)));
        }
        Value::Map(entries)
    }

    pub fn from_value(v: &Value) -> Result<Self, WireError> {
        let r = Reader::new(v, &[0, 1, 2, 3])?;
        let accounts = r.opt_array(0)?.unwrap_or_default().iter().map(|a| account_from_value(a, 0)).collect::<Result<Vec<_>, _>>()?;
        let roles = r
            .opt_array(1)?
            .unwrap_or_default()
            .iter()
            .map(|b| b.as_bytes().and_then(|b| <[u8; 16]>::try_from(b).ok()).ok_or(WireError::Field { key: 1, expected: "16-byte role ids" }))
            .collect::<Result<Vec<_>, _>>()?;
        let flag = |key| -> Result<bool, WireError> { if r.get(key).is_some() { r.bool(key) } else { Ok(false) } };
        let mentions = Self { accounts, roles, everyone: flag(2)?, online: flag(3)? };
        if !mentions.within_limits() {
            return Err(WireError::Field { key: 17, expected: "at most 32 accounts and 8 roles" });
        }
        Ok(mentions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_core::{IssuerId, SubjectId};

    fn account(n: u8) -> AccountRef {
        AccountRef::new(IssuerId::from_bytes([1; 16]), SubjectId::from_bytes([n; 16]))
    }

    #[test]
    fn mentions_round_trip_and_an_empty_one_says_nothing() {
        assert!(Mentions::default().is_empty());
        let m = Mentions { accounts: vec![account(1), account(2)], roles: vec![[7; 16]], everyone: true, online: false };
        assert_eq!(Mentions::from_value(&m.to_value()).unwrap(), m);
        let only_online = Mentions { online: true, ..Mentions::default() };
        assert_eq!(Mentions::from_value(&only_online.to_value()).unwrap(), only_online);
        assert_eq!(Mentions::from_value(&Mentions::default().to_value()).unwrap(), Mentions::default());
    }

    #[test]
    fn naming_people_is_not_a_broadcast_and_naming_roles_everyone_or_online_is() {
        assert!(!Mentions { accounts: vec![account(1)], ..Mentions::default() }.is_broadcast());
        assert!(Mentions { roles: vec![[1; 16]], ..Mentions::default() }.is_broadcast());
        assert!(Mentions { everyone: true, ..Mentions::default() }.is_broadcast());
        assert!(Mentions { online: true, ..Mentions::default() }.is_broadcast());
    }

    #[test]
    fn too_many_names_are_refused_when_read() {
        let many = Mentions { accounts: (0..=MAX_MENTIONED_ACCOUNTS as u8).map(account).collect(), ..Mentions::default() };
        assert!(!many.within_limits());
        assert!(Mentions::from_value(&many.to_value()).is_err());
        let roles = Mentions { roles: vec![[0; 16]; MAX_MENTIONED_ROLES + 1], ..Mentions::default() };
        assert!(Mentions::from_value(&roles.to_value()).is_err());
    }

    #[test]
    fn damaged_mentions_are_refused() {
        assert!(Mentions::from_value(&Value::Text("x".into())).is_err());
        assert!(Mentions::from_value(&Value::Map(vec![(Value::Uint(1), Value::Array(vec![Value::Bytes(vec![1, 2])]))])).is_err(), "a short role id");
        assert!(Mentions::from_value(&Value::Map(vec![(Value::Uint(9), Value::Null)])).is_err(), "an unknown critical key");
    }
}

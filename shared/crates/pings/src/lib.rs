//! The ping: a short note that something in a guild is for you, and how it travels.
//!
//! A guild server works out who a message is for (see `guild-service::pings`) and sends each of them a ping through their own realm, which
//! holds it until their device collects it. A ping says where something happened, who it was from, and why it is for you. It is a hint,
//! never the message: a device checks the message itself before showing anything of it, and filters pings by its own block and ignore
//! lists before showing even that.

use cryptiom_core::{AccountRef, ChannelId, GuildId, MessageId, SubjectId, UtcMicros};
use cryptiom_wire::{Obj, Reader, Value, WireError, account_from_value, account_to_value};

/// How much a person wants to hear from one guild.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Nothing at all.
    Nothing,
    /// Only what names them: their account, a role they hold, everyone, or the people online.
    Mentions,
    /// Every message.
    All,
}

impl Level {
    pub fn code(self) -> u64 {
        match self {
            Self::Nothing => 0,
            Self::Mentions => 1,
            Self::All => 2,
        }
    }

    pub fn from_code(c: u64) -> Option<Self> {
        Some(match c {
            0 => Self::Nothing,
            1 => Self::Mentions,
            2 => Self::All,
            _ => return None,
        })
    }
}

/// Why a ping was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The message names the person.
    Mention,
    /// It names a role the person holds.
    Role,
    /// It says `@everyone`.
    Everyone,
    /// It says `@online` and the person was online.
    Online,
    /// The person asked for every message.
    Message,
}

impl Reason {
    pub fn code(self) -> u64 {
        match self {
            Self::Mention => 0,
            Self::Role => 1,
            Self::Everyone => 2,
            Self::Online => 3,
            Self::Message => 4,
        }
    }

    pub fn from_code(c: u64) -> Option<Self> {
        Some(match c {
            0 => Self::Mention,
            1 => Self::Role,
            2 => Self::Everyone,
            3 => Self::Online,
            4 => Self::Message,
            _ => return None,
        })
    }
}

/// What a ping says: where, who from, and why. Not what was said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ping {
    pub guild: GuildId,
    pub channel: ChannelId,
    pub message: MessageId,
    pub channel_seq: u64,
    pub sender: AccountRef,
    pub reason: Reason,
    pub at: UtcMicros,
}

impl Ping {
    pub fn to_value(&self) -> Value {
        Obj::new()
            .put(0, self.guild.as_bytes().as_slice())
            .put(1, self.channel.as_bytes().as_slice())
            .put(2, self.message.as_bytes().as_slice())
            .put(3, self.channel_seq)
            .put(4, account_to_value(&self.sender))
            .put(5, self.reason.code())
            .put_int(6, self.at.as_unix_micros())
            .build()
    }

    pub fn from_value(v: &Value) -> Result<Self, WireError> {
        let r = Reader::new(v, &[0, 1, 2, 3, 4, 5, 6])?;
        Ok(Self {
            guild: GuildId::from_bytes(r.bytes_n(0)?),
            channel: ChannelId::from_bytes(r.bytes_n(1)?),
            message: MessageId::from_bytes(r.bytes_n(2)?),
            channel_seq: r.u64(3)?,
            sender: account_from_value(r.req(4)?, 4)?,
            reason: Reason::from_code(r.u64(5)?).ok_or(WireError::Field { key: 5, expected: "a known reason" })?,
            at: UtcMicros::from_unix_micros(r.i64(6)?),
        })
    }
}

/// One ping from a guild server to somebody's realm: for the account with this `subject` there, under the `token` the realm gave them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parcel {
    pub subject: SubjectId,
    pub token: [u8; 32],
    pub ping: Ping,
}

/// The most parcels one delivery carries.
pub const MAX_PARCELS: usize = 2000;

/// The body of a delivery: `[{0: subject, 1: token, 2: ping}, ...]`.
pub fn parcels_to_value(parcels: &[Parcel]) -> Value {
    Value::Array(parcels.iter().map(|p| Obj::new().put(0, p.subject.as_bytes().as_slice()).put(1, p.token.as_slice()).put(2, p.ping.to_value()).build()).collect())
}

pub fn parcels_from_value(v: &Value) -> Result<Vec<Parcel>, WireError> {
    let Value::Array(items) = v else { return Err(WireError::Schema("an array of parcels")) };
    if items.len() > MAX_PARCELS {
        return Err(WireError::Schema("too many parcels in one delivery"));
    }
    items
        .iter()
        .map(|i| {
            let r = Reader::new(i, &[0, 1, 2])?;
            Ok(Parcel { subject: SubjectId::from_bytes(r.bytes_n(0)?), token: r.bytes_n(1)?, ping: Ping::from_value(r.req(2)?)? })
        })
        .collect()
}

/// A ping waiting for a device, with its place in the account's queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Queued {
    pub seq: u64,
    pub ping: Ping,
}

/// What a device collects: `[{0: seq, 1: ping}, ...]`.
pub fn queued_to_value(items: &[Queued]) -> Value {
    Value::Array(items.iter().map(|q| Obj::new().put(0, q.seq).put(1, q.ping.to_value()).build()).collect())
}

pub fn queued_from_value(v: &Value) -> Result<Vec<Queued>, WireError> {
    let Value::Array(items) = v else { return Err(WireError::Schema("an array of pings")) };
    items
        .iter()
        .map(|i| {
            let r = Reader::new(i, &[0, 1])?;
            Ok(Queued { seq: r.u64(0)?, ping: Ping::from_value(r.req(1)?)? })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_core::IssuerId;

    fn ping() -> Ping {
        Ping {
            guild: GuildId::from_bytes([1; 16]),
            channel: ChannelId::from_bytes([2; 16]),
            message: MessageId::from_bytes([3; 16]),
            channel_seq: 42,
            sender: AccountRef::new(IssuerId::from_bytes([4; 16]), SubjectId::from_bytes([5; 16])),
            reason: Reason::Role,
            at: UtcMicros::from_unix_micros(1_700_000_000_000_000),
        }
    }

    #[test]
    fn a_ping_and_its_wrappers_round_trip() {
        assert_eq!(Ping::from_value(&ping().to_value()).unwrap(), ping());
        let parcels = vec![Parcel { subject: SubjectId::from_bytes([9; 16]), token: [7; 32], ping: ping() }];
        assert_eq!(parcels_from_value(&parcels_to_value(&parcels)).unwrap(), parcels);
        let queued = vec![Queued { seq: 3, ping: ping() }];
        assert_eq!(queued_from_value(&queued_to_value(&queued)).unwrap(), queued);
    }

    #[test]
    fn levels_and_reasons_are_known_by_their_codes_and_nothing_else() {
        for l in [Level::Nothing, Level::Mentions, Level::All] {
            assert_eq!(Level::from_code(l.code()), Some(l));
        }
        for r in [Reason::Mention, Reason::Role, Reason::Everyone, Reason::Online, Reason::Message] {
            assert_eq!(Reason::from_code(r.code()), Some(r));
        }
        assert_eq!((Level::from_code(3), Reason::from_code(5)), (None, None));
    }

    #[test]
    fn damaged_pings_and_oversized_deliveries_are_refused() {
        assert!(Ping::from_value(&Value::Text("x".into())).is_err());
        assert!(parcels_from_value(&Value::Null).is_err());
        let mut v = ping().to_value();
        if let Value::Map(m) = &mut v {
            m.retain(|(k, _)| *k != Value::Uint(5));
            m.push((Value::Uint(5), Value::Uint(99)));
        }
        assert!(Ping::from_value(&v).is_err(), "an unknown reason");
        let many = vec![Parcel { subject: SubjectId::from_bytes([9; 16]), token: [7; 32], ping: ping() }; MAX_PARCELS + 1];
        assert!(parcels_from_value(&parcels_to_value(&many)).is_err());
    }
}

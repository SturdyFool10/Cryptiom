//! Gateway frames (RFC 0001 section 6.5).
//!
//! Every WebSocket frame is binary and carries one dCBOR object `{0: op, ? 1: seq, ? 2: data}`.

use cryptiom_wire::{CborError, Limits, Obj, Reader, Value, WireError, cbor};

pub use cryptiom_constants::backend::gateway::frames::SUBPROTOCOL;
pub use cryptiom_constants::backend::gateway::frames::MAX_FRAME_LEN;
pub use cryptiom_constants::backend::gateway::frames::DEFAULT_HEARTBEAT_MS;
pub use cryptiom_constants::backend::gateway::frames::RESUME_WINDOW_SECS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Op {
    Hello = 0,
    Identify = 1,
    Ready = 2,
    Heartbeat = 3,
    HeartbeatAck = 4,
    Subscribe = 5,
    Dispatch = 6,
    Resume = 7,
    InvalidSession = 8,
    Reconnect = 9,
    Ephemeral = 10,
    /// Client to server: the person began typing in a channel, or is still typing (repeat every `TYPING_HEARTBEAT_SECS`).
    TypingStart = 11,
    /// Client to server: the person stopped typing (sent, cleared the box, or left).
    TypingStop = 12,
}

impl Op {
    pub fn from_u64(n: u64) -> Option<Self> {
        Some(match n {
            0 => Self::Hello,
            1 => Self::Identify,
            2 => Self::Ready,
            3 => Self::Heartbeat,
            4 => Self::HeartbeatAck,
            5 => Self::Subscribe,
            6 => Self::Dispatch,
            7 => Self::Resume,
            8 => Self::InvalidSession,
            9 => Self::Reconnect,
            10 => Self::Ephemeral,
            11 => Self::TypingStart,
            12 => Self::TypingStop,
            _ => return None,
        })
    }

    /// Which side may send this op.
    pub fn client_may_send(self) -> bool {
        matches!(self, Self::Identify | Self::Heartbeat | Self::Subscribe | Self::Resume | Self::Ephemeral | Self::TypingStart | Self::TypingStop)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Frame {
    pub op: Op,
    pub seq: Option<u64>,
    pub data: Option<Value>,
}

impl Frame {
    pub fn new(op: Op, data: Option<Value>) -> Self {
        Self { op, seq: None, data }
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&Obj::new().put(0, self.op as u8).put_opt(1, self.seq).put_opt(2, self.data.clone()).build())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let v = cbor::decode(bytes, Limits::new(MAX_FRAME_LEN))?;
        let r = Reader::new(&v, &[0, 1, 2])?;
        let op = Op::from_u64(r.u64(0)?).ok_or(WireError::Field { key: 0, expected: "a known op" })?;
        Ok(Self { op, seq: r.opt_u64(1)?, data: r.get(2).cloned() })
    }
}

/// `HELLO`: heartbeat interval, the server's clock, the installation proof, and capabilities.
pub fn hello(heartbeat_ms: u64, server_now: i64, installation_proof: &[u8; 64], capabilities: &[&str]) -> Frame {
    Frame::new(
        Op::Hello,
        Some(
            Obj::new()
                .put(0, heartbeat_ms)
                .put_int(1, server_now)
                .put(2, installation_proof.as_slice())
                .put(3, Value::Array(capabilities.iter().map(|c| Value::Text((*c).to_owned())).collect()))
                .build(),
        ),
    )
}

pub fn is_malformed(e: &WireError) -> bool {
    matches!(e, WireError::Cbor(CborError::NonShortestForm | CborError::IndefiniteLength | CborError::MapKeyOrder))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_and_reject_bad_input() {
        for op in [Op::Hello, Op::Identify, Op::Ready, Op::Heartbeat, Op::HeartbeatAck, Op::Subscribe, Op::Dispatch, Op::Resume, Op::InvalidSession, Op::Reconnect, Op::Ephemeral, Op::TypingStart, Op::TypingStop] {
            let f = Frame { op, seq: Some(42), data: Some(Value::Text("x".into())) };
            assert_eq!(Frame::decode(&f.encode()).unwrap(), f);
            assert_eq!(Op::from_u64(op as u64), Some(op));
        }
        let bare = Frame::new(Op::Heartbeat, None);
        assert_eq!(Frame::decode(&bare.encode()).unwrap(), bare);
        assert!(Frame::decode(&Obj::new().put(0, 99u64).build().pipe_encode()).is_err(), "unknown op");
        assert!(Frame::decode(&Obj::new().put(5, 1u64).put(0, 3u64).build().pipe_encode()).is_err(), "unknown critical key");
        assert!(Frame::decode(&[0x9f, 0xff]).is_err(), "indefinite length");
        assert!(Frame::decode(&vec![0u8; MAX_FRAME_LEN + 1]).is_err(), "oversize");
        assert!(Frame::decode(b"").is_err());
    }

    trait PipeEncode {
        fn pipe_encode(self) -> Vec<u8>;
    }
    impl PipeEncode for Value {
        fn pipe_encode(self) -> Vec<u8> {
            cbor::encode(&self).unwrap()
        }
    }

    #[test]
    fn direction_rules_and_hello_shape() {
        assert!(Op::Identify.client_may_send() && !Op::Hello.client_may_send() && !Op::Dispatch.client_may_send() && !Op::Ready.client_may_send());
        let h = hello(DEFAULT_HEARTBEAT_MS, 1_700_000_000, &[7; 64], &["resume"]);
        let d = h.data.unwrap();
        assert_eq!(d.get(0).and_then(Value::as_u64), Some(30_000));
        assert_eq!(d.get(2).and_then(Value::as_bytes).map(<[u8]>::len), Some(64));
    }
}

/// The data of `TypingStart` and `TypingStop`: `{0: guild, 1: channel}`.
pub fn typing_target(data: Option<&Value>) -> Option<(cryptiom_core::GuildId, cryptiom_core::ChannelId)> {
    let r = Reader::new(data?, &[0, 1]).ok()?;
    Some((cryptiom_core::GuildId::from_bytes(r.bytes_n::<16>(0).ok()?), cryptiom_core::ChannelId::from_bytes(r.bytes_n::<16>(1).ok()?)))
}

#[cfg(test)]
mod typing_tests {
    use super::*;

    #[test]
    fn typing_ops_are_client_ops_and_carry_a_guild_and_channel() {
        assert!(Op::TypingStart.client_may_send() && Op::TypingStop.client_may_send());
        let data = Obj::new().put(0, [1u8; 16].as_slice()).put(1, [2u8; 16].as_slice()).build();
        let (g, c) = typing_target(Some(&data)).unwrap();
        assert_eq!((g.as_bytes(), c.as_bytes()), (&[1u8; 16], &[2u8; 16]));
        assert!(typing_target(None).is_none());
        assert!(typing_target(Some(&Obj::new().put(0, [1u8; 8].as_slice()).build())).is_none());
    }
}

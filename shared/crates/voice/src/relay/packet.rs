//! The relay's datagrams: kinds, keys, counters and the replay window.

use super::*;

/// Largest media payload (an SFrame packet) inside a datagram.
pub const MAX_PAYLOAD: usize = MAX_DATAGRAM - HEADER - aead::TAG_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Kind {
    Hello = 0,
    Media = 1,
    KeepAlive = 2,
    Bye = 3,
    HelloOk = 4,
    /// Relay to client, every couple of seconds: how the relay is doing and who is losing packets on the way up.
    Report = 5,
    /// Guild server to relay: end this participant's session now (they were removed, moved or went silent). Signed by a trusted guild server.
    Revoke = 6,
}

impl Kind {
    pub(super) fn from(b: u8) -> Option<Self> {
        Some(match b {
            0 => Self::Hello,
            1 => Self::Media,
            2 => Self::KeepAlive,
            3 => Self::Bye,
            4 => Self::HelloOk,
            5 => Self::Report,
            6 => Self::Revoke,
            _ => return None,
        })
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RelayError {
    #[error("malformed datagram")]
    Malformed,
    #[error("ticket is not for this relay, or damaged")]
    BadTicket,
    #[error("ticket signer is not trusted")]
    UntrustedSigner,
    #[error("ticket expired")]
    Expired,
    #[error("authentication failed")]
    Auth,
    #[error("replayed or too old")]
    Replay,
    #[error("payload too large")]
    TooLarge,
    #[error("this session has sent as many packets as its counter can number; renew it with a fresh ticket")]
    CounterExhausted,
    #[error("sealing the ticket failed: {0}")]
    Seal(#[from] cryptiom_crypto_suite::CryptoError),
    #[error(transparent)]
    Wire(#[from] WireError),
}

/// Per-direction packet protection derived from the session key.
pub(super) struct Keys {
    pub(super) up: AeadKey,
    pub(super) down: AeadKey,
}

impl Keys {
    pub(super) fn new(session: &[u8; 32]) -> Self {
        let d = |info: &[u8]| AeadKey::from_bytes(kdf::derive32(b"RFC0001 media", session, info));
        Self { up: d(b"up"), down: d(b"down") }
    }
}

pub(super) fn nonce(dir: u8, counter: u64) -> [u8; 12] {
    let c = counter.to_be_bytes();
    [dir, 0, 0, 0, c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]
}

pub(super) fn header(kind: Kind, participant: u32, counter: u64) -> [u8; HEADER] {
    let (p, c) = (participant.to_be_bytes(), counter.to_be_bytes());
    [WIRE_VERSION, kind as u8, p[0], p[1], p[2], p[3], c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]
}

/// A datagram split into its authenticated header and its body, with the header's fields read out.
pub(super) struct Packet<'a> {
    pub(super) kind: Kind,
    pub(super) participant: u32,
    pub(super) counter: u64,
    pub(super) header: &'a [u8],
    pub(super) body: &'a [u8],
}

impl<'a> Packet<'a> {
    /// `None` for anything that is not a well-formed packet of this protocol version (too short, wrong version,
    /// unknown kind). Never panics, whatever the bytes.
    pub(super) fn parse(data: &'a [u8]) -> Option<Self> {
        let (header, body) = data.split_at_checked(HEADER)?;
        if body.len() < aead::TAG_LEN || *header.first()? != WIRE_VERSION {
            return None;
        }
        Some(Self { kind: Kind::from(*header.get(1)?)?, participant: u32::try_from(cryptiom_core::be_u64(header.get(2..6)?)).ok()?, counter: cryptiom_core::be_u64(header.get(6..14)?), header, body })
    }
}

/// The next number for a send counter, or `None` when it has run out (so a nonce is never used twice).
pub(super) fn next_counter(counter: &mut u64) -> Option<u64> {
    *counter = counter.checked_add(1)?;
    Some(*counter)
}

/// Anti-replay: accepts each counter once, tolerates reordering within the last 128.
#[derive(Default)]
pub(super) struct ReplayWindow {
    pub(super) highest: u64,
    pub(super) seen: u128,
}

impl ReplayWindow {
    /// Checks without recording (record only after the packet authenticates).
    pub(super) fn check(&self, c: u64) -> bool {
        if c == 0 {
            return false;
        }
        if c > self.highest {
            return true;
        }
        let back = self.highest - c;
        back < 128 && self.seen & (1u128 << back) == 0
    }

    pub(super) fn record(&mut self, c: u64) {
        if c > self.highest {
            let shift = c - self.highest;
            self.seen = if shift >= 128 { 0 } else { self.seen << shift };
            self.seen |= 1;
            self.highest = c;
        } else {
            self.seen |= 1u128 << (self.highest - c);
        }
    }
}

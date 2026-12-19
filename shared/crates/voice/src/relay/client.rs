//! A participant's end of the relay hop.

use super::*;

/// What a client gets from the relay.
#[derive(Debug, PartialEq, Eq)]
pub enum Inbound {
    HelloOk,
    /// An SFrame packet from another participant.
    Media { from: u32, payload: Vec<u8> },
    /// How the relay is doing (see [`Report`]).
    Report(Report),
}

/// The client's half of the hop: builds datagrams and opens the relay's.
pub struct MediaClient {
    pub(super) participant: u32,
    pub(super) keys: Keys,
    pub(super) up_counter: u64,
    pub(super) replay: ReplayWindow,
    pub(super) ticket: Vec<u8>,
    /// The highest counter heard from the relay, and how many datagrams arrived and how many were missed since last asked: the loss on the way down.
    pub(super) down_last: u64,
    pub(super) down_received: u32,
    pub(super) down_lost: u32,
}

impl MediaClient {
    /// `ticket` is the sealed ticket from the guild server, `session` its session key.
    pub fn new(participant: u32, session: &[u8; 32], ticket: Vec<u8>) -> Self {
        Self { participant, keys: Keys::new(session), up_counter: 0, replay: ReplayWindow::default(), ticket, down_last: 0, down_received: 0, down_lost: 0 }
    }

    pub fn hello(&self) -> Vec<u8> {
        [vec![WIRE_VERSION, Kind::Hello as u8], self.ticket.clone()].concat()
    }

    pub(super) fn seal(&mut self, kind: Kind, payload: &[u8]) -> Result<Vec<u8>, RelayError> {
        if payload.len() > MAX_PAYLOAD {
            return Err(RelayError::TooLarge);
        }
        let counter = next_counter(&mut self.up_counter).ok_or(RelayError::CounterExhausted)?;
        let h = header(kind, self.participant, counter);
        let ct = aead::seal(&self.keys.up, &nonce(0, counter), &h, payload).map_err(|_| RelayError::Auth)?;
        Ok([h.to_vec(), ct].concat())
    }

    /// Wraps one SFrame packet for the relay.
    pub fn media(&mut self, sframe_packet: &[u8]) -> Result<Vec<u8>, RelayError> {
        self.seal(Kind::Media, sframe_packet)
    }

    /// A keep-alive datagram. Empty (nothing to send) only when this session's send counter has run out, in which
    /// case [`media`](Self::media) reports [`RelayError::CounterExhausted`] and the caller renews the session.
    pub fn keep_alive(&mut self) -> Vec<u8> {
        self.seal(Kind::KeepAlive, b"").unwrap_or_default()
    }

    /// A goodbye datagram; empty under the same condition as [`keep_alive`](Self::keep_alive).
    pub fn bye(&mut self) -> Vec<u8> {
        self.seal(Kind::Bye, b"").unwrap_or_default()
    }

    /// What arrived and what went missing on the way down since the last call, as (received, lost); starts counting again.
    pub fn take_down_loss(&mut self) -> (u32, u32) {
        (std::mem::take(&mut self.down_received), std::mem::take(&mut self.down_lost))
    }

    pub fn open(&mut self, data: &[u8]) -> Result<Inbound, RelayError> {
        let Packet { kind, participant: from, counter, header, body } = Packet::parse(data).ok_or(RelayError::Malformed)?;
        if !self.replay.check(counter) {
            return Err(RelayError::Replay);
        }
        let plain = aead::open(&self.keys.down, &nonce(1, counter), header, body).map_err(|_| RelayError::Auth)?;
        self.replay.record(counter);
        if counter > self.down_last {
            if self.down_last > 0 {
                self.down_lost = self.down_lost.saturating_add(u32::try_from(counter - self.down_last - 1).unwrap_or(u32::MAX).min(1000));
            }
            self.down_last = counter;
        } else {
            self.down_lost = self.down_lost.saturating_sub(1);
        }
        self.down_received = self.down_received.saturating_add(1);
        match kind {
            Kind::HelloOk => Ok(Inbound::HelloOk),
            Kind::Media => Ok(Inbound::Media { from, payload: plain }),
            Kind::Report => Report::decode(&plain).map(Inbound::Report).ok_or(RelayError::Malformed),
            _ => Err(RelayError::Malformed),
        }
    }
}

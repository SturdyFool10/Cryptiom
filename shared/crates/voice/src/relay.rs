//! The media relay's protocol and its sans-IO core (RFC 0001 sections 16.1 and 19.1).
//!
//! The relay forwards *opaque* SFrame packets between the people in one call; it can read none of them.
//! On top of that end-to-end layer, each client-to-relay hop has its own authenticated encryption, so an
//! observer on the path learns neither who is talking nor can inject or replay packets:
//!
//! 1. The guild server decides who may join a call (it has checked the MLS call group and the guild
//!    state). It mints a [`MediaTicket`]: room, participant number, a fresh session key and a join
//!    deadline, signed with its installation key and HPKE-sealed to the relay, so only that relay can
//!    open it and the guild server is the only party that can have made it.
//! 2. The client sends the sealed ticket in a HELLO datagram. The relay opens it, checks the signature
//!    against its trusted guild servers, and answers HELLO_OK. The client holds the same session key
//!    (the guild server gave it over the authenticated control channel).
//! 3. Every later datagram carries a counter and ChaCha20-Poly1305 under a key derived per direction.
//!    The relay re-encrypts each forwarded packet for each receiver, with that receiver's own counter.
//!
//! [`Relay`] does no I/O: feed it datagrams and a clock, it returns datagrams to send. The
//! `voice-relay` binary wraps it in a UDP socket.

use std::collections::HashMap;
use std::net::SocketAddr;

use cryptiom_core::UtcMicros;
use cryptiom_crypto_suite::aead::{self, AeadKey};
use cryptiom_crypto_suite::hpke::{self, HpkePublicKey, HpkeSecretKey, Sealed};
use cryptiom_crypto_suite::kdf;
use cryptiom_crypto_suite::random;
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, WireError, cbor};
use thiserror::Error;

pub const WIRE_VERSION: u8 = 1;
/// Largest datagram either side sends: under a typical path MTU after IP and UDP headers.
pub const MAX_DATAGRAM: usize = 1400;
const HEADER: usize = 14;
/// Largest media payload (an SFrame packet) inside a datagram.
pub const MAX_PAYLOAD: usize = MAX_DATAGRAM - HEADER - aead::TAG_LEN;
const MAX_TICKET: usize = 700;
const HPKE_INFO: &[u8] = b"RFC0001 media-ticket";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Kind {
    Hello = 0,
    Media = 1,
    KeepAlive = 2,
    Bye = 3,
    HelloOk = 4,
    /// Relay to client, every couple of seconds: how the relay is doing and who is losing packets on the way up.
    Report = 5,
}

impl Kind {
    fn from(b: u8) -> Option<Self> {
        Some(match b {
            0 => Self::Hello,
            1 => Self::Media,
            2 => Self::KeepAlive,
            3 => Self::Bye,
            4 => Self::HelloOk,
            5 => Self::Report,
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

/// A call is identified by guild and channel.
pub type Room = ([u8; 16], [u8; 16]);

/// What the guild server grants one participant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaTicket {
    pub room: Room,
    /// Small number naming this participant in the room; other participants see it on each packet.
    pub participant: u32,
    /// HELLO must arrive before this.
    pub join_by: UtcMicros,
    pub session_key: [u8; 32],
    /// One-use: the relay remembers it until it expires.
    pub ticket_id: [u8; 16],
    /// May transmit. Listeners (and stage audience) get a ticket that only receives.
    pub send: bool,
    /// May receive. A participant a moderator deafened gets a ticket that never has anything forwarded to it.
    pub recv: bool,
    /// The session ends here; the client renews with a fresh ticket (which re-checks it still belongs in the call).
    pub session_until: UtcMicros,
}

impl MediaTicket {
    pub fn new(room: Room, participant: u32, join_by: UtcMicros, send: bool, session_until: UtcMicros) -> Result<Self, cryptiom_crypto_suite::CryptoError> {
        Ok(Self { room, participant, join_by, session_key: random::array()?, ticket_id: random::array()?, send, recv: true, session_until })
    }

    /// The same ticket, for someone who may not receive.
    pub fn without_receiving(mut self) -> Self {
        self.recv = false;
        self
    }

    fn body(&self, signer: &VerifyingKey) -> Obj {
        let o = Obj::new().put(0, 1u64).put(1, self.room.0).put(2, self.room.1).put(3, self.participant).put_int(4, self.join_by.as_unix_micros()).put(5, self.session_key).put(6, self.ticket_id).put(7, signer.to_bytes()).put(8, self.send).put_int(9, self.session_until.as_unix_micros());
        // Left out when the ticket may receive, so an ordinary ticket is as it always was.
        if self.recv { o } else { o.put(11, false) }
    }

    /// Signs with the guild server's installation key and seals to the relay's public key.
    pub fn seal(&self, guild_key: &SigningKey, relay: &HpkePublicKey) -> Result<Vec<u8>, cryptiom_crypto_suite::CryptoError> {
        let signer = guild_key.verifying_key();
        let body = cbor::to_bytes(&self.body(&signer).build());
        let sig = guild_key.sign(V, Label::MediaTicket, &body);
        let plain = cbor::to_bytes(&self.body(&signer).put(10, sig.to_bytes()).build());
        let sealed = hpke::seal(relay, HPKE_INFO, b"", &plain)?;
        Ok([sealed.enc.to_vec(), sealed.ciphertext].concat())
    }

    /// Opens a ticket and checks its signature (by the key it names; the caller checks that key is trusted).
    pub fn open(relay: &HpkeSecretKey, bytes: &[u8]) -> Result<(Self, VerifyingKey), RelayError> {
        if bytes.len() < hpke::ENC_LEN + 16 || bytes.len() > MAX_TICKET {
            return Err(RelayError::BadTicket);
        }
        let (enc, ciphertext) = bytes.split_first_chunk::<{ hpke::ENC_LEN }>().ok_or(RelayError::BadTicket)?;
        let sealed = Sealed { enc: *enc, ciphertext: ciphertext.to_vec() };
        let plain = hpke::open(relay, HPKE_INFO, b"", &sealed).map_err(|_| RelayError::BadTicket)?;
        let v = cbor::decode(&plain, cbor::Limits::new(1024)).map_err(WireError::from)?;
        let r = Reader::new(&v, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])?;
        if r.u64(0)? != 1 {
            return Err(RelayError::BadTicket);
        }
        let signer = VerifyingKey::from_bytes(&r.bytes_n(7)?).map_err(|_| RelayError::BadTicket)?;
        let t = Self {
            room: (r.bytes_n(1)?, r.bytes_n(2)?),
            participant: u32::try_from(r.u64(3)?).map_err(|_| RelayError::BadTicket)?,
            join_by: UtcMicros::from_unix_micros(r.i64(4)?),
            session_key: r.bytes_n(5)?,
            ticket_id: r.bytes_n(6)?,
            send: r.bool(8)?,
            recv: r.get(11).is_none_or(|v| !matches!(v, cbor::Value::Bool(false))),
            session_until: UtcMicros::from_unix_micros(r.i64(9)?),
        };
        let body = cbor::encode(&t.body(&signer).build()).map_err(WireError::from)?;
        signer.verify(V, Label::MediaTicket, &body, &Signature::from_bytes(r.bytes_n(10)?)).map_err(|_| RelayError::BadTicket)?;
        Ok((t, signer))
    }
}

/// Per-direction packet protection derived from the session key.
struct Keys {
    up: AeadKey,
    down: AeadKey,
}

impl Keys {
    fn new(session: &[u8; 32]) -> Self {
        let d = |info: &[u8]| AeadKey::from_bytes(kdf::derive32(b"RFC0001 media", session, info));
        Self { up: d(b"up"), down: d(b"down") }
    }
}

fn nonce(dir: u8, counter: u64) -> [u8; 12] {
    let c = counter.to_be_bytes();
    [dir, 0, 0, 0, c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]
}

fn header(kind: Kind, participant: u32, counter: u64) -> [u8; HEADER] {
    let (p, c) = (participant.to_be_bytes(), counter.to_be_bytes());
    [WIRE_VERSION, kind as u8, p[0], p[1], p[2], p[3], c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]
}

/// A datagram split into its authenticated header and its body, with the header's fields read out.
struct Packet<'a> {
    kind: Kind,
    participant: u32,
    counter: u64,
    header: &'a [u8],
    body: &'a [u8],
}

impl<'a> Packet<'a> {
    /// `None` for anything that is not a well-formed packet of this protocol version (too short, wrong version,
    /// unknown kind). Never panics, whatever the bytes.
    fn parse(data: &'a [u8]) -> Option<Self> {
        let (header, body) = data.split_at_checked(HEADER)?;
        if body.len() < aead::TAG_LEN || *header.first()? != WIRE_VERSION {
            return None;
        }
        Some(Self { kind: Kind::from(*header.get(1)?)?, participant: u32::try_from(cryptiom_core::be_u64(header.get(2..6)?)).ok()?, counter: cryptiom_core::be_u64(header.get(6..14)?), header, body })
    }
}

/// The next number for a send counter, or `None` when it has run out (so a nonce is never used twice).
fn next_counter(counter: &mut u64) -> Option<u64> {
    *counter = counter.checked_add(1)?;
    Some(*counter)
}

/// Anti-replay: accepts each counter once, tolerates reordering within the last 128.
#[derive(Default)]
struct ReplayWindow {
    highest: u64,
    seen: u128,
}

impl ReplayWindow {
    /// Checks without recording (record only after the packet authenticates).
    fn check(&self, c: u64) -> bool {
        if c == 0 {
            return false;
        }
        if c > self.highest {
            return true;
        }
        let back = self.highest - c;
        back < 128 && self.seen & (1u128 << back) == 0
    }

    fn record(&mut self, c: u64) {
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

/// One datagram to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing {
    pub to: SocketAddr,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct RelayConfig {
    pub max_participants_per_room: usize,
    pub max_sessions: usize,
    /// A session with no authenticated packet for this long is dropped.
    pub idle_micros: i64,
    /// Packets per second per participant once the burst is spent.
    pub rate_per_sec: u32,
    pub burst: u32,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self { max_participants_per_room: 1000, max_sessions: 100_000, idle_micros: 30_000_000, rate_per_sec: 400, burst: 800 }
    }
}

struct Session {
    addr: SocketAddr,
    keys: Keys,
    replay: ReplayWindow,
    down_counter: u64,
    last_seen: UtcMicros,
    ticket_id: [u8; 16],
    send: bool,
    recv: bool,
    until: UtcMicros,
    tokens: f64,
    refilled: UtcMicros,
    /// The highest counter heard from this participant, and how many datagrams of theirs arrived and how many were missed since the last report: the loss on
    /// their way up to the relay.
    up_last: u64,
    up_received: u32,
    up_lost: u32,
}

/// The most participants a report names (only the ones losing packets are named).
const MAX_REPORT_ENTRIES: usize = 150;

/// What the relay tells everyone in a call every couple of seconds: whether it can keep up, and who is losing packets on the way up to it. A client works out its own
/// losses on the way down from the counters of what it receives.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The relay is too busy to forward everything on time.
    pub overloaded: bool,
    /// How busy the relay is, in thousandths of its time.
    pub load_permille: u16,
    /// Participants that lost packets on the way up to the relay since the last report, with the share lost in thousandths.
    pub losses: Vec<(u32, u16)>,
}

impl Report {
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![u8::from(self.overloaded)];
        out.extend_from_slice(&self.load_permille.to_be_bytes());
        let n = self.losses.len().min(MAX_REPORT_ENTRIES);
        out.push(n as u8);
        for (participant, permille) in self.losses.iter().take(n) {
            out.extend_from_slice(&participant.to_be_bytes());
            out.extend_from_slice(&permille.to_be_bytes());
        }
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let (overloaded, load, n) = (*bytes.first()? != 0, u16::from_be_bytes([*bytes.get(1)?, *bytes.get(2)?]), usize::from(*bytes.get(3)?));
        let losses = bytes.get(4..)?.chunks_exact(6).take(n).map(|c| Some((u32::from_be_bytes([*c.first()?, *c.get(1)?, *c.get(2)?, *c.get(3)?]), u16::from_be_bytes([*c.get(4)?, *c.get(5)?])))).collect::<Option<Vec<_>>>()?;
        (losses.len() == n).then_some(Self { overloaded, load_permille: load, losses })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayStats {
    pub sessions: usize,
    pub forwarded: u64,
    pub dropped_auth: u64,
    pub dropped_rate: u64,
    /// Packets not sent because a session's send counter ran out (it must renew its ticket).
    pub dropped_exhausted: u64,
}

/// The relay's brain. Not thread-safe by itself: the binary owns it on one task.
pub struct Relay {
    cfg: RelayConfig,
    secret: HpkeSecretKey,
    trusted: Vec<VerifyingKey>,
    sessions: HashMap<(Room, u32), Session>,
    by_addr: HashMap<SocketAddr, (Room, u32)>,
    rooms: HashMap<Room, Vec<u32>>,
    /// Ticket ids already used, with their deadline, so a captured HELLO cannot be replayed.
    used: HashMap<[u8; 16], i64>,
    stats: RelayStats,
}

impl Relay {
    pub fn new(cfg: RelayConfig, secret: HpkeSecretKey, trusted: Vec<VerifyingKey>) -> Self {
        Self { cfg, secret, trusted, sessions: HashMap::new(), by_addr: HashMap::new(), rooms: HashMap::new(), used: HashMap::new(), stats: RelayStats::default() }
    }

    #[cfg(test)]
    fn secret_for_test(&self) -> HpkeSecretKey {
        HpkeSecretKey::from_bytes(&self.secret.to_bytes()).expect("valid")
    }

    pub fn public_key(&self) -> HpkePublicKey {
        self.secret.public_key()
    }

    pub fn stats(&self) -> RelayStats {
        RelayStats { sessions: self.sessions.len(), ..self.stats }
    }

    /// Ends one participant's session (a moderator removed them, or the guild server says so).
    pub fn drop_participant(&mut self, room: Room, participant: u32) {
        self.remove(&(room, participant));
    }

    fn remove(&mut self, key: &(Room, u32)) {
        if let Some(s) = self.sessions.remove(key) {
            self.by_addr.remove(&s.addr);
            if let Some(v) = self.rooms.get_mut(&key.0) {
                v.retain(|p| *p != key.1);
                if v.is_empty() {
                    self.rooms.remove(&key.0);
                }
            }
        }
    }

    /// Drops idle sessions and forgotten ticket ids. Call about once a second.
    pub fn tick(&mut self, now: UtcMicros) {
        let idle = self.cfg.idle_micros;
        let dead: Vec<_> = self.sessions.iter().filter(|(_, s)| now.since(s.last_seen) > idle || now.as_unix_micros() > s.until.as_unix_micros()).map(|(k, _)| *k).collect();
        for k in dead {
            self.remove(&k);
        }
        self.used.retain(|_, deadline| *deadline > now.as_unix_micros());
    }

    /// The report every session gets about its call: send these about every two seconds. `load_permille` is how busy the process serving this relay has been
    /// since the last report (in thousandths of its time), and `overloaded` that it is too busy to keep up. Counting starts afresh after each.
    pub fn reports(&mut self, load_permille: u16, overloaded: bool) -> Vec<Outgoing> {
        let rooms: Vec<Room> = self.rooms.keys().copied().collect();
        let mut out = Vec::new();
        for room in rooms {
            let members = self.rooms.get(&room).cloned().unwrap_or_default();
            let mut losses = Vec::new();
            for p in &members {
                let Some(s) = self.sessions.get_mut(&(room, *p)) else { continue };
                let total = u64::from(s.up_received) + u64::from(s.up_lost);
                if s.up_lost > 0 && total > 0 {
                    losses.push((*p, u16::try_from(u64::from(s.up_lost) * 1000 / total).unwrap_or(1000)));
                }
                s.up_received = 0;
                s.up_lost = 0;
            }
            let payload = Report { overloaded, load_permille, losses }.encode();
            for p in members {
                out.extend(self.reply_with(&(room, p), Kind::Report, &payload));
            }
        }
        out
    }

    /// Handles one datagram from `from`. Anything invalid is dropped silently (no replies to strangers,
    /// so the relay cannot be used to reflect or amplify traffic).
    pub fn handle(&mut self, now: UtcMicros, from: SocketAddr, data: &[u8]) -> Vec<Outgoing> {
        if data.len() > MAX_DATAGRAM {
            return Vec::new();
        }
        let (Some(version), Some(kind), Some(rest)) = (data.first(), data.get(1).and_then(|b| Kind::from(*b)), data.get(2..)) else { return Vec::new() };
        if *version != WIRE_VERSION {
            return Vec::new();
        }
        match kind {
            Kind::Hello => self.hello(now, from, rest),
            Kind::Media | Kind::KeepAlive | Kind::Bye => self.data(now, from, data),
            // Only the relay sends these; one arriving from a client is ignored.
            Kind::HelloOk | Kind::Report => Vec::new(),
        }
    }

    fn hello(&mut self, now: UtcMicros, from: SocketAddr, ticket: &[u8]) -> Vec<Outgoing> {
        let Ok((t, signer)) = MediaTicket::open(&self.secret, ticket) else { return Vec::new() };
        if !self.trusted.iter().any(|k| k.to_bytes() == signer.to_bytes()) || now.as_unix_micros() > t.join_by.as_unix_micros() {
            return Vec::new();
        }
        let key = (t.room, t.participant);
        // A repeated HELLO (the client retrying) from the same place just gets another HELLO_OK;
        // from anywhere else it is a replay and is ignored.
        if self.used.contains_key(&t.ticket_id) {
            return match self.sessions.get(&key) {
                Some(s) if s.addr == from && s.ticket_id == t.ticket_id => self.reply(&key, Kind::HelloOk).into_iter().collect(),
                _ => Vec::new(),
            };
        }
        if self.sessions.len() >= self.cfg.max_sessions || self.rooms.get(&t.room).is_some_and(|v| v.len() >= self.cfg.max_participants_per_room && !v.contains(&t.participant)) {
            return Vec::new();
        }
        // A source address serves one session; a new one replaces the old.
        if let Some(old) = self.by_addr.get(&from).copied() {
            self.remove(&old);
        }
        self.remove(&key);
        self.used.insert(t.ticket_id, t.join_by.as_unix_micros());
        self.sessions.insert(key, Session { addr: from, keys: Keys::new(&t.session_key), replay: ReplayWindow::default(), down_counter: 0, last_seen: now, ticket_id: t.ticket_id, send: t.send, recv: t.recv, until: t.session_until, tokens: f64::from(self.cfg.burst), refilled: now, up_last: 0, up_received: 0, up_lost: 0 });
        self.by_addr.insert(from, key);
        self.rooms.entry(t.room).or_default().push(t.participant);
        self.reply(&key, Kind::HelloOk).into_iter().collect()
    }

    /// A relay-originated datagram to a participant (no payload).
    fn reply(&mut self, key: &(Room, u32), kind: Kind) -> Option<Outgoing> {
        self.reply_with(key, kind, b"")
    }

    /// A relay-originated datagram to a participant, carrying `payload`.
    fn reply_with(&mut self, key: &(Room, u32), kind: Kind, payload: &[u8]) -> Option<Outgoing> {
        let s = self.sessions.get_mut(key)?;
        let Some(counter) = next_counter(&mut s.down_counter) else {
            self.stats.dropped_exhausted += 1;
            return None;
        };
        let h = header(kind, key.1, counter);
        let Ok(ct) = aead::seal(&s.keys.down, &nonce(1, counter), &h, payload) else {
            self.stats.dropped_auth += 1;
            return None;
        };
        Some(Outgoing { to: s.addr, bytes: [h.to_vec(), ct].concat() })
    }

    fn data(&mut self, now: UtcMicros, from: SocketAddr, data: &[u8]) -> Vec<Outgoing> {
        let Some(packet) = Packet::parse(data) else { return Vec::new() };
        // Find the session by what it claims; a changed source address is accepted only if it authenticates.
        let Some(key) = self.by_addr.get(&from).copied().filter(|k| k.1 == packet.participant) else {
            return self.rebind(now, from, &packet);
        };
        self.accept(now, key, &packet)
    }

    /// NAT rebinding: the packet is from a new address. Find the participant's session among those that
    /// could own it by trying to authenticate; only the holder of the session key passes.
    fn rebind(&mut self, now: UtcMicros, from: SocketAddr, packet: &Packet<'_>) -> Vec<Outgoing> {
        let candidates: Vec<_> = self.sessions.keys().filter(|k| k.1 == packet.participant).copied().collect();
        for key in candidates {
            let Some(s) = self.sessions.get_mut(&key) else { continue };
            if s.replay.check(packet.counter) && aead::open(&s.keys.up, &nonce(0, packet.counter), packet.header, packet.body).is_ok() {
                let old = std::mem::replace(&mut s.addr, from);
                self.by_addr.remove(&old);
                self.by_addr.insert(from, key);
                return self.accept(now, key, packet);
            }
        }
        self.stats.dropped_auth += 1;
        Vec::new()
    }

    fn accept(&mut self, now: UtcMicros, key: (Room, u32), packet: &Packet<'_>) -> Vec<Outgoing> {
        let (kind, counter) = (packet.kind, packet.counter);
        let cfg = self.cfg.clone();
        let Some(s) = self.sessions.get_mut(&key) else { return Vec::new() };
        if !s.replay.check(counter) {
            self.stats.dropped_auth += 1;
            return Vec::new();
        }
        let Ok(plain) = aead::open(&s.keys.up, &nonce(0, counter), packet.header, packet.body) else {
            self.stats.dropped_auth += 1;
            return Vec::new();
        };
        s.replay.record(counter);
        s.last_seen = now;
        // Counting what is missing from the participant's counters: that is their loss on the way up.
        if counter > s.up_last {
            if s.up_last > 0 {
                s.up_lost = s.up_lost.saturating_add(u32::try_from(counter - s.up_last - 1).unwrap_or(u32::MAX).min(1000));
            }
            s.up_last = counter;
        } else {
            // Late, not lost.
            s.up_lost = s.up_lost.saturating_sub(1);
        }
        s.up_received = s.up_received.saturating_add(1);
        // Token bucket.
        let dt = now.since(s.refilled).max(0) as f64 / 1e6;
        s.tokens = (s.tokens + dt * f64::from(cfg.rate_per_sec)).min(f64::from(cfg.burst));
        s.refilled = now;
        match kind {
            Kind::Bye => {
                self.remove(&key);
                Vec::new()
            }
            Kind::KeepAlive => Vec::new(),
            Kind::Media => {
                if !s.send || now.as_unix_micros() > s.until.as_unix_micros() {
                    self.stats.dropped_auth += 1;
                    return Vec::new();
                }
                if s.tokens < 1.0 {
                    self.stats.dropped_rate += 1;
                    return Vec::new();
                }
                s.tokens -= 1.0;
                let others: Vec<u32> = self.rooms.get(&key.0).map(|v| v.iter().copied().filter(|p| *p != key.1).collect()).unwrap_or_default();
                let mut out = Vec::with_capacity(others.len());
                for p in others {
                    let Some(r) = self.sessions.get_mut(&(key.0, p)).filter(|r| r.recv) else { continue };
                    let Some(down) = next_counter(&mut r.down_counter) else {
                        self.stats.dropped_exhausted += 1;
                        continue;
                    };
                    // The header names the *sender*, so receivers know whose SFrame key to use.
                    let h = header(Kind::Media, key.1, down);
                    if let Ok(ct) = aead::seal(&r.keys.down, &nonce(1, down), &h, &plain) {
                        out.push(Outgoing { to: r.addr, bytes: [h.to_vec(), ct].concat() });
                    }
                }
                self.stats.forwarded += out.len() as u64;
                out
            }
            _ => Vec::new(),
        }
    }
}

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
    participant: u32,
    keys: Keys,
    up_counter: u64,
    replay: ReplayWindow,
    ticket: Vec<u8>,
    /// The highest counter heard from the relay, and how many datagrams arrived and how many were missed since last asked: the loss on the way down.
    down_last: u64,
    down_received: u32,
    down_lost: u32,
}

impl MediaClient {
    /// `ticket` is the sealed ticket from the guild server, `session` its session key.
    pub fn new(participant: u32, session: &[u8; 32], ticket: Vec<u8>) -> Self {
        Self { participant, keys: Keys::new(session), up_counter: 0, replay: ReplayWindow::default(), ticket, down_last: 0, down_received: 0, down_lost: 0 }
    }

    pub fn hello(&self) -> Vec<u8> {
        [vec![WIRE_VERSION, Kind::Hello as u8], self.ticket.clone()].concat()
    }

    fn seal(&mut self, kind: Kind, payload: &[u8]) -> Result<Vec<u8>, RelayError> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: i64) -> UtcMicros {
        UtcMicros::from_unix_micros(s * 1_000_000)
    }

    fn addr(n: u16) -> SocketAddr {
        format!("203.0.113.{}:{}", n % 250 + 1, 40000 + n).parse().unwrap()
    }

    struct World {
        relay: Relay,
        guild: SigningKey,
        room: Room,
    }

    fn world() -> World {
        let guild = SigningKey::generate().unwrap();
        let (sk, _) = hpke::generate_keypair();
        World { relay: Relay::new(RelayConfig::default(), sk, vec![guild.verifying_key()]), guild, room: ([1; 16], [2; 16]) }
    }

    impl World {
        fn ticket(&self, participant: u32, join_by: i64) -> (MediaTicket, Vec<u8>) {
            let tk = MediaTicket::new(self.room, participant, t(join_by), true, t(join_by + 3600)).unwrap();
            let sealed = tk.seal(&self.guild, &self.relay.public_key()).unwrap();
            (tk, sealed)
        }

        fn join(&mut self, participant: u32, from: SocketAddr, now: i64) -> MediaClient {
            let (tk, sealed) = self.ticket(participant, now + 60);
            let mut c = MediaClient::new(participant, &tk.session_key, sealed);
            let out = self.relay.handle(t(now), from, &c.hello());
            assert_eq!(out.len(), 1, "HELLO_OK");
            assert_eq!(c.open(&out[0].bytes).unwrap(), Inbound::HelloOk);
            c
        }
    }

    #[test]
    fn media_reaches_everyone_else_and_only_them() {
        let mut w = world();
        let (a, b, c) = (addr(1), addr(2), addr(3));
        let mut ca = w.join(1, a, 100);
        let mut cb = w.join(2, b, 100);
        let mut cc = w.join(3, c, 100);
        let pkt = ca.media(b"opaque sframe bytes").unwrap();
        let out = w.relay.handle(t(101), a, &pkt);
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|o| o.to != a), "never echoed back");
        for (o, cl) in [(b, &mut cb), (c, &mut cc)] {
            let d = out.iter().find(|x| x.to == o).unwrap();
            assert_eq!(cl.open(&d.bytes).unwrap(), Inbound::Media { from: 1, payload: b"opaque sframe bytes".to_vec() });
        }
        // The relay re-encrypts per receiver: the two forwarded datagrams differ.
        assert_ne!(out[0].bytes, out[1].bytes);
    }

    #[test]
    fn reports_say_who_loses_packets_on_the_way_up_and_clients_count_what_went_missing_on_the_way_down() {
        let mut w = world();
        let (a, b) = (addr(1), addr(2));
        let mut ca = w.join(1, a, 100);
        let mut cb = w.join(2, b, 100);
        // Alice sends four datagrams and the relay hears the first and the last: two went missing on the way up.
        let sent: Vec<Vec<u8>> = (0..4).map(|_| ca.media(b"x").unwrap()).collect();
        w.relay.handle(t(101), a, &sent[0]);
        w.relay.handle(t(101), a, &sent[3]);
        let reports = w.relay.reports(120, true);
        assert_eq!(reports.len(), 2, "every session in the room gets one");
        let to_bob = reports.iter().find(|o| o.to == b).unwrap();
        assert_eq!(cb.open(&to_bob.bytes).unwrap(), Inbound::Report(Report { overloaded: true, load_permille: 120, losses: vec![(1, 500)] }));
        // Bob was sent the hello reply, two forwarded frames he did not open here, and the report: two went missing on the way down.
        assert_eq!(cb.take_down_loss(), (2, 2));
        assert_eq!(cb.take_down_loss(), (0, 0), "counting starts afresh");
        // The next report has nothing to name.
        let again = w.relay.reports(0, false);
        let to_bob = again.iter().find(|o| o.to == b).unwrap();
        assert_eq!(cb.open(&to_bob.bytes).unwrap(), Inbound::Report(Report::default()));
    }

    #[test]
    fn reports_round_trip() {
        let r = Report { overloaded: true, load_permille: 910, losses: vec![(3, 250), (9, 1000)] };
        assert_eq!(Report::decode(&r.encode()), Some(r));
        assert_eq!(Report::decode(&[0, 0, 0, 2, 0, 0, 0, 1, 0, 5]), None, "fewer entries than it says");
        assert_eq!(Report::decode(&[]), None);
    }

    #[test]
    fn rooms_are_separate() {
        let mut w = world();
        let mut ca = w.join(1, addr(1), 100);
        // Someone in another room.
        let other = ([9; 16], [9; 16]);
        let tk = MediaTicket::new(other, 7, t(160), true, t(4000)).unwrap();
        let mut cx = MediaClient::new(7, &tk.session_key, tk.seal(&w.guild, &w.relay.public_key()).unwrap());
        w.relay.handle(t(100), addr(9), &cx.hello());
        let out = w.relay.handle(t(101), addr(1), &ca.media(b"x").unwrap());
        assert!(out.is_empty(), "nobody else in this room");
        let _ = cx.keep_alive();
    }

    #[test]
    fn tickets_must_come_from_a_trusted_guild_for_this_relay_in_time() {
        let mut w = world();
        // Signed by a stranger.
        let evil = SigningKey::generate().unwrap();
        let tk = MediaTicket::new(w.room, 1, t(160), true, t(4000)).unwrap();
        let c = MediaClient::new(1, &tk.session_key, tk.seal(&evil, &w.relay.public_key()).unwrap());
        assert!(w.relay.handle(t(100), addr(1), &c.hello()).is_empty(), "untrusted signer");
        // Sealed to a different relay.
        let (_, other_pk) = hpke::generate_keypair();
        let c = MediaClient::new(1, &tk.session_key, tk.seal(&w.guild, &other_pk).unwrap());
        assert!(w.relay.handle(t(100), addr(1), &c.hello()).is_empty(), "another relay's ticket");
        // Expired.
        let c = MediaClient::new(1, &tk.session_key, tk.seal(&w.guild, &w.relay.public_key()).unwrap());
        assert!(w.relay.handle(t(161), addr(1), &c.hello()).is_empty(), "expired");
        assert!(!w.relay.handle(t(159), addr(1), &c.hello()).is_empty(), "in time");
        assert_eq!(w.relay.stats().sessions, 1);
        // Garbage.
        for junk in [vec![], vec![1], vec![1, 0], vec![1, 0, 9, 9, 9], vec![0; 2000], vec![2, 1, 0, 0]] {
            assert!(w.relay.handle(t(100), addr(5), &junk).is_empty());
        }
    }

    #[test]
    fn a_captured_hello_cannot_be_replayed_from_elsewhere() {
        let mut w = world();
        let (tk, sealed) = w.ticket(1, 160);
        let c = MediaClient::new(1, &tk.session_key, sealed);
        assert_eq!(w.relay.handle(t(100), addr(1), &c.hello()).len(), 1);
        assert!(w.relay.handle(t(101), addr(66), &c.hello()).is_empty(), "attacker replays it from another address");
        assert_eq!(w.relay.handle(t(102), addr(1), &c.hello()).len(), 1, "the client's own retry still works");
        // The attacker did not take over the session.
        let mut cb = w.join(2, addr(2), 103);
        let mut ca = MediaClient::new(1, &tk.session_key, vec![]);
        let out = w.relay.handle(t(104), addr(2), &cb.media(b"hi").unwrap());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].to, addr(1));
        assert_eq!(ca.open(&out[0].bytes).unwrap(), Inbound::Media { from: 2, payload: b"hi".to_vec() });
    }

    #[test]
    fn forged_replayed_and_tampered_packets_are_dropped() {
        let mut w = world();
        let mut ca = w.join(1, addr(1), 100);
        let _cb = w.join(2, addr(2), 100);
        let pkt = ca.media(b"voice").unwrap();
        assert_eq!(w.relay.handle(t(101), addr(1), &pkt).len(), 1);
        assert!(w.relay.handle(t(101), addr(1), &pkt).is_empty(), "replay");
        let mut bad = ca.media(b"voice2").unwrap();
        *bad.last_mut().unwrap() ^= 1;
        assert!(w.relay.handle(t(102), addr(1), &bad).is_empty(), "tampered");
        // Someone who does not hold the key claiming to be participant 1.
        let mut forger = MediaClient::new(1, &[0xAB; 32], vec![]);
        assert!(w.relay.handle(t(102), addr(77), &forger.media(b"x").unwrap()).is_empty(), "forged");
        assert!(w.relay.stats().dropped_auth >= 3);
        // The genuine session is unaffected.
        assert_eq!(w.relay.handle(t(103), addr(1), &ca.media(b"still me").unwrap()).len(), 1);
    }

    #[test]
    fn a_client_survives_nat_rebinding() {
        let mut w = world();
        let mut ca = w.join(1, addr(1), 100);
        let mut cb = w.join(2, addr(2), 100);
        // Participant 1's address changes; its next authentic packet moves the binding.
        let out = w.relay.handle(t(101), addr(11), &ca.media(b"from a new port").unwrap());
        assert_eq!(out.len(), 1);
        let back = w.relay.handle(t(102), addr(2), &cb.media(b"reply").unwrap());
        assert_eq!(back[0].to, addr(11), "now sent to the new address");
    }

    #[test]
    fn the_downlink_rejects_replays_and_tampering_too() {
        let mut w = world();
        let mut ca = w.join(1, addr(1), 100);
        let mut cb = w.join(2, addr(2), 100);
        let out = w.relay.handle(t(101), addr(1), &ca.media(b"x").unwrap());
        assert!(cb.open(&out[0].bytes).is_ok());
        assert_eq!(cb.open(&out[0].bytes), Err(RelayError::Replay));
        let mut t2 = out[0].bytes.clone();
        t2[HEADER] ^= 0x80;
        assert!(cb.open(&t2).is_err());
        assert_eq!(ca.media(&vec![0; MAX_PAYLOAD + 1]), Err(RelayError::TooLarge));
        assert!(ca.media(&vec![0; MAX_PAYLOAD]).is_ok());
    }

    #[test]
    fn replay_window_handles_reordering_and_gaps() {
        let mut r = ReplayWindow::default();
        for c in [5, 3, 4, 200] {
            assert!(r.check(c), "{c}");
            r.record(c);
        }
        assert!(!r.check(3), "seen");
        assert!(!r.check(5), "seen");
        assert!(!r.check(0), "zero is reserved");
        assert!(!r.check(10), "fell out of the 128 window");
        assert!(r.check(150), "within the window and unseen");
    }

    #[test]
    fn rate_limit_idle_expiry_and_bye() {
        let mut w = world();
        w.relay = Relay::new(RelayConfig { burst: 5, rate_per_sec: 1, ..RelayConfig::default() }, w.relay.secret_for_test(), vec![w.guild.verifying_key()]);
        let mut ca = w.join(1, addr(1), 100);
        let mut cb = w.join(2, addr(2), 100);
        let mut delivered = 0;
        for _ in 0..20 {
            delivered += w.relay.handle(t(101), addr(1), &ca.media(b"x").unwrap()).len();
        }
        assert_eq!(delivered, 5, "burst of 5, then dropped");
        assert_eq!(w.relay.stats().dropped_rate, 15);
        // Idle expiry.
        w.relay.tick(t(101 + 31));
        assert_eq!(w.relay.stats().sessions, 0);
        // Bye removes a session at once.
        let mut w = world();
        let mut ca = w.join(1, addr(1), 100);
        let _cb = w.join(2, addr(2), 100);
        w.relay.handle(t(101), addr(1), &ca.bye());
        assert_eq!(w.relay.stats().sessions, 1);
        let _ = cb.keep_alive();
    }

    #[test]
    fn capacity_limits_and_moderator_removal() {
        let mut w = world();
        let secret = w.relay.secret_for_test();
        w.relay = Relay::new(RelayConfig { max_participants_per_room: 2, ..RelayConfig::default() }, secret, vec![w.guild.verifying_key()]);
        let _a = w.join(1, addr(1), 100);
        let _b = w.join(2, addr(2), 100);
        let (tk, sealed) = w.ticket(3, 160);
        let c = MediaClient::new(3, &tk.session_key, sealed);
        assert!(w.relay.handle(t(100), addr(3), &c.hello()).is_empty(), "room is full");
        w.relay.drop_participant(w.room, 2);
        assert_eq!(w.relay.stats().sessions, 1);
        assert_eq!(w.relay.handle(t(101), addr(3), &c.hello()).len(), 1, "room for one more");
    }

    #[test]
    fn listeners_cannot_transmit_and_sessions_end_on_schedule() {
        let mut w = world();
        let mut speaker = w.join(1, addr(1), 100);
        // A listen-only ticket.
        let tk = MediaTicket::new(w.room, 2, t(160), false, t(300)).unwrap();
        let mut listener = MediaClient::new(2, &tk.session_key, tk.seal(&w.guild, &w.relay.public_key()).unwrap());
        assert_eq!(w.relay.handle(t(100), addr(2), &listener.hello()).len(), 1);
        assert!(w.relay.handle(t(101), addr(2), &listener.media(b"sneaky").unwrap()).is_empty(), "no transmit right");
        let heard = w.relay.handle(t(102), addr(1), &speaker.media(b"speech").unwrap());
        assert_eq!(heard.len(), 1, "but it hears the speaker");
        // The listener's session ends at session_until; the speaker's (an hour) does not.
        w.relay.handle(t(299), addr(1), &speaker.keep_alive());
        w.relay.tick(t(301));
        assert_eq!(w.relay.stats().sessions, 1, "the listener's scheduled end came; the live speaker stays");
    }

    #[test]
    fn someone_who_may_not_receive_is_sent_nothing_and_the_flag_survives_the_ticket() {
        let mut w = world();
        let (a, b, c) = (addr(1), addr(2), addr(3));
        let mut ca = w.join(1, a, 100);
        let mut cb = w.join(2, b, 100);
        // Participant 3 holds a ticket that never receives (a moderator deafened them).
        let tk = MediaTicket::new(w.room, 3, t(160), true, t(3700)).unwrap().without_receiving();
        let sealed = tk.seal(&w.guild, &w.relay.public_key()).unwrap();
        let mut cc = MediaClient::new(3, &tk.session_key, sealed.clone());
        assert_eq!(w.relay.handle(t(100), c, &cc.hello()).len(), 1, "they are in the room");
        let (back, _) = MediaTicket::open(&w.relay.secret_for_test(), &sealed).unwrap();
        assert!(!back.recv && back.send);
        let out = w.relay.handle(t(101), a, &ca.media(b"hello").unwrap());
        assert_eq!(out.len(), 1, "only the one who may hear gets it");
        assert_eq!(out[0].to, b);
        assert!(matches!(cb.open(&out[0].bytes), Ok(Inbound::Media { from: 1, .. })));
        // They can still be heard.
        assert_eq!(w.relay.handle(t(102), c, &cc.media(b"mine").unwrap()).len(), 2);
    }

    #[test]
    fn ticket_roundtrip_and_tamper() {
        let guild = SigningKey::generate().unwrap();
        let (sk, pk) = hpke::generate_keypair();
        let tk = MediaTicket::new(([1; 16], [2; 16]), 42, t(10), false, t(900)).unwrap();
        let sealed = tk.seal(&guild, &pk).unwrap();
        let (back, signer) = MediaTicket::open(&sk, &sealed).unwrap();
        assert_eq!(back, tk);
        assert_eq!(signer.to_bytes(), guild.verifying_key().to_bytes());
        for i in [0, 40, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(MediaTicket::open(&sk, &bad).is_err(), "flip at {i}");
        }
        assert!(MediaTicket::open(&sk, &[]).is_err());
    }
}

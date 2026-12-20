//! The relay itself: its sessions, rooms and what it forwards.

use super::*;

/// One datagram to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing {
    pub to: SocketAddr,
    pub bytes: Vec<u8>,
}

/// The default allowance of one participant. It once was 400 a second (burst 800), which is sound and a small picture: a camera at 1080p and 60 frames a second sends
/// 8 100 kbit/s, over a thousand pieces a second, so the relay dropped about half of them as soon as the burst was spent (a couple of seconds in), the pictures went
/// incomplete and the other side lost them. This is the most the client sends with a margin of half again, and a burst for the key frames a picture starts with.
pub const DEFAULT_RATE_PER_SEC: u32 = 2_400;
pub const DEFAULT_BURST: u32 = 4_800;

#[derive(Clone, Debug)]
pub struct RelayConfig {
    pub max_participants_per_room: usize,
    pub max_sessions: usize,
    /// A session with no authenticated packet for this long is dropped.
    pub idle_micros: i64,
    /// Packets per second per participant once the burst is spent. Sound and video share it: a camera at the most the client allows (12 000 kbit/s, 1 000 byte pieces) is about
    /// 1 500 of them a second, and a person talking about 50.
    pub rate_per_sec: u32,
    pub burst: u32,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self { max_participants_per_room: 1000, max_sessions: 100_000, idle_micros: 30_000_000, rate_per_sec: DEFAULT_RATE_PER_SEC, burst: DEFAULT_BURST }
    }
}

pub(super) struct Session {
    pub(super) addr: SocketAddr,
    pub(super) keys: Keys,
    pub(super) replay: ReplayWindow,
    pub(super) down_counter: u64,
    pub(super) last_seen: UtcMicros,
    pub(super) ticket_id: [u8; 16],
    pub(super) send: bool,
    pub(super) recv: bool,
    pub(super) until: UtcMicros,
    pub(super) tokens: f64,
    pub(super) refilled: UtcMicros,
    /// The highest counter heard from this participant, and how many datagrams of theirs arrived and how many were missed since the last report: the loss on
    /// their way up to the relay.
    pub(super) up_last: u64,
    pub(super) up_received: u32,
    pub(super) up_lost: u32,
}

/// The relay's brain. Not thread-safe by itself: the binary owns it on one task.
pub struct Relay {
    pub(super) cfg: RelayConfig,
    pub(super) secret: HpkeSecretKey,
    pub(super) trusted: Vec<VerifyingKey>,
    pub(super) sessions: HashMap<(Room, u32), Session>,
    pub(super) by_addr: HashMap<SocketAddr, (Room, u32)>,
    pub(super) rooms: HashMap<Room, Vec<u32>>,
    /// Ticket ids already used, with their deadline, so a captured HELLO cannot be replayed.
    pub(super) used: HashMap<[u8; 16], i64>,
    pub(super) stats: RelayStats,
}

impl Relay {
    pub fn new(cfg: RelayConfig, secret: HpkeSecretKey, trusted: Vec<VerifyingKey>) -> Self {
        Self { cfg, secret, trusted, sessions: HashMap::new(), by_addr: HashMap::new(), rooms: HashMap::new(), used: HashMap::new(), stats: RelayStats::default() }
    }

    #[cfg(test)]
    pub(super) fn secret_for_test(&self) -> HpkeSecretKey {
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

    pub(super) fn remove(&mut self, key: &(Room, u32)) {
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
            Kind::Revoke => self.revoke(now, rest),
        }
    }

    /// A datagram from a trusted guild server ending one participant's session: `signer(32) issued_at(8) room(32) participant(4) signature(64)`. The signature covers the
    /// rest and must be recent, so a captured one cannot be used later; slots are not reused, so one that is replayed in time ends nothing new.
    pub(super) fn revoke(&mut self, now: UtcMicros, rest: &[u8]) -> Vec<Outgoing> {
        let (Some(signer), Some(issued), Some(room), Some(participant), Some(sig)) = (rest.get(..32), rest.get(32..40), rest.get(40..72), rest.get(72..76), rest.get(76..140)) else { return Vec::new() };
        if rest.len() != 140 {
            return Vec::new();
        }
        let Ok(signer_bytes) = <[u8; 32]>::try_from(signer) else { return Vec::new() };
        let Ok(signer_key) = VerifyingKey::from_bytes(&signer_bytes) else { return Vec::new() };
        let Ok(issued) = <[u8; 8]>::try_from(issued).map(i64::from_be_bytes) else { return Vec::new() };
        let (Ok(a), Ok(b), Ok(p), Ok(sig)) = (<[u8; 16]>::try_from(room.get(..16).unwrap_or_default()), <[u8; 16]>::try_from(room.get(16..).unwrap_or_default()), <[u8; 4]>::try_from(participant), <[u8; 64]>::try_from(sig)) else { return Vec::new() };
        if !self.trusted.iter().any(|k| k.to_bytes() == signer_bytes) || now.as_unix_micros().abs_diff(issued) > REVOKE_VALID_MICROS {
            return Vec::new();
        }
        if signer_key.verify(V, Label::MediaRevoke, rest.get(..76).unwrap_or_default(), &Signature::from_bytes(sig)).is_err() {
            return Vec::new();
        }
        self.drop_participant((a, b), u32::from_be_bytes(p));
        Vec::new()
    }

    pub(super) fn hello(&mut self, now: UtcMicros, from: SocketAddr, ticket: &[u8]) -> Vec<Outgoing> {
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
    pub(super) fn reply(&mut self, key: &(Room, u32), kind: Kind) -> Option<Outgoing> {
        self.reply_with(key, kind, b"")
    }

    /// A relay-originated datagram to a participant, carrying `payload`.
    pub(super) fn reply_with(&mut self, key: &(Room, u32), kind: Kind, payload: &[u8]) -> Option<Outgoing> {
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

    pub(super) fn data(&mut self, now: UtcMicros, from: SocketAddr, data: &[u8]) -> Vec<Outgoing> {
        let Some(packet) = Packet::parse(data) else { return Vec::new() };
        // Find the session by what it claims; a changed source address is accepted only if it authenticates.
        let Some(key) = self.by_addr.get(&from).copied().filter(|k| k.1 == packet.participant) else {
            return self.rebind(now, from, &packet);
        };
        self.accept(now, key, &packet)
    }

    /// NAT rebinding: the packet is from a new address. Find the participant's session among those that
    /// could own it by trying to authenticate; only the holder of the session key passes.
    pub(super) fn rebind(&mut self, now: UtcMicros, from: SocketAddr, packet: &Packet<'_>) -> Vec<Outgoing> {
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

    pub(super) fn accept(&mut self, now: UtcMicros, key: (Room, u32), packet: &Packet<'_>) -> Vec<Outgoing> {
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

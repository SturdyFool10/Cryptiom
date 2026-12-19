//! News from the guild servers as it happens, instead of when the next poll comes round.
//!
//! One WebSocket to each guild server that has a voice channel this account can see (a few connections, however many guilds: the owner's rule). The server speaks first
//! (HELLO, with the installation proof for this connection, checked here against the key already pinned); this device identifies with its guild session, subscribes to
//! the voice channels, and is told the moment anyone joins, leaves, mutes, deafens or goes live. That does not carry the new roster, only that it changed: the client then
//! reads the roster, which is the one place that decides who is in a call. A connection that drops is made again, after a wait that grows to half a minute.
//!
//! The poll stays as the safety net. Everything here is best effort: no push is not an error, only a slower app.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cryptiom_core::{ChannelId, GuildId, MutexExt};
use cryptiom_crypto_suite::sign::Signature;
use cryptiom_pinned_tls::enroll::Enrollment;
use cryptiom_wire::{Obj, Reader, Value, cbor};
use tungstenite::Message;

use crate::{ClientError, Result};

use cryptiom_constants::frontend::client::push::{BEAT, FRAME_MAX, LOOK, MAX_WAIT, MIN_WAIT, SUBPROTOCOL};

// The gateway's ops (RFC 0001 section 6.5), the ones this side uses.
const OP_HELLO: u64 = 0;
const OP_IDENTIFY: u64 = 1;
const OP_READY: u64 = 2;
const OP_HEARTBEAT: u64 = 3;
const OP_SUBSCRIBE: u64 = 5;
const OP_DISPATCH: u64 = 6;

fn net(e: impl std::fmt::Display) -> ClientError {
    ClientError::Network(e.to_string())
}

/// What a connection tells the client: voice channels where something changed, and guilds whose state moved (a nudge with no channel: `NO_CHANNEL`).
pub(crate) type Inbox = Arc<Mutex<BTreeSet<(GuildId, ChannelId)>>>;
/// The channel of a nudge that is about the guild as a whole.
pub(crate) const NO_CHANNEL: ChannelId = ChannelId::from_bytes([0; 16]);

/// How the client is woken (the app sets it to something that makes the worker look at the inbox).
pub(crate) type Waker = Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>;

/// One server's connection, kept up by a thread of its own.
struct Watcher {
    stop: Arc<AtomicBool>,
    token: Arc<Mutex<String>>,
    subs: Arc<Mutex<Vec<(GuildId, ChannelId)>>>,
    /// The guilds on this server, so a connection that was down can look at each of them once it is back.
    guilds: Arc<Mutex<Vec<GuildId>>>,
    /// Counts changes to `subs`, so the thread knows to send them again.
    version: Arc<AtomicU64>,
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[derive(Default)]
pub(crate) struct Push {
    watchers: HashMap<String, Watcher>,
    pub(crate) inbox: Inbox,
    pub(crate) waker: Waker,
}

impl Push {
    /// Makes sure each server in `wanted` (its link, its enrollment, a session token and the voice channels to hear about) has a connection that subscribes to them,
    /// and ends the connections of servers no longer wanted.
    pub(crate) fn follow(&mut self, wanted: Vec<(String, Enrollment, String, Vec<(GuildId, ChannelId)>, Vec<GuildId>)>) {
        let keep: BTreeSet<&String> = wanted.iter().map(|(k, ..)| k).collect();
        self.watchers.retain(|k, _| keep.contains(k));
        for (key, server, token, subs, guilds) in wanted {
            match self.watchers.get(&key) {
                Some(w) => {
                    *w.token.lock_or_recover() = token;
                    *w.guilds.lock_or_recover() = guilds;
                    let mut mine = w.subs.lock_or_recover();
                    if *mine != subs {
                        *mine = subs;
                        w.version.fetch_add(1, Ordering::Relaxed);
                    }
                }
                None => {
                    let w = Watcher { stop: Arc::new(AtomicBool::new(false)), token: Arc::new(Mutex::new(token)), subs: Arc::new(Mutex::new(subs)), guilds: Arc::new(Mutex::new(guilds)), version: Arc::new(AtomicU64::new(1)) };
                    let (stop, tok, subs, guilds, version, inbox, waker) = (w.stop.clone(), w.token.clone(), w.subs.clone(), w.guilds.clone(), w.version.clone(), self.inbox.clone(), self.waker.clone());
                    let started = std::thread::Builder::new().name("gateway".into()).spawn(move || watch(server, stop, tok, subs, guilds, version, inbox, waker));
                    match started {
                        Ok(_) => {
                            self.watchers.insert(key, w);
                        }
                        Err(e) => tracing::warn!(error = %e, "could not start the connection that brings news from a server"),
                    }
                }
            }
        }
    }

    pub(crate) fn take(&self) -> Vec<(GuildId, ChannelId)> {
        std::mem::take(&mut *self.inbox.lock_or_recover()).into_iter().collect()
    }

    #[doc(hidden)]
    pub(crate) fn connections(&self) -> usize {
        self.watchers.len()
    }
}

fn frame(op: u64, data: Option<Value>) -> Message {
    let obj = Obj::new().put(0, op).put_opt(2, data);
    Message::Binary(cbor::to_bytes(&obj.build()).into())
}

/// Keeps one server's connection up until told to stop: a wait that doubles after every failure (to half a minute) and starts over after a connection that worked.
fn watch(server: Enrollment, stop: Arc<AtomicBool>, token: Arc<Mutex<String>>, subs: Arc<Mutex<Vec<(GuildId, ChannelId)>>>, guilds: Arc<Mutex<Vec<GuildId>>>, version: Arc<AtomicU64>, inbox: Inbox, waker: Waker) {
    let mut wait = MIN_WAIT;
    while !stop.load(Ordering::Relaxed) {
        let started = Instant::now();
        match session(&server, &stop, &token, &subs, &guilds, &version, &inbox, &waker) {
            Ok(()) => {}
            Err(e) => tracing::debug!(error = %e, "the connection that brings news from a server ended"),
        }
        // Whatever was missed while it was down is looked for now.
        look_at_everything(&subs, &guilds, &inbox);
        wake(&waker);
        wait = if started.elapsed() > MAX_WAIT { MIN_WAIT } else { (wait * 2).min(MAX_WAIT) };
        let until = Instant::now() + wait;
        while Instant::now() < until && !stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

fn look_at_everything(subs: &Mutex<Vec<(GuildId, ChannelId)>>, guilds: &Mutex<Vec<GuildId>>, inbox: &Inbox) {
    let mut inbox = inbox.lock_or_recover();
    inbox.extend(subs.lock_or_recover().iter().copied());
    inbox.extend(guilds.lock_or_recover().iter().map(|g| (*g, NO_CHANNEL)));
}

fn wake(waker: &Waker) {
    let f = waker.lock_or_recover().clone();
    if let Some(f) = f {
        f();
    }
}

fn session(server: &Enrollment, stop: &AtomicBool, token: &Mutex<String>, subs: &Mutex<Vec<(GuildId, ChannelId)>>, guilds: &Mutex<Vec<GuildId>>, version: &AtomicU64, inbox: &Inbox, waker: &Waker) -> Result<()> {
    let pinned = crate::client::pinned(server)?;
    let (stream, exporter) = crate::client::transport(server)?.into_stream(LOOK)?;
    let mut request = tungstenite::client::IntoClientRequest::into_client_request("ws://cryptiom/v1/gateway").map_err(net)?;
    request.headers_mut().insert("Sec-WebSocket-Protocol", tungstenite::http::HeaderValue::from_static(SUBPROTOCOL));
    // The handshake may take longer than a look.
    stream.sock.set_read_timeout(Some(Duration::from_secs(10))).map_err(net)?;
    let (mut ws, _) = tungstenite::client::client(request, stream).map_err(net)?;
    ws.get_mut().sock.set_read_timeout(Some(LOOK)).map_err(net)?;

    let mut identified = false;
    let mut sent_version = 0;
    let mut last_beat = Instant::now();
    loop {
        if stop.load(Ordering::Relaxed) {
            let _ = ws.close(None);
            return Ok(());
        }
        let v = version.load(Ordering::Relaxed);
        if identified && v != sent_version {
            let pairs = subs.lock_or_recover().iter().map(|(g, c)| Value::Array(vec![Value::Bytes(g.as_bytes().to_vec()), Value::Bytes(c.as_bytes().to_vec())])).collect();
            ws.send(frame(OP_SUBSCRIBE, Some(Value::Array(pairs)))).map_err(net)?;
            // Anything that changed before this connection was subscribed was not heard: the first time, everything is looked at once.
            if sent_version == 0 {
                look_at_everything(subs, guilds, inbox);
                wake(waker);
            }
            sent_version = v;
        }
        if identified && last_beat.elapsed() >= BEAT {
            ws.send(frame(OP_HEARTBEAT, None)).map_err(net)?;
            last_beat = Instant::now();
        }
        let msg = match ws.read() {
            Ok(m) => m,
            Err(tungstenite::Error::Io(e)) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
            Err(e) => return Err(net(e)),
        };
        let Message::Binary(bytes) = msg else {
            if matches!(msg, Message::Close(_)) {
                return Ok(());
            }
            continue;
        };
        if bytes.len() > FRAME_MAX {
            return Err(net("a frame was too big"));
        }
        let v = cbor::decode(&bytes, cbor::Limits::new(FRAME_MAX)).map_err(net)?;
        let op = v.get(0).and_then(Value::as_u64).unwrap_or(u64::MAX);
        let data = v.get(2);
        match op {
            OP_HELLO if !identified => {
                // The server proves it is the one pinned, for this connection, before it is told who this is.
                let proof: [u8; 64] = data.and_then(|d| d.get(2)).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| net("HELLO has no proof"))?;
                cryptiom_server_trust::verify_proof(&pinned, &exporter, &Signature::from_bytes(proof)).map_err(|_| ClientError::WrongServer("the gateway's binding proof does not verify"))?;
                let t: [u8; 32] = cryptiom_core::hex::decode_array(&token.lock_or_recover()).ok_or_else(|| net("the session token is not usable"))?;
                ws.send(frame(OP_IDENTIFY, Some(Obj::new().put(0, t).build()))).map_err(net)?;
            }
            OP_READY => identified = true,
            OP_DISPATCH => {
                let Some(d) = data else { continue };
                let r = Reader::new(d, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]).ok();
                let kind = r.as_ref().and_then(|r| r.text(0).ok()).unwrap_or_default();
                let guild = r.as_ref().and_then(|r| r.bytes_n::<16>(1).ok()).map(GuildId::from_bytes);
                let channel = r.as_ref().and_then(|r| r.bytes_n::<16>(2).ok()).map(ChannelId::from_bytes);
                match (kind, guild, channel) {
                    ("voice_state", Some(g), Some(c)) => {
                        inbox.lock_or_recover().insert((g, c));
                        wake(waker);
                    }
                    // The guild changed (someone joined, a role or a channel changed, a key was shared): the client looks at the guild.
                    ("guild_state", Some(g), _) => {
                        inbox.lock_or_recover().insert((g, NO_CHANNEL));
                        wake(waker);
                    }
                    // The server could not keep up: look at everything.
                    ("resync", ..) => {
                        look_at_everything(subs, guilds, inbox);
                        wake(waker);
                    }
                    _ => {}
                }
            }
            // A server that does not know what this device is: stop and let the next poll sign in again, then try again.
            8 | 9 => return Err(net("the server asked this connection to start over")),
            _ => {}
        }
    }
}

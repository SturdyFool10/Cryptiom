//! The WebSocket gateway (RFC 0001 section 6.5).
//!
//! `GET /v1/gateway` upgrades (HTTP/1.1 over the same pinned TLS) to subprotocol `rfc0001.v1.cbor`.
//! The server speaks first with HELLO, which carries the exporter-bound installation proof; the
//! client then IDENTIFYs with its guild session token and SUBSCRIBEs to channels. Message submission
//! stays on the request API, so the gateway is a delivery channel only.
//!
//! Dispatches carry a per-session sequence number and are buffered for five minutes so a client can
//! RESUME after a drop. Every event is re-checked against who may read the channel right now before
//! it is sent, so a removed member stops receiving immediately (fails closed).

use cryptiom_core::MutexExt;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Extension, State};
use axum::response::Response;
use cryptiom_core::{AccountRef, ChannelId, GuildId, UtcMicros};
use cryptiom_crypto_suite::hash::sha256;
use cryptiom_crypto_suite::{kdf, random};
use cryptiom_eventing::Event;
use cryptiom_guild_service::Session;
use cryptiom_sessions::Token;
use cryptiom_storage::GuildBackend;
use cryptiom_wire::{Obj, Reader, Value};
use tokio::sync::Notify;

use crate::api::{ConnInfo, GatewayState};
use crate::frames::{DEFAULT_HEARTBEAT_MS, Frame, Op, RESUME_WINDOW_SECS, SUBPROTOCOL, hello};

/// A session with no connection attached is dropped after this long (the resume window).
const DETACHED_TTL: Duration = Duration::from_secs(RESUME_WINDOW_SECS);
use cryptiom_constants::backend::gateway::ws::MAX_BUFFERED;
use cryptiom_constants::backend::gateway::ws::MAX_SUBSCRIPTIONS;

struct Inner {
    seq: u64,
    buf: VecDeque<(u64, Vec<u8>)>,
    subs: HashSet<(GuildId, ChannelId)>,
    attached: bool,
    detached_at: Option<Instant>,
    closed: bool,
}

pub(crate) struct WsSession {
    id: [u8; 16],
    resume_hash: [u8; 32],
    account: AccountRef,
    session: Session,
    inner: Mutex<Inner>,
    notify: Notify,
}

#[derive(Default)]
pub(crate) struct Registry(Mutex<HashMap<[u8; 16], Arc<WsSession>>>);

impl WsSession {
    fn push(&self, data: Value) {
        let mut i = self.inner.lock_or_recover();
        i.seq += 1;
        let frame = Frame { op: Op::Dispatch, seq: Some(i.seq), data: Some(data) }.encode();
        let seq = i.seq;
        i.buf.push_back((seq, frame));
        while i.buf.len() > MAX_BUFFERED {
            i.buf.pop_front();
        }
        drop(i);
        self.notify.notify_one();
    }

    fn drain_after(&self, cursor: u64) -> Vec<(u64, Vec<u8>)> {
        self.inner.lock_or_recover().buf.iter().filter(|(s, _)| *s > cursor).cloned().collect()
    }
}

fn dispatch(kind: &str, guild: &GuildId, channel: Option<&ChannelId>, fields: Vec<(u64, Value)>) -> Value {
    let mut o = Obj::new().put(0, kind).put(1, guild.as_bytes());
    if let Some(c) = channel {
        o = o.put(2, c.as_bytes());
    }
    for (k, v) in fields {
        o = o.put(k, v);
    }
    o.build()
}

/// Tells the sessions that watch a channel (and may read it) that someone started or stopped typing there. Never to the typist.
pub(crate) fn announce_typing<S: GuildBackend + 'static>(st: &GatewayState<S>, guild: GuildId, channel: ChannelId, who: AccountRef, typing: bool) {
    let sessions: Vec<Arc<WsSession>> = st.ws_sessions.0.lock_or_recover().values().cloned().collect();
    let watching: Vec<&Arc<WsSession>> = sessions.iter().filter(|s| s.account != who && s.inner.lock_or_recover().subs.contains(&(guild, channel))).collect();
    if watching.is_empty() {
        return;
    }
    let viewers = st.guild.viewers(&guild, &channel).unwrap_or_default();
    for s in watching.into_iter().filter(|s| viewers.contains(&s.account)) {
        s.push(dispatch("typing", &guild, Some(&channel), vec![(3, Value::Bytes(who.issuer.as_bytes().to_vec())), (4, Value::Bytes(who.subject.as_bytes().to_vec())), (5, Value::Bool(typing))]));
    }
}

pub(crate) async fn upgrade<S: GuildBackend + 'static>(State(st): State<Arc<GatewayState<S>>>, Extension(conn): Extension<ConnInfo>, ws: WebSocketUpgrade) -> Response {
    ws.protocols([SUBPROTOCOL]).max_message_size(64 * 1024).on_upgrade(move |socket| run(st, conn, socket))
}

async fn send(socket: &mut WebSocket, f: Frame) -> bool {
    socket.send(Message::Binary(f.encode().into())).await.is_ok()
}

async fn close(socket: &mut WebSocket, code: u16, reason: &'static str) {
    let _ = socket.send(Message::Close(Some(CloseFrame { code, reason: reason.into() }))).await;
}

/// The per-session pump: turns bus events into buffered dispatches, whether or not a connection is attached.
fn spawn_pump<S: GuildBackend + 'static>(st: Arc<GatewayState<S>>, sess: Arc<WsSession>) {
    let Some(subscribe) = st.events.clone() else { return };
    let mut rx = subscribe();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                ev = rx.recv() => {
                    use tokio::sync::broadcast::error::RecvError;
                    match ev {
                        Ok(Event::MessageAccepted { guild, channel, channel_seq, message_id, guild_seq }) => {
                            let wanted = sess.inner.lock_or_recover().subs.contains(&(guild, channel));
                            // Re-check readability now: a removal after subscribing stops delivery at once.
                            if wanted && st.guild.viewers(&guild, &channel).is_ok_and(|v| v.contains(&sess.account)) {
                                sess.push(dispatch("message", &guild, Some(&channel), vec![(3, Value::Uint(channel_seq)), (4, Value::Bytes(message_id.as_bytes().to_vec())), (5, Value::Uint(guild_seq))]));
                            }
                        }
                        Ok(Event::GuildStateChanged { guild, guild_seq }) => {
                            // Prune subscriptions this account can no longer read, then tell it the guild moved.
                            let allowed: HashSet<ChannelId> = st.guild.viewable_channels(&guild, &sess.account).unwrap_or_default().into_iter().collect();
                            let was_member = sess.inner.lock_or_recover().subs.iter().any(|(g, _)| *g == guild);
                            sess.inner.lock_or_recover().subs.retain(|(g, c)| *g != guild || allowed.contains(c));
                            let member = st.guild.member_guilds(&sess.account).map(|m| m.iter().any(|(g, _)| *g == guild)).unwrap_or(false);
                            if member || was_member {
                                sess.push(dispatch("guild_state", &guild, None, vec![(3, Value::Uint(guild_seq)), (6, Value::Bool(member))]));
                            }
                        }
                        Ok(Event::VoiceStateChanged { guild, channel, account, present, speaker, muted, deafened, hand_raised, server_muted, server_deafened, priority, live, camera }) => {
                            // Subscribers of the call or of its attached text channel hear about it, if they may see the call.
                            let companion = cryptiom_guild_service::companion_id(&channel);
                            let wanted = {
                                let i = sess.inner.lock_or_recover();
                                i.subs.contains(&(guild, channel)) || i.subs.contains(&(guild, companion))
                            };
                            if wanted && st.guild.viewers(&guild, &channel).is_ok_and(|v| v.contains(&sess.account)) {
                                sess.push(dispatch("voice_state", &guild, Some(&channel), vec![
                                    (3, Value::Bytes(account.issuer.as_bytes().to_vec())), (4, Value::Bytes(account.subject.as_bytes().to_vec())),
                                    (5, Value::Bool(present)), (6, Value::Bool(speaker)), (7, Value::Bool(muted)), (8, Value::Bool(deafened)), (9, Value::Bool(hand_raised)), (10, Value::Bool(server_muted)), (11, Value::Bool(server_deafened)), (12, Value::Bool(priority)), (13, Value::Bool(live)), (14, Value::Bool(camera)),
                                ]));
                            }
                        }
                        Ok(Event::ChannelEpochAdvanced { guild, channel, epoch }) => {
                            let wanted = sess.inner.lock_or_recover().subs.contains(&(guild, channel));
                            if wanted && st.guild.viewers(&guild, &channel).is_ok_and(|v| v.contains(&sess.account)) {
                                sess.push(dispatch("epoch", &guild, Some(&channel), vec![(3, Value::Uint(epoch))]));
                            }
                        }
                        Err(RecvError::Lagged(_)) => sess.push(dispatch("resync", &GuildId::from_bytes([0; 16]), None, vec![])),
                        Err(RecvError::Closed) => return,
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(1)) => {
                    // Anyone whose last typing start is over 30 seconds old has stopped, whether or not their client said so.
                    for (guild, channel, who) in st.guild.typing_expire_due() {
                        announce_typing(&st, guild, channel, who, false);
                    }
                    let mut i = sess.inner.lock_or_recover();
                    let expired = !i.attached && i.detached_at.is_some_and(|t| t.elapsed() > DETACHED_TTL);
                    if expired || i.closed {
                        i.closed = true;
                        drop(i);
                        st.ws_sessions.0.lock_or_recover().remove(&sess.id);
                        return;
                    }
                }
            }
        }
    });
}

async fn run<S: GuildBackend + 'static>(st: Arc<GatewayState<S>>, conn: ConnInfo, mut socket: WebSocket) {
    let heartbeat = Duration::from_millis(DEFAULT_HEARTBEAT_MS);
    let now = st.guild.directory().now().as_unix_micros();
    if !send(&mut socket, hello(DEFAULT_HEARTBEAT_MS, now, &conn.proof, &["resume"])).await {
        return;
    }

    // The first client frame must be IDENTIFY or RESUME, within one heartbeat interval.
    let first = tokio::time::timeout(heartbeat, socket.recv()).await;
    let Some(Ok(Message::Binary(bytes))) = first.ok().flatten() else { return close(&mut socket, 4000, "expected IDENTIFY or RESUME").await };
    let Ok(frame) = Frame::decode(&bytes) else { return close(&mut socket, 4001, "malformed frame").await };

    let (sess, mut cursor) = match frame.op {
        Op::Identify => {
            let Some(data) = frame.data else { return close(&mut socket, 4001, "malformed frame").await };
            let token = Reader::new(&data, &[0, 1, 2]).ok().and_then(|r| r.bytes_n::<32>(0).ok()).map(Token);
            let session: Option<Session> = match token {
                Some(t) => st.session_for_token(&t).await,
                None => None,
            };
            let Some(session) = session else {
                let _ = send(&mut socket, Frame::new(Op::InvalidSession, None)).await;
                return close(&mut socket, 4003, "authentication failed").await;
            };
            let (Ok(id), Ok(resume)) = (random::array::<16>(), random::array::<32>()) else { return };
            let guilds = st.guild.member_guilds(&session.account).unwrap_or_default();
            let sess = Arc::new(WsSession {
                id,
                resume_hash: sha256(&resume),
                account: session.account,
                session,
                inner: Mutex::new(Inner { seq: 0, buf: VecDeque::new(), subs: HashSet::new(), attached: true, detached_at: None, closed: false }),
                notify: Notify::new(),
            });
            st.ws_sessions.0.lock_or_recover().insert(id, sess.clone());
            spawn_pump(st.clone(), sess.clone());
            let ready = Obj::new()
                .put(0, id)
                .put(1, resume)
                .put(2, Value::Array(guilds.iter().map(|(g, h)| Value::Array(vec![Value::Bytes(g.as_bytes().to_vec()), Value::Uint(h.seq), Value::Bytes(h.hash.to_vec())])).collect()))
                .build();
            if !send(&mut socket, Frame::new(Op::Ready, Some(ready))).await {
                return;
            }
            (sess, 0)
        }
        Op::Resume => {
            let parsed = frame.data.as_ref().and_then(|d| Reader::new(d, &[0, 1, 2]).ok().and_then(|r| Some((r.bytes_n::<16>(0).ok()?, r.bytes_n::<32>(1).ok()?, r.u64(2).ok()?))));
            let found = parsed.and_then(|(id, token, last)| {
                let sess = st.ws_sessions.0.lock_or_recover().get(&id).cloned()?;
                // Constant-time check of the resume token against its stored hash.
                (kdf::ct_eq(&sha256(&token), &sess.resume_hash) && !sess.inner.lock_or_recover().closed).then_some((sess, last))
            });
            let Some((sess, last)) = found else {
                // Resume impossible: the client re-identifies and syncs through the request API.
                let _ = send(&mut socket, Frame::new(Op::InvalidSession, None)).await;
                return close(&mut socket, 4003, "cannot resume").await;
            };
            if st.refresh_account_status(sess.account).await.is_err() {
                let _ = send(&mut socket, Frame::new(Op::InvalidSession, None)).await;
                return close(&mut socket, 4003, "account is no longer active").await;
            }
            {
                let mut i = sess.inner.lock_or_recover();
                i.attached = true;
                i.detached_at = None;
            }
            (sess, last)
        }
        _ => return close(&mut socket, 4001, "expected IDENTIFY or RESUME").await,
    };

    let mut missed = 0u32;
    let mut tick = tokio::time::interval(heartbeat);
    tick.tick().await;
    let reason: &'static str = 'conn: loop {
        // Flush anything buffered past the cursor.
        for (seq, bytes) in sess.drain_after(cursor) {
            if socket.send(Message::Binary(bytes.into())).await.is_err() {
                break 'conn "send failed";
            }
            cursor = seq;
        }
        tokio::select! {
            _ = sess.notify.notified() => {}
            _ = tick.tick() => {
                missed += 1;
                if missed > 2 { break 'conn "missed heartbeats"; }
            }
            msg = socket.recv() => {
                let Some(Ok(msg)) = msg else { break 'conn "closed" };
                let Message::Binary(bytes) = msg else {
                    if matches!(msg, Message::Close(_)) { break 'conn "closed" }
                    continue;
                };
                let Ok(frame) = Frame::decode(&bytes) else { close(&mut socket, 4001, "malformed frame").await; break 'conn "malformed" };
                if !frame.op.client_may_send() { close(&mut socket, 4002, "server-only op").await; break 'conn "bad op" }
                match frame.op {
                    Op::Heartbeat => {
                        missed = 0;
                        st.guild.voice_touch(&sess.account);
                        let ack = Obj::new().put_int(0, UtcMicros::now().as_unix_micros()).build();
                        if !send(&mut socket, Frame::new(Op::HeartbeatAck, Some(ack))).await { break 'conn "send failed" }
                    }
                    Op::Subscribe => {
                        // SUBSCRIBE replaces the previous set. Only channels the account may view are accepted.
                        let pairs = frame.data.as_ref().and_then(|d| match d {
                            Value::Array(a) => a.iter().map(|p| match p {
                                Value::Array(x) => match x.as_slice() {
                                    [Value::Bytes(g), Value::Bytes(c)] => Some((GuildId::from_bytes(g.as_slice().try_into().ok()?), ChannelId::from_bytes(c.as_slice().try_into().ok()?))),
                                    _ => None,
                                },
                                _ => None,
                            }).collect::<Option<Vec<_>>>(),
                            _ => None,
                        });
                        let Some(pairs) = pairs.filter(|p| p.len() <= MAX_SUBSCRIPTIONS) else { close(&mut socket, 4001, "malformed subscribe").await; break 'conn "malformed" };
                        let mut accepted = HashSet::new();
                        for (g, c) in pairs {
                            if st.guild.viewable_channels(&g, &sess.account).is_ok_and(|v| v.contains(&c)) {
                                accepted.insert((g, c));
                            }
                        }
                        sess.inner.lock_or_recover().subs = accepted;
                    }
                    Op::TypingStart | Op::TypingStop => {
                        let Some((guild, channel)) = crate::frames::typing_target(frame.data.as_ref()) else { close(&mut socket, 4001, "malformed typing").await; break 'conn "malformed" };
                        // Only for a channel this connection watches, which it could subscribe to only if it may read it.
                        if sess.inner.lock_or_recover().subs.contains(&(guild, channel)) {
                            let session = sess.session;
                            let g = st.guild.clone();
                            let start = frame.op == Op::TypingStart;
                            let changed = tokio::task::spawn_blocking(move || if start { g.typing_start(&session, &guild, &channel) } else { g.typing_stop(&session, &guild, &channel) }).await;
                            if let Ok(Ok(true)) = changed {
                                announce_typing(&st, guild, channel, sess.account, start);
                            }
                        }
                    }
                    Op::Ephemeral => { /* presence is relayed in a later phase; never stored */ }
                    Op::Identify | Op::Resume => { close(&mut socket, 4005, "already identified").await; break 'conn "bad op" }
                    _ => {}
                }
            }
        }
    };
    let _ = reason;
    let mut i = sess.inner.lock_or_recover();
    i.attached = false;
    i.detached_at = Some(Instant::now());
}

use std::time::Duration;

use cryptiom_core::{ChannelId, GuildId, Head, MessageId, UtcMicros};
use cryptiom_crypto_suite::SuiteId;
use cryptiom_crypto_suite::sign::Signature;
use cryptiom_guild_state::{Channel, ChannelKind, EventBody, GuildEvent, HistoryPolicy, Permissions};
use cryptiom_messaging::{Header, SecurityMode, SignOnlyEnvelope, VisibleKind};
use cryptiom_server_pki::installation_exporter;
use cryptiom_server_trust::verify_proof;
use cryptiom_wire::{Obj, Value, cbor};
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use crate::frames::{Frame, Op, SUBPROTOCOL};
use crate::tests::{Server, connect, decode, hex};

use cryptiom_sessions::{AccessAssertion, AccountStatus, Assurance, sign_guild_login};

type Ws = tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

/// Logs in over HTTP/2 and returns the bearer token (as hex and bytes) plus the HTTP connection.
async fn login(s: &Server) -> (crate::tests::Conn, String, [u8; 32]) {
    let mut c = connect(s.addr, s.client_cfg.clone()).await.unwrap();
    let r = c.call("GET", "/v1/hello", None, vec![]).await;
    let nonce: [u8; 32] = decode(&r.body).get(3).and_then(Value::as_bytes).unwrap().try_into().unwrap();
    let asr = AccessAssertion::issue(&s.realm, s.owner.acct, s.owner.dev.verifying_key().device_id(), Assurance::A1, AccountStatus::Active, UtcMicros::now(), 60 * 1_000_000, nonce).unwrap();
    let sig = sign_guild_login(&s.owner.dev, &nonce, &s.install_id, &asr);
    let body = cbor::encode(&Value::Map(vec![(Value::Uint(0), Value::Bytes(asr.encode())), (Value::Uint(1), Value::Bytes(sig.to_bytes().to_vec()))])).unwrap();
    let r = c.call("POST", "/v1/login", None, body).await;
    assert_eq!(r.status, 200);
    let raw: [u8; 32] = decode(&r.body).get(0).and_then(Value::as_bytes).unwrap().try_into().unwrap();
    (c, hex(&raw), raw)
}

/// Opens the WebSocket (HTTP/1.1 upgrade over the pinned TLS) and verifies HELLO's installation proof.
async fn open_ws(s: &Server) -> Ws {
    let mut cfg = (*s.client_cfg).clone();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(s.addr).await.unwrap();
    let tls = TlsConnector::from(std::sync::Arc::new(cfg)).connect(ServerName::IpAddress(s.addr.ip().into()), tcp).await.unwrap();
    let exporter = installation_exporter(tls.get_ref().1).unwrap();
    let mut req = format!("wss://127.0.0.1:{}/v1/gateway", s.addr.port()).into_client_request().unwrap();
    req.headers_mut().insert("Sec-WebSocket-Protocol", SUBPROTOCOL.parse().unwrap());
    let (mut ws, resp) = tokio_tungstenite::client_async(req, tls).await.unwrap();
    assert_eq!(resp.headers().get("sec-websocket-protocol").unwrap(), SUBPROTOCOL);
    let hello = next_frame(&mut ws).await;
    assert_eq!(hello.op, Op::Hello);
    let d = hello.data.unwrap();
    let proof = Signature::from_bytes(d.get(2).and_then(Value::as_bytes).unwrap().try_into().unwrap());
    verify_proof(&s.install_pub, &exporter, &proof).expect("HELLO carries the exporter-bound installation proof");
    assert_eq!(d.get(0).and_then(Value::as_u64), Some(30_000));
    ws
}

async fn next_frame(ws: &mut Ws) -> Frame {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.expect("frame within 5s").expect("stream open").expect("no error") {
            Message::Binary(b) => return Frame::decode(&b).unwrap(),
            Message::Close(_) => panic!("closed unexpectedly"),
            _ => continue,
        }
    }
}

async fn no_frame(ws: &mut Ws) {
    assert!(tokio::time::timeout(Duration::from_millis(400), ws.next()).await.is_err(), "nothing should arrive");
}

async fn send(ws: &mut Ws, f: Frame) {
    ws.send(Message::Binary(f.encode().into())).await.unwrap();
}

async fn expect_closed(ws: &mut Ws) {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await.expect("closes within 5s") {
            None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return,
            Some(Ok(_)) => continue,
        }
    }
}

fn identify(token: [u8; 32]) -> Frame {
    Frame::new(Op::Identify, Some(Obj::new().put(0, token).put(1, 1u64).build()))
}

fn subscribe(pairs: &[(GuildId, ChannelId)]) -> Frame {
    Frame::new(Op::Subscribe, Some(Value::Array(pairs.iter().map(|(g, c)| Value::Array(vec![Value::Bytes(g.as_bytes().to_vec()), Value::Bytes(c.as_bytes().to_vec())])).collect())))
}

pub(crate) struct Fixture {
    pub(crate) http: crate::tests::Conn,
    pub(crate) token_hex: String,
    pub(crate) token: [u8; 32],
    pub(crate) gid: GuildId,
    pub(crate) ch: ChannelId,
    pub(crate) head: Head,
}

pub(crate) async fn setup(s: &Server) -> Fixture {
    let (mut http, token_hex, token) = login(s).await;
    let o = &s.owner;
    let (gid, ch) = (GuildId::new_v7(), ChannelId::new_v7());
    let create = GuildEvent::new(&o.dev, o.acct, None, UtcMicros::now(), EventBody::GuildCreate { guild_id: gid, meta: vec![], min_suite: SuiteId::V1, everyone_permissions: Permissions::DEFAULT_EVERYONE.bits() });
    assert_eq!(http.call("POST", "/v1/guilds", Some(&token_hex), create.encode()).await.status, 201);
    let chan = GuildEvent::new(&o.dev, o.acct, Some(create.head()), UtcMicros::now(), EventBody::ChannelUpsert { channel: Channel { id: ch, meta: vec![], kind: ChannelKind::Text, overwrites: vec![], history: HistoryPolicy::Shareable, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None, expire_secs: 0 } });
    let r = http.call("POST", &format!("/v1/guilds/{}/events", hex(gid.as_bytes())), Some(&token_hex), chan.encode()).await;
    assert_eq!(r.status, 200);
    Fixture { http, token_hex, token, gid, ch, head: chan.head() }
}

impl Fixture {
    /// Submit an owner guild event (settings change) to make the guild state move.
    async fn bump(&mut self, s: &Server) -> u64 {
        let o = &s.owner;
        let ev = GuildEvent::new(&o.dev, o.acct, Some(self.head), UtcMicros::now(), EventBody::SettingsUpdate { meta: vec![] });
        let r = self.http.call("POST", &format!("/v1/guilds/{}/events", hex(self.gid.as_bytes())), Some(&self.token_hex), ev.encode()).await;
        assert_eq!(r.status, 200);
        self.head = ev.head();
        ev.seq
    }
}

#[tokio::test]
async fn identify_subscribe_and_receive_live_dispatches() {
    let s = crate::tests::start().await;
    let mut f = setup(&s).await;
    let mut ws = open_ws(&s).await;
    send(&mut ws, identify(f.token)).await;
    let ready = next_frame(&mut ws).await;
    assert_eq!(ready.op, Op::Ready);
    let d = ready.data.unwrap();
    assert_eq!(d.get(0).and_then(Value::as_bytes).map(<[u8]>::len), Some(16), "session id");
    assert_eq!(d.get(1).and_then(Value::as_bytes).map(<[u8]>::len), Some(32), "resume token");
    let Some(Value::Array(guilds)) = d.get(2) else { panic!("guild list") };
    assert_eq!(guilds.len(), 1, "READY lists the guilds this account belongs to");

    send(&mut ws, subscribe(&[(f.gid, f.ch)])).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // A message accepted over the request API is pushed to the subscriber, with a session sequence number.
    let o = &s.owner;
    let mut h = Header::new(SecurityMode::SignOnly, f.gid, f.ch, MessageId::new_v7(), o.acct, o.dev.verifying_key().device_id(), 1, UtcMicros::now(), f.head, Head::new(1, [1; 32]), Head::new(0, [0; 32]));
    h.kind = Some(VisibleKind::SignOnlyMessage);
    let env = SignOnlyEnvelope::sign(&o.dev, h, "text/plain", b"live".to_vec(), vec![], None).unwrap().encode();
    let r = f.http.call("POST", &format!("/v1/guilds/{}/messages", hex(f.gid.as_bytes())), Some(&f.token_hex), env).await;
    assert_eq!(r.status, 201);
    let msg = next_frame(&mut ws).await;
    assert_eq!((msg.op, msg.seq), (Op::Dispatch, Some(1)));
    let d = msg.data.unwrap();
    assert_eq!(d.get(0).and_then(Value::as_text), Some("message"));
    assert_eq!(d.get(2).and_then(Value::as_bytes).unwrap(), f.ch.as_bytes());
    assert_eq!(d.get(3).and_then(Value::as_u64), Some(1), "channel_seq");

    // Heartbeats are acknowledged with the server's time.
    send(&mut ws, Frame::new(Op::Heartbeat, None)).await;
    let ack = next_frame(&mut ws).await;
    assert_eq!(ack.op, Op::HeartbeatAck);
    assert!(ack.data.unwrap().get(0).and_then(Value::as_i64).is_some());
}

#[tokio::test]
async fn only_subscribed_readable_channels_are_delivered() {
    let s = crate::tests::start().await;
    let mut f = setup(&s).await;
    let mut ws = open_ws(&s).await;
    send(&mut ws, identify(f.token)).await;
    assert_eq!(next_frame(&mut ws).await.op, Op::Ready);
    // Subscribing to a channel that does not exist (or that the account cannot view) is silently dropped.
    send(&mut ws, subscribe(&[(f.gid, ChannelId::new_v7()), (GuildId::new_v7(), f.ch)])).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let o = &s.owner;
    let mut h = Header::new(SecurityMode::SignOnly, f.gid, f.ch, MessageId::new_v7(), o.acct, o.dev.verifying_key().device_id(), 1, UtcMicros::now(), f.head, Head::new(1, [1; 32]), Head::new(0, [0; 32]));
    h.kind = Some(VisibleKind::SignOnlyMessage);
    let env = SignOnlyEnvelope::sign(&o.dev, h, "text/plain", b"x".to_vec(), vec![], None).unwrap().encode();
    assert_eq!(f.http.call("POST", &format!("/v1/guilds/{}/messages", hex(f.gid.as_bytes())), Some(&f.token_hex), env).await.status, 201);
    no_frame(&mut ws).await;
}

#[tokio::test]
async fn a_dropped_client_resumes_and_receives_what_it_missed() {
    let s = crate::tests::start().await;
    let mut f = setup(&s).await;
    let mut ws = open_ws(&s).await;
    send(&mut ws, identify(f.token)).await;
    let ready = next_frame(&mut ws).await.data.unwrap();
    let (id, resume): ([u8; 16], [u8; 32]) = (ready.get(0).and_then(Value::as_bytes).unwrap().try_into().unwrap(), ready.get(1).and_then(Value::as_bytes).unwrap().try_into().unwrap());
    f.bump(&s).await;
    let first = next_frame(&mut ws).await;
    assert_eq!((first.op, first.seq), (Op::Dispatch, Some(1)));
    drop(ws);
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Two more changes happen while the client is away.
    f.bump(&s).await;
    f.bump(&s).await;

    let mut ws = open_ws(&s).await;
    send(&mut ws, Frame::new(Op::Resume, Some(Obj::new().put(0, id).put(1, resume).put(2, 1u64).build()))).await;
    let a = next_frame(&mut ws).await;
    let b = next_frame(&mut ws).await;
    assert_eq!((a.op, a.seq, b.op, b.seq), (Op::Dispatch, Some(2), Op::Dispatch, Some(3)), "exactly the missed dispatches, in order, none repeated");
    no_frame(&mut ws).await;
    // New events keep flowing on the resumed session.
    f.bump(&s).await;
    assert_eq!(next_frame(&mut ws).await.seq, Some(4));
}

#[tokio::test]
async fn bad_identify_resume_and_protocol_misuse_are_refused() {
    let s = crate::tests::start().await;
    let f = setup(&s).await;

    // Unknown token.
    let mut ws = open_ws(&s).await;
    send(&mut ws, identify([9; 32])).await;
    assert_eq!(next_frame(&mut ws).await.op, Op::InvalidSession);
    expect_closed(&mut ws).await;

    // Resume with a wrong token or an unknown session.
    let mut ws = open_ws(&s).await;
    send(&mut ws, Frame::new(Op::Resume, Some(Obj::new().put(0, [1u8; 16]).put(1, [2u8; 32]).put(2, 0u64).build()))).await;
    assert_eq!(next_frame(&mut ws).await.op, Op::InvalidSession);
    expect_closed(&mut ws).await;

    // A valid session whose resume token is guessed wrong.
    let mut ws = open_ws(&s).await;
    send(&mut ws, identify(f.token)).await;
    let ready = next_frame(&mut ws).await.data.unwrap();
    let id: [u8; 16] = ready.get(0).and_then(Value::as_bytes).unwrap().try_into().unwrap();
    drop(ws);
    let mut ws2 = open_ws(&s).await;
    send(&mut ws2, Frame::new(Op::Resume, Some(Obj::new().put(0, id).put(1, [0u8; 32]).put(2, 0u64).build()))).await;
    assert_eq!(next_frame(&mut ws2).await.op, Op::InvalidSession);

    // The first frame must be IDENTIFY or RESUME; server-only ops are protocol errors.
    let mut ws = open_ws(&s).await;
    send(&mut ws, Frame::new(Op::Heartbeat, None)).await;
    expect_closed(&mut ws).await;
    let mut ws = open_ws(&s).await;
    send(&mut ws, identify(f.token)).await;
    assert_eq!(next_frame(&mut ws).await.op, Op::Ready);
    send(&mut ws, Frame::new(Op::Dispatch, None)).await;
    expect_closed(&mut ws).await;
    let mut ws = open_ws(&s).await;
    ws.send(Message::Binary(vec![0xff, 0x00].into())).await.unwrap();
    expect_closed(&mut ws).await;
}

fn typing_frame(op: Op, g: GuildId, c: ChannelId) -> Frame {
    Frame::new(op, Some(Obj::new().put(0, g.as_bytes().as_slice()).put(1, c.as_bytes().as_slice()).build()))
}

#[tokio::test]
async fn typing_is_accepted_over_http_and_the_gateway_but_never_echoed_to_the_typist() {
    let s = crate::tests::start().await;
    let mut f = setup(&s).await;
    let (g, c) = (hex(f.gid.as_bytes()), hex(f.ch.as_bytes()));
    let path = format!("/v1/guilds/{g}/channels/{c}/typing");
    let typing = |on: bool| cbor::to_bytes(&Value::Array(vec![Value::Bool(on)]));
    assert_eq!(f.http.call("POST", &path, Some(&f.token_hex), typing(true)).await.status, 204);
    let r = f.http.call("GET", &path, Some(&f.token_hex), vec![]).await;
    assert_eq!(r.status, 200);
    assert_eq!(decode(&r.body), Value::Array(vec![]), "you do not see yourself typing");
    assert_eq!(f.http.call("POST", &path, Some(&f.token_hex), typing(false)).await.status, 204);
    assert_eq!(f.http.call("POST", &path, Some(&f.token_hex), cbor::to_bytes(&Value::Array(vec![Value::Uint(1)]))).await.status, 400, "needs a bool (a request that cannot be read is a bad request)");
    assert_eq!(f.http.call("POST", &format!("/v1/guilds/{g}/channels/{}/typing", hex(&[9; 16])), Some(&f.token_hex), typing(true)).await.status, 404, "unknown channel");

    let mut ws = open_ws(&s).await;
    send(&mut ws, identify(f.token)).await;
    assert_eq!(next_frame(&mut ws).await.op, Op::Ready);
    send(&mut ws, subscribe(&[(f.gid, f.ch)])).await;
    send(&mut ws, typing_frame(Op::TypingStart, f.gid, f.ch)).await;
    send(&mut ws, typing_frame(Op::TypingStop, f.gid, f.ch)).await;
    // A channel that was not subscribed to is ignored, and the connection stays open.
    send(&mut ws, typing_frame(Op::TypingStart, f.gid, ChannelId::from_bytes([9; 16]))).await;
    no_frame(&mut ws).await;
    send(&mut ws, Frame::new(Op::TypingStart, Some(Value::Text("nonsense".into())))).await;
    expect_closed(&mut ws).await;
    let _ = f.bump(&s).await;
}

//! The standalone voice media relay process (RFC 0001 sections 16.1 and 19.1).
//!
//! A UDP socket around `cryptiom_voice::relay::Relay`. It forwards opaque, end-to-end encrypted media
//! between the people in one call and keeps no state on disk besides its own key.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Context;
use cryptiom_configuration::{Config, secrets};
use cryptiom_core::UtcMicros;
use cryptiom_crypto_suite::hpke;
use cryptiom_crypto_suite::sign::VerifyingKey;
use cryptiom_voice::relay::{MAX_DATAGRAM, Relay, RelayConfig};
use tokio::net::UdpSocket;

fn unhex32(s: &str) -> Option<[u8; 32]> {
    cryptiom_core::hex::decode_array(s)
}

/// The relay's public key as the hex a Guild Server's `[guild.media_relay]` takes.
pub fn public_hex(relay: &Relay) -> String {
    relay.public_key().to_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// Builds the relay from config, creating its key on first run and writing the public half where an
/// operator can copy it into each Guild Server's `[guild.media_relay]`.
pub fn build(cfg: &Config) -> anyhow::Result<(Relay, SocketAddr)> {
    build_with(cfg, &[])
}

/// Like [`build`], also trusting `extra` guild keys (the Guild Server in the same process).
pub fn build_with(cfg: &Config, extra: &[VerifyingKey]) -> anyhow::Result<(Relay, SocketAddr)> {
    let r = cfg.relay.clone().context("this binary needs a [relay] section in the config")?;
    let seed = secrets::load_or_create(&cfg.relay_key_file()).context("relay key")?;
    let (secret, public) = hpke::derive_keypair(&seed);
    let public_hex: String = public.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(cfg.relay_public_file(), format!("{public_hex}\n")).context("writing relay.pub")?;
    let mut trusted = r
        .trusted_guilds
        .iter()
        .map(|k| VerifyingKey::from_bytes(&unhex32(k).context("trusted_guilds entry is not 64 hex characters")?).context("trusted_guilds entry is not a valid public key"))
        .collect::<anyhow::Result<Vec<_>>>()?;
    trusted.extend_from_slice(extra);
    let relay = Relay::new(RelayConfig { max_participants_per_room: r.max_participants_per_room, max_sessions: r.max_sessions, ..RelayConfig::default() }, secret, trusted);
    Ok((relay, r.listen))
}

/// Runs until the socket fails or the process is interrupted.
pub async fn run(cfg: Config) -> anyhow::Result<()> {
    let (relay, listen) = build(&cfg)?;
    let socket = UdpSocket::bind(listen).await.with_context(|| format!("binding relay socket {listen}"))?;
    println!("voice relay     : udp://{}", socket.local_addr()?);
    println!("relay public key: {}", std::fs::read_to_string(cfg.relay_public_file())?.trim());
    serve(socket, relay, async { let _ = tokio::signal::ctrl_c().await; }).await
}

/// How often each call is told how the relay is doing.
const REPORT_EVERY: Duration = Duration::from_secs(2);
/// The share of its time the relay may spend handling datagrams before it counts as unable to keep up.
const OVERLOADED_AT: f64 = 0.8;

/// The receive loop, split out so tests can drive it on a loopback socket.
pub async fn serve(socket: UdpSocket, mut relay: Relay, stop: impl std::future::Future<Output = ()>) -> anyhow::Result<()> {
    let mut buf = vec![0u8; MAX_DATAGRAM + 1];
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    // Every REPORT_EVERY the relay tells each call how it is doing. How busy it has been is the share of that time spent handling datagrams: past
    // OVERLOADED_AT it is not keeping up, since a datagram waits in the socket while the one before it is handled.
    let mut report = tokio::time::interval(REPORT_EVERY);
    let (mut busy, mut since) = (Duration::ZERO, std::time::Instant::now());
    tokio::pin!(stop);
    loop {
        tokio::select! {
            _ = &mut stop => return Ok(()),
            _ = tick.tick() => relay.tick(UtcMicros::now()),
            _ = report.tick() => {
                let elapsed = since.elapsed().max(Duration::from_millis(1));
                let load = (busy.as_secs_f64() / elapsed.as_secs_f64()).clamp(0.0, 1.0);
                (busy, since) = (Duration::ZERO, std::time::Instant::now());
                for out in relay.reports((load * 1000.0) as u16, load >= OVERLOADED_AT) {
                    if let Err(e) = socket.send_to(&out.bytes, out.to).await {
                        tracing::debug!(error = %e, "relay report send failed");
                    }
                }
            }
            got = socket.recv_from(&mut buf) => {
                let (n, from) = match got {
                    Ok(v) => v,
                    // ICMP errors from earlier sends show up as receive errors on some platforms; not fatal.
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(e) => return Err(e).context("relay socket"),
                };
                // Anything longer than the largest legal datagram is dropped inside `handle`.
                let started = std::time::Instant::now();
                for out in relay.handle(UtcMicros::now(), from, buf.get(..n.min(MAX_DATAGRAM + 1)).unwrap_or_default()) {
                    if let Err(e) = socket.send_to(&out.bytes, out.to).await {
                        tracing::debug!(error = %e, "relay send failed");
                    }
                }
                busy += started.elapsed();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_crypto_suite::sign::SigningKey;
    use cryptiom_voice::relay::{Inbound, MediaClient, MediaTicket};

    /// Two clients talk through a real UDP socket and the relay loop.
    #[tokio::test]
    async fn media_flows_over_a_real_socket() {
        let guild = SigningKey::generate().unwrap();
        let (secret, public) = hpke::generate_keypair();
        let relay = Relay::new(RelayConfig::default(), secret, vec![guild.verifying_key()]);
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(serve(server, relay, async { let _ = stop_rx.await; }));

        let now = UtcMicros::now().as_unix_micros();
        let room = ([5; 16], [6; 16]);
        let mk = |p: u32| MediaTicket::new(room, p, UtcMicros::from_unix_micros(now + 60_000_000), true, UtcMicros::from_unix_micros(now + 600_000_000)).unwrap();
        let (ta, tb) = (mk(1), mk(2));
        let (mut ca, mut cb) = (MediaClient::new(1, &ta.session_key, ta.seal(&guild, &public).unwrap()), MediaClient::new(2, &tb.session_key, tb.seal(&guild, &public).unwrap()));
        let (sa, sb) = (UdpSocket::bind("127.0.0.1:0").await.unwrap(), UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut buf = vec![0u8; 2000];
        for (s, c) in [(&sa, &mut ca), (&sb, &mut cb)] {
            s.send_to(&c.hello(), addr).await.unwrap();
            let n = tokio::time::timeout(Duration::from_secs(2), s.recv(&mut buf)).await.expect("HELLO_OK in time").unwrap();
            assert_eq!(c.open(&buf[..n]).unwrap(), Inbound::HelloOk);
        }
        // 200 media packets from a to b; UDP on loopback should deliver all of them in order.
        for i in 0..200u32 {
            let payload = format!("frame {i}");
            sa.send_to(&ca.media(payload.as_bytes()).unwrap(), addr).await.unwrap();
        }
        let mut got = 0;
        while got < 200 {
            let n = tokio::time::timeout(Duration::from_secs(2), sb.recv(&mut buf)).await.expect("media arrives").unwrap();
            match cb.open(&buf[..n]).unwrap() {
                Inbound::Media { from: 1, payload } => {
                    assert_eq!(payload, format!("frame {got}").into_bytes());
                    got += 1;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        // Junk from a stranger gets no reply at all.
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        stranger.send_to(&[1, 1, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], addr).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(300), stranger.recv(&mut buf)).await.is_err(), "no reply to strangers");
        let _ = stop_tx.send(());
        task.await.unwrap().unwrap();
    }

    #[test]
    fn config_builds_a_relay_and_writes_its_public_key() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let guild = SigningKey::generate().unwrap().verifying_key().to_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
        let text = format!("profile = \"personal\"\ndata_dir = {:?}\n[tls]\nmode = \"private\"\nhosts = [\"relay.example\"]\n[relay]\nlisten = \"127.0.0.1:0\"\ntrusted_guilds = [\"{guild}\"]\n", dir.display().to_string());
        let cfg = Config::parse(&text).expect("a relay-only config is valid");
        let (_, listen) = build(&cfg).unwrap();
        assert_eq!(listen.port(), 0);
        let pk = std::fs::read_to_string(cfg.relay_public_file()).unwrap();
        assert_eq!(pk.trim().len(), 64);
        assert!(cfg.relay_key_file().exists());
        // A second start keeps the same key.
        build(&cfg).unwrap();
        assert_eq!(std::fs::read_to_string(cfg.relay_public_file()).unwrap(), pk);
    }
}

//! Tests of video pieces: put back together in any order, and what the relay and the network can and cannot see of them.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cryptiom_core::UtcMicros;
use cryptiom_crypto_suite::hpke;
use cryptiom_crypto_suite::sign::SigningKey;
use cryptiom_voice::relay::{MediaTicket, Relay, RelayConfig};

use super::*;
use crate::media::{MediaPipe, key_id_parts};

fn piece(number: u32, count: u16, index: u16, key: bool, chunk: &[u8]) -> Vec<u8> {
    let mut v = vec![VideoFormat::H264.id(), u8::from(key)];
    v.extend_from_slice(&number.to_be_bytes());
    v.extend_from_slice(&count.to_be_bytes());
    v.extend_from_slice(&index.to_be_bytes());
    v.extend_from_slice(chunk);
    v
}

#[test]
fn pieces_come_together_in_any_order_and_only_once() {
    let mut a = Assembler::default();
    assert!(a.push(1, &piece(7, 3, 2, true, b"cc")).is_none());
    assert!(a.push(1, &piece(7, 3, 0, true, b"aa")).is_none());
    assert!(a.push(1, &piece(7, 3, 0, true, b"aa")).is_none(), "a piece twice counts once");
    let whole = a.push(1, &piece(7, 3, 1, true, b"bb")).expect("the last piece finishes it");
    assert_eq!((whole.slot, whole.number, whole.key, whole.format), (1, 7, true, VideoFormat::H264));
    assert_eq!(whole.data.as_slice(), b"aabbcc");
    assert!(a.push(1, &piece(7, 3, 1, true, b"bb")).is_none(), "a picture that was given is not given again");
}

#[test]
fn a_picture_with_a_piece_missing_is_dropped_when_a_newer_one_starts_and_older_ones_are_ignored() {
    let mut a = Assembler::default();
    assert!(a.push(1, &piece(1, 2, 0, true, b"x")).is_none());
    // The second piece of picture 1 never comes; picture 2 does.
    assert!(a.push(1, &piece(2, 1, 0, false, b"yy")).is_some());
    assert!(a.push(1, &piece(1, 2, 1, true, b"x")).is_none(), "late pieces of a dropped picture are ignored");
    // Round the end of the numbers.
    let mut b = Assembler::default();
    assert!(b.push(5, &piece(u32::MAX, 1, 0, true, b"a")).is_some());
    assert!(b.push(5, &piece(0, 1, 0, false, b"b")).is_some(), "0 follows the largest number");
    assert!(b.push(5, &piece(u32::MAX, 1, 0, true, b"a")).is_none());
    // Senders do not mix.
    let mut c = Assembler::default();
    assert!(c.push(1, &piece(3, 2, 0, true, b"1")).is_none());
    assert!(c.push(2, &piece(3, 2, 0, true, b"2")).is_none());
    assert_eq!(c.push(2, &piece(3, 2, 1, true, b"2")).map(|p| p.data.to_vec()), Some(b"22".to_vec()));
    assert_eq!(c.push(1, &piece(3, 2, 1, true, b"1")).map(|p| p.data.to_vec()), Some(b"11".to_vec()));
}

#[test]
fn damaged_or_hostile_pieces_are_refused_without_harm() {
    let mut a = Assembler::default();
    assert!(a.push(1, &[]).is_none() && a.push(1, &[1, 1, 0]).is_none(), "too short");
    assert!(a.push(1, &piece(1, 0, 0, true, b"x")).is_none(), "no pieces at all");
    assert!(a.push(1, &piece(1, 2, 2, true, b"x")).is_none(), "a place beyond the pieces");
    assert!(a.push(1, &piece(1, VIDEO_MAX_PIECES + 1, 0, true, b"x")).is_none(), "more pieces than are held in memory");
    assert!(a.push(1, &piece(1, 1, 0, true, &vec![0; VIDEO_CHUNK + 1])).is_none(), "a piece larger than one is");
    let mut unknown = piece(1, 1, 0, true, b"x");
    if let Some(f) = unknown.first_mut() {
        *f = 99;
    }
    assert!(a.push(1, &unknown).is_none(), "a format this version does not know");
    // A sender that changes the number of pieces of a picture in the middle of it loses that picture.
    assert!(a.push(2, &piece(9, 3, 0, true, b"a")).is_none());
    assert!(a.push(2, &piece(9, 2, 1, true, b"b")).is_none());
}

/// A relay on loopback that keeps a copy of every datagram it was sent.
fn tapped_relay(guild: &SigningKey) -> (SocketAddr, hpke::HpkePublicKey, Arc<AtomicBool>, Arc<Mutex<Vec<Vec<u8>>>>) {
    let (sk, pk) = hpke::generate_keypair();
    let mut relay = Relay::new(RelayConfig::default(), sk, vec![guild.verifying_key()]);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(30))).unwrap();
    let addr = sock.local_addr().unwrap();
    let (stop, tap) = (Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(Vec::new())));
    let (s2, t2) = (stop.clone(), tap.clone());
    std::thread::spawn(move || {
        let mut buf = [0u8; 2000];
        while !s2.load(Ordering::Relaxed) {
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                t2.lock().unwrap().push(buf[..n].to_vec());
                for o in relay.handle(UtcMicros::now(), from, &buf[..n]) {
                    t2.lock().unwrap().push(o.bytes.clone());
                    let _ = sock.send_to(&o.bytes, o.to);
                }
            }
        }
    });
    (addr, pk, stop, tap)
}

#[test]
fn a_picture_crosses_the_relay_whole_and_nothing_on_the_wire_shows_it() {
    let guild = SigningKey::generate().unwrap();
    let (addr, relay_pk, stop, tap) = tapped_relay(&guild);
    let now = UtcMicros::now().as_unix_micros();
    let mk = |slot: u32| MediaTicket::new(([1; 16], [2; 16]), slot, UtcMicros::from_unix_micros(now + 60_000_000), true, UtcMicros::from_unix_micros(now + 600_000_000)).unwrap();
    let (ta, tb) = (mk(1), mk(2));
    let base = |leaf: u32| [leaf as u8 + 10; 32];
    let epoch = 4u64;
    let keys = move |k: u64| (key_id_parts(k).0 == epoch).then(|| base(key_id_parts(k).1));
    let mut a = MediaPipe::connect(addr, 1, &ta.session_key, ta.seal(&guild, &relay_pk).unwrap(), &base(0), epoch, 0).unwrap();
    let mut b = MediaPipe::connect(addr, 2, &tb.session_key, tb.seal(&guild, &relay_pk).unwrap(), &base(1), epoch, 1).unwrap();

    // A picture with something recognisable all through it, big enough to need many pieces.
    let marker = b"THIS-IS-ALICE-FACE-";
    let face: Vec<u8> = marker.iter().copied().cycle().take(40_000).collect();
    a.send_video(VideoFormat::H264, true, &face).unwrap();
    a.send_video(VideoFormat::H264, false, &face[..1500]).unwrap();
    let mut got = Vec::new();
    for _ in 0..40 {
        std::thread::sleep(Duration::from_millis(25));
        b.poll(&keys);
        got.extend(b.take_video());
        if got.len() == 2 {
            break;
        }
    }
    stop.store(true, Ordering::Relaxed);
    assert_eq!(got.len(), 2, "both pictures arrived");
    assert_eq!((got[0].slot, got[0].number, got[0].key, got[0].format), (1, 0, true, VideoFormat::H264));
    assert_eq!(got[0].data.as_slice(), face.as_slice(), "the first came through whole");
    assert_eq!((got[1].number, got[1].key, got[1].data.len()), (1, false, 1500));
    // Everything the relay was sent or sent on: every datagram fits, and none of it shows the picture.
    let seen = tap.lock().unwrap();
    assert!(seen.len() >= 41, "the first picture alone is forty pieces ({})", seen.len());
    assert!(seen.iter().all(|d| d.len() <= cryptiom_constants::frontend::client::media::MAX_PACKET));
    for datagram in seen.iter() {
        assert!(!datagram.windows(8).any(|w| w == &marker[..8]), "a datagram showed the picture");
    }
}

use super::*;
use shared_core::UtcMicros;
use crypto_suite::hpke;
use crypto_suite::sign::SigningKey;
use shared_voice::relay::{MediaTicket, Relay, RelayConfig};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

fn sine(freq: f32, phase: usize) -> Vec<i16> {
    (0..FRAME_SAMPLES).map(|i| (((phase + i) as f32 * freq * std::f32::consts::TAU / SAMPLE_RATE as f32).sin() * 12000.0) as i16).collect()
}

/// A real relay on loopback, run on a thread.
fn relay_thread(guild: &SigningKey) -> (SocketAddr, hpke::HpkePublicKey, Arc<AtomicBool>) {
    let (sk, pk) = hpke::generate_keypair();
    let mut relay = Relay::new(RelayConfig::default(), sk, vec![guild.verifying_key()]);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let addr = sock.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let s2 = stop.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2000];
        while !s2.load(Ordering::Relaxed) {
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                for o in relay.handle(UtcMicros::now(), from, &buf[..n]) {
                    let _ = sock.send_to(&o.bytes, o.to);
                }
            }
        }
    });
    (addr, pk, stop)
}

#[test]
fn speech_crosses_the_relay_encrypted_and_arrives_as_audio() {
    let guild = SigningKey::generate().unwrap();
    let (addr, relay_pk, stop) = relay_thread(&guild);
    let now = UtcMicros::now().as_unix_micros();
    let mk = |slot: u32| MediaTicket::new(([1; 16], [2; 16]), slot, UtcMicros::from_unix_micros(now + 60_000_000), true, UtcMicros::from_unix_micros(now + 600_000_000)).unwrap();
    let (ta, tb) = (mk(1), mk(2));
    // Everyone in the channel group shares per-(epoch, leaf) base keys; here two leaves.
    let base = |leaf: u32| [leaf as u8 + 10; 32];
    let epoch = 4u64;
    let keys = move |k: u64| (key_id_parts(k).0 == epoch).then(|| base(key_id_parts(k).1));
    let mut a = MediaPipe::connect(addr, 1, &ta.session_key, ta.seal(&guild, &relay_pk).unwrap(), &base(0), epoch, 0).unwrap();
    let mut b = MediaPipe::connect(addr, 2, &tb.session_key, tb.seal(&guild, &relay_pk).unwrap(), &base(1), epoch, 1).unwrap();

    // Alice "speaks" a 440 Hz tone for half a second; bob listens.
    let mut heard: Vec<i16> = Vec::new();
    for f in 0..25 {
        a.send_pcm(&sine(440.0, f * FRAME_SAMPLES), 1).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        for inc in b.poll(&keys) {
            assert_eq!(inc.slot, 1);
            heard.extend(inc.pcm);
        }
    }
    std::thread::sleep(Duration::from_millis(100));
    for inc in b.poll(&keys) {
        heard.extend(inc.pcm);
    }
    assert!(heard.len() >= 20 * FRAME_SAMPLES, "most frames arrived ({} samples)", heard.len());
    assert!(level(&heard) > 0.1, "it is audible, not silence: {}", level(&heard));
    // A listener holding the wrong keys hears nothing, and the relay itself cannot open the frames either.
    let tc = mk(3);
    let mut c = MediaPipe::connect(addr, 3, &tc.session_key, tc.seal(&guild, &relay_pk).unwrap(), &base(2), epoch, 2).unwrap();
    let wrong = |_: u64| Some([99u8; 32]);
    a.send_pcm(&sine(440.0, 0), 1).unwrap();
    std::thread::sleep(Duration::from_millis(60));
    assert!(c.poll(&wrong).is_empty(), "frames do not open under a different key");
    // Alice does not hear herself.
    assert!(a.poll(&keys).is_empty());
    b.keep_alive();
    a.leave();
    stop.store(true, Ordering::Relaxed);
}

#[test]
fn a_stereo_microphone_arrives_as_stereo_and_a_mono_one_on_both_sides() {
    let guild = SigningKey::generate().unwrap();
    let (addr, relay_pk, stop) = relay_thread(&guild);
    let now = UtcMicros::now().as_unix_micros();
    let mk = |slot: u32| MediaTicket::new(([5; 16], [6; 16]), slot, UtcMicros::from_unix_micros(now + 60_000_000), true, UtcMicros::from_unix_micros(now + 600_000_000)).unwrap();
    let (ta, tb) = (mk(1), mk(2));
    let base = |leaf: u32| [leaf as u8 + 20; 32];
    let epoch = 2u64;
    let keys = move |k: u64| (key_id_parts(k).0 == epoch).then(|| base(key_id_parts(k).1));
    let mut a = MediaPipe::connect(addr, 1, &ta.session_key, ta.seal(&guild, &relay_pk).unwrap(), &base(0), epoch, 0).unwrap();
    let mut b = MediaPipe::connect(addr, 2, &tb.session_key, tb.seal(&guild, &relay_pk).unwrap(), &base(1), epoch, 1).unwrap();
    // Loud on the left, silent on the right.
    let mut heard: Vec<i16> = Vec::new();
    for f in 0..25 {
        let left = sine(440.0, f * FRAME_SAMPLES);
        let stereo: Vec<i16> = left.iter().flat_map(|l| [*l, 0]).collect();
        a.send_pcm(&stereo, 2).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        for inc in b.poll(&keys) {
            heard.extend(inc.pcm);
        }
    }
    std::thread::sleep(Duration::from_millis(100));
    for inc in b.poll(&keys) {
        heard.extend(inc.pcm);
    }
    let (l, r): (Vec<i16>, Vec<i16>) = heard.chunks(2).skip(960).filter_map(|c| Some((c.first().copied()?, c.get(1).copied()?))).unzip();
    assert!(level(&l) > 0.1, "the left side carries the voice: {}", level(&l));
    assert!(level(&r) < level(&l) / 4.0, "the right side is nearly silent: {} against {}", level(&r), level(&l));
    stop.store(true, Ordering::Relaxed);
}

#[test]
fn a_stereo_microphone_stays_stereo_even_at_a_low_chosen_bitrate() {
    // The right side silent, the left loud, at low rates (per channel): coded as one channel it would come back the same on both sides.
    for kbps in [16, 24, 32] {
        let mut encoder = make_encoder(2, VoiceFormat::OpusVoice, kbps, false).unwrap();
        let mut decoder = Decoder::new(SAMPLE_RATE, Channels::Stereo).unwrap();
        let mut heard: Vec<i16> = Vec::new();
        for f in 0..30 {
            let stereo: Vec<i16> = sine(440.0, f * FRAME_SAMPLES).iter().flat_map(|l| [*l, 0]).collect();
            let mut packet = [0u8; 1200];
            let n = encoder.encode(&stereo, &mut packet).unwrap();
            let mut pcm = vec![0i16; FRAME_SAMPLES * 2];
            let got = decoder.decode(packet.get(..n).unwrap_or_default(), &mut pcm, false).unwrap();
            pcm.truncate(got * 2);
            heard.extend(pcm);
        }
        let (l, r): (Vec<i16>, Vec<i16>) = heard.chunks(2).skip(FRAME_SAMPLES * 10).filter_map(|c| Some((c.first().copied()?, c.get(1).copied()?))).unzip();
        assert!(level(&l) > 0.1 && level(&r) < level(&l) / 4.0, "at {kbps} kbit/s the right side is nearly silent: {} against {}", level(&r), level(&l));
    }
}

#[test]
fn lossless_pieces_come_back_exactly_in_both_channel_layouts_and_noise_still_fits_a_packet() {
    let tone: Vec<i16> = sine(440.0, 0).into_iter().take(FLAC_CHUNK).collect();
    let stereo: Vec<i16> = tone.iter().flat_map(|l| [*l, l.wrapping_neg()]).collect();
    let sent = flac_encode(&stereo, 2).unwrap();
    assert_eq!(flac_decode(&sent).unwrap().0, stereo, "every sample, exactly");
    let mono = flac_encode(&tone, 1).unwrap();
    let back = flac_decode(&mono).unwrap().0;
    assert_eq!(back.len(), tone.len() * 2);
    assert!(back.chunks(2).zip(&tone).all(|(pair, s)| pair[0] == *s && pair[1] == *s), "a mono piece is the same on both sides");
    // Noise does not compress: the worst case is still one packet.
    let mut x = 12345u32;
    let noise: Vec<i16> = (0..FLAC_CHUNK * 2).map(|_| { x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223); (x >> 16) as i16 }).collect();
    let worst = flac_encode(&noise, 2).unwrap();
    assert!(worst.len() <= MAX_FLAC_BYTES, "{} bytes", worst.len());
    assert_eq!(flac_decode(&worst).unwrap().0, noise);
    assert!(flac_decode(b"not flac").is_none());
    assert!(flac_decode(&[]).is_none());
}

#[test]
fn a_lossless_voice_crosses_the_relay_in_four_pieces_a_frame() {
    let guild = SigningKey::generate().unwrap();
    let (addr, relay_pk, stop) = relay_thread(&guild);
    let now = UtcMicros::now().as_unix_micros();
    let mk = |slot: u32| MediaTicket::new(([7; 16], [8; 16]), slot, UtcMicros::from_unix_micros(now + 60_000_000), true, UtcMicros::from_unix_micros(now + 600_000_000)).unwrap();
    let (ta, tb) = (mk(1), mk(2));
    let base = |leaf: u32| [leaf as u8 + 30; 32];
    let epoch = 3u64;
    let keys = move |k: u64| (key_id_parts(k).0 == epoch).then(|| base(key_id_parts(k).1));
    let mut a = MediaPipe::connect(addr, 1, &ta.session_key, ta.seal(&guild, &relay_pk).unwrap(), &base(0), epoch, 0).unwrap();
    let mut b = MediaPipe::connect(addr, 2, &tb.session_key, tb.seal(&guild, &relay_pk).unwrap(), &base(1), epoch, 1).unwrap();
    a.set_codec(VoiceFormat::FlacMusicians, 0).unwrap();
    let frame = sine(440.0, 0);
    a.send_pcm(&frame, 1).unwrap();
    std::thread::sleep(Duration::from_millis(150));
    let got = b.poll(&keys);
    assert_eq!(got.len(), 4, "four 5 ms pieces");
    let heard: Vec<i16> = got.iter().flat_map(|i| i.pcm.iter().step_by(2).copied()).collect();
    assert_eq!(heard, frame, "the whole frame, sample for sample");
    stop.store(true, Ordering::Relaxed);
}

#[test]
fn the_width_of_a_stereo_sound_tells_dual_mono_from_stereo() {
    let tone = sine(440.0, 0);
    let dual_mono: Vec<i16> = tone.iter().flat_map(|s| [*s, *s]).collect();
    let left_only: Vec<i16> = tone.iter().flat_map(|s| [*s, 0]).collect();
    assert!(stereo_width(&dual_mono) < 0.001, "the same on both sides is not wide");
    assert!(stereo_width(&left_only) > 0.99, "one side only is as wide as it gets");
    assert_eq!(stereo_width(&[0, 0, 0, 0]), 0.0);
    assert_eq!(stereo_width(&[]), 0.0);
}

#[test]
fn levels_and_frame_size() {
    assert_eq!(level(&[]), 0.0);
    assert_eq!(level(&vec![0; 960]), 0.0);
    assert!(level(&vec![16000; 960]) > 0.4);
    assert_eq!(key_id_parts(key_id(9, 3)), (9, 3));
}

#[test]
fn constant_rate_packets_are_one_size_whether_or_not_anyone_speaks() {
    let tone: Vec<i16> = (0..960).map(|i| ((i as f32 * 0.19).sin() * 9000.0) as i16).collect();
    let noise: Vec<i16> = (0..960u32).map(|i| (i.wrapping_mul(2654435761) >> 17) as i16 % 6000).collect();
    let quiet = vec![0i16; 960];
    let sizes = |constant: bool| -> Vec<usize> {
        let mut enc = make_encoder(1, VoiceFormat::OpusVoice, 32, constant).unwrap();
        let mut out = Vec::new();
        for frame in [&quiet, &tone, &noise, &quiet, &quiet, &tone] {
            let mut p = [0u8; 1200];
            out.push(enc.encode(frame, &mut p).unwrap());
        }
        // The first packet of an encoder can differ while it settles.
        out.split_off(1)
    };
    let constant = sizes(true);
    assert!(constant.windows(2).all(|w| w[0] == w[1]), "constant rate: {constant:?}");
    let variable = sizes(false);
    assert!(variable.iter().any(|n| Some(n) != variable.first()), "variable rate gives it away: {variable:?}");
}

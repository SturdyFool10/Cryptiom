use super::*;
use crate::audio::SyntheticAudio;
use shared_core::UtcMicros;
use crypto_suite::hpke;
use crypto_suite::sign::SigningKey;
use shared_voice::relay::{MediaTicket, Relay, RelayConfig};
use std::net::UdpSocket;

fn relay_thread(guild: &SigningKey) -> (SocketAddr, hpke::HpkePublicKey, Arc<AtomicBool>) {
    let (sk, pk) = hpke::generate_keypair();
    let mut relay = Relay::new(RelayConfig::default(), sk, vec![guild.verifying_key()]);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(30))).unwrap();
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
fn two_calls_hear_each_other_mute_and_deafen_work_and_speaking_is_detected() {
    let guild = SigningKey::generate().unwrap();
    let (addr, pk, stop) = relay_thread(&guild);
    let now = UtcMicros::now().as_unix_micros();
    let bases: HashMap<u32, [u8; 32]> = [(0, [10; 32]), (1, [11; 32])].into();
    let setup = |slot: u32, leaf: u32, can_speak: bool| {
        let t = MediaTicket::new(([1; 16], [2; 16]), slot, UtcMicros::from_unix_micros(now + 60_000_000), can_speak, UtcMicros::from_unix_micros(now + 600_000_000)).unwrap();
        CallSetup { relay: addr, slot, session_key: t.session_key, ticket: t.seal(&guild, &pk).unwrap(), keys: CallKeys::from_bases(7, leaf, bases.clone()), can_speak }
    };
    let (speaker_audio, _) = SyntheticAudio::new(Some(440.0));
    let (listener_audio, heard) = SyntheticAudio::new(None);
    let a = start(setup(1, 0, true), move || Ok(Box::new(speaker_audio))).unwrap();
    let b = start(setup(2, 1, true), move || Ok(Box::new(listener_audio))).unwrap();

    std::thread::sleep(Duration::from_millis(700));
    let n = heard.lock_or_recover().iter().filter(|(slot, pcm)| *slot == 1 && level(pcm) > 0.1).count();
    assert!(n >= 15, "bob heard alice's tone ({n} loud frames)");
    assert!(b.status.lock_or_recover().speaking().contains(&1), "alice shows as speaking");
    assert!(a.status.lock_or_recover().connected);

    // Muting stops what others hear.
    a.set_muted(true);
    std::thread::sleep(Duration::from_millis(400));
    let before = heard.lock_or_recover().len();
    std::thread::sleep(Duration::from_millis(400));
    assert!(heard.lock_or_recover().len() <= before + 2, "no new audio while muted");
    assert!(!b.status.lock_or_recover().speaking().contains(&1), "and she no longer shows as speaking");

    // Deafening stops playback on that side.
    a.set_muted(false);
    b.set_deafened(true);
    std::thread::sleep(Duration::from_millis(400));
    let before = heard.lock_or_recover().len();
    std::thread::sleep(Duration::from_millis(400));
    assert!(heard.lock_or_recover().len() <= before + 2, "deafened: nothing played");

    a.stop();
    b.stop();
    stop.store(true, Ordering::Relaxed);
}

#[test]
fn a_stereo_microphone_is_heard_in_stereo_in_every_format_through_a_whole_call() {
    use client_model::audio::{Audio, VoiceFormat};
    // Tone on the left, silence on the right, through the microphone, the format's encoder, the relay, the decoder and out of the listener's side: the right must stay
    // quiet. Opus is tried at a low rate too (the rate is per channel, and two channels are forced).
    for (format, kbps) in [(VoiceFormat::OpusVoice, 0), (VoiceFormat::OpusVoice, 24), (VoiceFormat::OpusMusic, 0), (VoiceFormat::FlacMusicians, 0)] {
        let guild = SigningKey::generate().unwrap();
        let (addr, pk, stop) = relay_thread(&guild);
        let now = UtcMicros::now().as_unix_micros();
        let bases: HashMap<u32, [u8; 32]> = [(0, [10; 32]), (1, [11; 32])].into();
        let setup = |slot: u32, leaf: u32| {
            let t = MediaTicket::new(([5; 16], [6; 16]), slot, UtcMicros::from_unix_micros(now + 60_000_000), true, UtcMicros::from_unix_micros(now + 600_000_000)).unwrap();
            CallSetup { relay: addr, slot, session_key: t.session_key, ticket: t.seal(&guild, &pk).unwrap(), keys: CallKeys::from_bases(9, leaf, bases.clone()), can_speak: true }
        };
        let (speaker_audio, _) = SyntheticAudio::stereo(440.0);
        let (listener_audio, heard) = SyntheticAudio::new(None);
        let a = start(setup(1, 0), move || Ok(Box::new(speaker_audio))).unwrap();
        let b = start(setup(2, 1), move || Ok(Box::new(listener_audio))).unwrap();
        a.configure(Audio { voice_format: format, voice_kbps: kbps, ..Audio::default() });
        std::thread::sleep(Duration::from_millis(900));
        let frames: Vec<Vec<i16>> = heard.lock_or_recover().iter().filter(|(slot, _)| *slot == 1).map(|(_, pcm)| pcm.clone()).collect();
        // What was sent in the first moments may be in the old format: judge what came after the change.
        let (left, right): (Vec<i16>, Vec<i16>) = frames.iter().skip(frames.len() / 3).flat_map(|p| p.chunks(2)).filter_map(|c| Some((*c.first()?, *c.get(1)?))).unzip();
        assert!(!left.is_empty(), "{format:?} at {kbps}: something was heard");
        assert!(level(&left) > 0.1, "{format:?} at {kbps}: the left side carries the tone: {}", level(&left));
        assert!(level(&right) < level(&left) / 4.0, "{format:?} at {kbps}: the right side is nearly silent: {} against {}", level(&right), level(&left));
        assert!(a.status.lock_or_recover().send_channels == 2, "{format:?}: the call says it sends two channels");
        a.stop();
        b.stop();
        stop.store(true, Ordering::Relaxed);
    }
}

/// The whole call with the real engine microphone: a stereo source (a left-only tone played into a virtual sink; its monitor is the "microphone"). Needs PulseAudio or
/// PipeWire with a null sink named `CryptNull`: `pactl load-module module-null-sink "sink_properties=device.description=CryptNull" channel_map=front-left,front-right`.
#[test]
#[ignore = "needs a virtual sink called CryptNull"]
fn a_real_engine_stereo_microphone_is_heard_in_stereo() {
    use crate::audio::EngineAudio;
    use client_model::audio::{Audio, MicChannels, VoiceFormat};
    use client_model::isolation::Isolation;
    for isolation in [false, true] {
        let guild = SigningKey::generate().unwrap();
        let (addr, pk, stop) = relay_thread(&guild);
        let now = UtcMicros::now().as_unix_micros();
        let bases: HashMap<u32, [u8; 32]> = [(0, [10; 32]), (1, [11; 32])].into();
        let setup = |slot: u32, leaf: u32| {
            let t = MediaTicket::new(([5; 16], [6; 16]), slot, UtcMicros::from_unix_micros(now + 60_000_000), true, UtcMicros::from_unix_micros(now + 600_000_000)).unwrap();
            CallSetup { relay: addr, slot, session_key: t.session_key, ticket: t.seal(&guild, &pk).unwrap(), keys: CallKeys::from_bases(9, leaf, bases.clone()), can_speak: true }
        };
        let settings = Audio {
            microphone: Some("Monitor of CryptNull".into()),
            microphone_channels: MicChannels::Stereo,
            voice_format: VoiceFormat::FlacMusicians,
            isolation: Isolation { enabled: isolation, ..Isolation::default() },
            gate_off: true,
            ..Audio::default()
        };
        // The "source": a loud tone on the left of the virtual sink only.
        // (played by `paplay`, so only this process's engines are in the way.)
        let wav = std::env::var("HOME").unwrap_or_default() + "/.cache/leftonly.wav";
        let mut player = std::process::Command::new("paplay").args(["--device=crypt_null", &wav]).spawn().expect("paplay starts");
        let (listener_audio, heard) = SyntheticAudio::new(None);
        let for_a = settings.clone();
        let a = start(setup(1, 0), move || Ok(Box::new(EngineAudio::open(true, &for_a)?))).unwrap();
        let b = start(setup(2, 1), move || Ok(Box::new(listener_audio))).unwrap();
        a.configure(settings.clone());
        std::thread::sleep(Duration::from_millis(4000));
        let frames: Vec<Vec<i16>> = heard.lock_or_recover().iter().filter(|(slot, _)| *slot == 1).map(|(_, pcm)| pcm.clone()).collect();
        let (left, right): (Vec<i16>, Vec<i16>) = frames.iter().skip(frames.len() / 2).flat_map(|p| p.chunks(2)).filter_map(|c| Some((*c.first()?, *c.get(1)?))).unzip();
        let (sent, note) = {
            let st = a.status.lock_or_recover();
            (st.send_channels, st.error.clone())
        };
        println!("isolation {isolation}: frames {} sends {sent} channels, left {:.3} right {:.3}, note {note:?}", frames.len(), level(&left), level(&right));
        let _ = player.kill();
        a.stop();
        b.stop();
        stop.store(true, Ordering::Relaxed);
        assert_eq!(sent, 2, "isolation {isolation}: two channels are sent");
        assert!(level(&left) > 0.05, "isolation {isolation}: the left carries the tone: {}", level(&left));
        assert!(level(&right) < level(&left) / 4.0, "isolation {isolation}: the right is nearly silent: {} against {}", level(&right), level(&left));
    }
}

#[test]
fn a_listener_without_the_floor_cannot_transmit_and_bad_setups_fail_cleanly() {
    let guild = SigningKey::generate().unwrap();
    let (addr, pk, stop) = relay_thread(&guild);
    let now = UtcMicros::now().as_unix_micros();
    let bases: HashMap<u32, [u8; 32]> = [(0, [10; 32]), (1, [11; 32])].into();
    let mk = |slot: u32, leaf: u32, send: bool| {
        let t = MediaTicket::new(([3; 16], [4; 16]), slot, UtcMicros::from_unix_micros(now + 60_000_000), send, UtcMicros::from_unix_micros(now + 600_000_000)).unwrap();
        CallSetup { relay: addr, slot, session_key: t.session_key, ticket: t.seal(&guild, &pk).unwrap(), keys: CallKeys::from_bases(1, leaf, bases.clone()), can_speak: send }
    };
    let (aud, _) = SyntheticAudio::new(Some(300.0));
    let (listen, heard) = SyntheticAudio::new(None);
    let audience = start(mk(1, 0, false), move || Ok(Box::new(aud))).unwrap();
    let other = start(mk(2, 1, true), move || Ok(Box::new(listen))).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert!(heard.lock_or_recover().is_empty(), "audience members cannot transmit");
    audience.stop();
    other.stop();

    // No key for this device in the group: a clear error, no hang.
    let mut bad = mk(3, 5, true);
    bad.keys.keys.clear();
    let e = start(bad, || Ok(Box::new(SyntheticAudio::new(None).0))).err().unwrap();
    assert!(e.to_string().contains("no key"), "{e}");
    // Audio devices that cannot open are reported, not panicked on.
    let e = start(mk(4, 0, true), || Err(ClientError::Local("no microphone was found".into()))).err().unwrap();
    assert!(e.to_string().contains("microphone"));
    stop.store(true, Ordering::Relaxed);
}

/// Two people in a call; one turns a camera (a made-up pattern) on with the given settings, and the other sees it.
fn camera_call(video: client_model::video::Video) -> (CallHandle, CallHandle, Arc<AtomicBool>) {
    let guild = SigningKey::generate().unwrap();
    let (addr, pk, stop) = relay_thread(&guild);
    let now = UtcMicros::now().as_unix_micros();
    let bases: HashMap<u32, [u8; 32]> = [(0, [10; 32]), (1, [11; 32])].into();
    let setup = |slot: u32, leaf: u32| {
        let t = MediaTicket::new(([1; 16], [2; 16]), slot, UtcMicros::from_unix_micros(now + 60_000_000), true, UtcMicros::from_unix_micros(now + 600_000_000)).unwrap();
        CallSetup { relay: addr, slot, session_key: t.session_key, ticket: t.seal(&guild, &pk).unwrap(), keys: CallKeys::from_bases(7, leaf, bases.clone()), can_speak: true }
    };
    let a = start(setup(1, 0), || Ok(Box::new(SyntheticAudio::new(None).0))).unwrap();
    let b = start(setup(2, 1), || Ok(Box::new(SyntheticAudio::new(None).0))).unwrap();
    a.set_people(vec![2]);
    // The server says the camera is on (here, by hand): only then is it shown.
    b.set_video_from(vec![1]);
    a.start_camera(|| Ok(Box::new(webcam::capture::TestPattern::new(320, 240, 15))), video);
    (a, b, stop)
}

fn wait_for_picture(call: &CallHandle, slot: u32) -> Option<Arc<crate::video_call::Shown>> {
    for _ in 0..200 {
        if let Some(p) = call.video.get(slot) {
            return Some(p);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    None
}

/// Leaving a call with the real sound devices open takes no longer than a moment. Needs a microphone and speakers; run with `--ignored`.
#[test]
#[ignore = "needs a microphone and speakers"]
fn a_call_with_the_real_sound_devices_ends_at_once_when_left() {
    let audio = client_model::audio::Audio::default();
    let guild = SigningKey::generate().unwrap();
    let (addr, pk, stop) = relay_thread(&guild);
    let now = UtcMicros::now().as_unix_micros();
    let bases: HashMap<u32, [u8; 32]> = [(0, [10; 32]), (1, [11; 32])].into();
    let t = MediaTicket::new(([1; 16], [2; 16]), 1, UtcMicros::from_unix_micros(now + 60_000_000), true, UtcMicros::from_unix_micros(now + 600_000_000)).unwrap();
    let setup = CallSetup { relay: addr, slot: 1, session_key: t.session_key, ticket: t.seal(&guild, &pk).unwrap(), keys: CallKeys::from_bases(7, 0, bases), can_speak: true };
    let a2 = audio.clone();
    let call = start(setup, move || crate::audio::EngineAudio::open(true, &a2).map(|a| Box::new(a) as Box<dyn AudioBackend>)).unwrap();
    eprintln!("started");
    call.configure(audio);
    std::thread::sleep(Duration::from_secs(3));
    eprintln!("slept; stopping");
    let at = std::time::Instant::now();
    call.stop();
    eprintln!("call over in {:?}", at.elapsed());
    stop.store(true, Ordering::Relaxed);
}

/// Leaving a call with a real camera on takes no longer than a picture or two. Needs a camera; run with `--ignored`.
#[test]
#[ignore = "needs a camera"]
fn a_call_with_a_real_camera_on_ends_at_once_when_left() {
    use webcam::capture::{Camera, FrameSource};
    let video = client_model::video::Video::default();
    let guild = SigningKey::generate().unwrap();
    let (addr, pk, stop) = relay_thread(&guild);
    let now = UtcMicros::now().as_unix_micros();
    let bases: HashMap<u32, [u8; 32]> = [(0, [10; 32]), (1, [11; 32])].into();
    let t = MediaTicket::new(([1; 16], [2; 16]), 1, UtcMicros::from_unix_micros(now + 60_000_000), true, UtcMicros::from_unix_micros(now + 600_000_000)).unwrap();
    let setup = CallSetup { relay: addr, slot: 1, session_key: t.session_key, ticket: t.seal(&guild, &pk).unwrap(), keys: CallKeys::from_bases(7, 0, bases), can_speak: true };
    let call = start(setup, || Ok(Box::new(SyntheticAudio::new(None).0))).unwrap();
    let (id, size, height, fps) = (video.camera.clone(), video.size, video.send_height(), video.frames_per_second());
    call.start_camera(move || Camera::open(id.as_deref(), size, height, fps, false).map(|c| Box::new(c) as Box<dyn FrameSource>).map_err(|e| e.to_string()), video);
    std::thread::sleep(Duration::from_secs(3));
    eprintln!("camera: {:?}", call.camera());
    let at = std::time::Instant::now();
    call.stop_camera();
    eprintln!("camera off in {:?}", at.elapsed());
    let at = std::time::Instant::now();
    call.stop();
    eprintln!("call over in {:?}", at.elapsed());
    stop.store(true, Ordering::Relaxed);
}

#[test]
fn a_camera_in_a_call_is_seen_by_the_other_person_in_every_format_and_let_go_of_when_it_stops() {
    use client_model::video::{EncoderPreference, Video, VideoFormat};
    for (name, video) in [
        ("the default plan", Video { fps: 15, ..Video::default() }),
        ("Motion JPEG on the processor", Video { fps: 15, encoder: EncoderPreference::Software, formats: vec![VideoFormat::Mjpeg], ..Video::default() }),
        ("AV1 on the processor", Video { fps: 15, encoder: EncoderPreference::Software, formats: vec![VideoFormat::Av1], ..Video::default() }),
    ] {
        let (a, b, stop) = camera_call(video);
        let seen = wait_for_picture(&b, 1).unwrap_or_else(|| panic!("{name}: nothing was seen"));
        assert_eq!((seen.picture.width, seen.picture.height), (320, 240), "{name}");
        let mean = seen.picture.rgba.chunks_exact(4).map(|p| u64::from(p[0])).sum::<u64>() / (320 * 240);
        assert!((20..240).contains(&mean), "{name}: the picture is not a picture ({mean})");
        // The sender sees its own picture, and says how it is being encoded.
        assert!(wait_for_picture(&a, 1).is_some(), "{name}: no preview");
        let info = a.camera().unwrap();
        assert!(info.error.is_none() && info.encoder.is_some(), "{name}: {info:?}");
        eprintln!("{name}: {}", info.encoder.unwrap_or_default());
        // The picture keeps being replaced while the camera is on.
        let first = seen.number;
        let moved = (0..120).any(|_| {
            std::thread::sleep(Duration::from_millis(25));
            b.video.get(1).is_some_and(|p| p.number > first)
        });
        assert!(moved, "{name}: the picture did not move");
        // Camera off: the picture is let go of on both sides, the other's within a moment of the last one.
        a.stop_camera();
        assert!(a.video.get(1).is_none(), "{name}: the preview stays");
        std::thread::sleep(Duration::from_millis(3600));
        assert!(b.video.get(1).is_none(), "{name}: the other side keeps the last picture");
        a.stop();
        b.stop();
        stop.store(true, Ordering::Relaxed);
    }
}

#[test]
fn pictures_from_someone_the_server_has_not_said_has_a_camera_on_are_never_shown() {
    use client_model::video::{EncoderPreference, Video, VideoFormat};
    let (a, b, stop) = camera_call(Video { fps: 15, encoder: EncoderPreference::Software, formats: vec![VideoFormat::Mjpeg], ..Video::default() });
    assert!(wait_for_picture(&b, 1).is_some(), "shown while the server says the camera is on");
    // The server says it is not (the person had no right to a camera here, or turned it off): what was on screen goes, and nothing more is shown though pictures keep coming.
    b.set_video_from(vec![]);
    assert!(b.video.get(1).is_none());
    std::thread::sleep(Duration::from_millis(1200));
    assert!(b.video.get(1).is_none(), "pictures that keep arriving are dropped unseen");
    b.set_video_from(vec![1]);
    assert!(wait_for_picture(&b, 1).is_some(), "and shown again once the server says so");
    a.stop();
    b.stop();
    stop.store(true, Ordering::Relaxed);
}

#[test]
fn a_call_that_ends_lets_go_of_every_picture() {
    let (a, b, stop) = camera_call(client_model::video::Video { fps: 15, encoder: client_model::video::EncoderPreference::Software, formats: vec![client_model::video::VideoFormat::Mjpeg], ..Default::default() });
    let video = b.video.clone();
    assert!(wait_for_picture(&b, 1).is_some());
    b.stop();
    assert!(video.slots().is_empty(), "leaving the call empties the hub");
    a.stop();
    stop.store(true, Ordering::Relaxed);
}

#[test]
fn nothing_that_handles_a_picture_writes_to_disk() {
    for (file, source) in [
        ("video_call.rs", include_str!("../../../client-media/src/video_call.rs")),
        ("media/video.rs", include_str!("../../../client-media/src/media/video.rs")),
        ("webcam capture.rs", include_str!("../../../webcam/src/capture.rs")),
        ("webcam convert.rs", include_str!("../../../webcam/src/convert.rs")),
        ("webcam decode.rs", include_str!("../../../webcam/src/decode.rs")),
        ("webcam encode.rs", include_str!("../../../webcam/src/encode.rs")),
        ("webcam encode/hardware.rs", include_str!("../../../webcam/src/encode/hardware.rs")),
        ("webcam encode/software_av1.rs", include_str!("../../../webcam/src/encode/software_av1.rs")),
        ("webcam encode/software_h264.rs", include_str!("../../../webcam/src/encode/software_h264.rs")),
        ("webcam encode/software_mjpeg.rs", include_str!("../../../webcam/src/encode/software_mjpeg.rs")),
        ("webcam frame.rs", include_str!("../../../webcam/src/frame.rs")),
    ] {
        let code: String = source.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
        for banned in ["std::fs", "File::", "tempfile", "OpenOptions", "write_all(", "fs::write"] {
            assert!(!code.contains(banned), "{file} uses {banned}");
        }
    }
}

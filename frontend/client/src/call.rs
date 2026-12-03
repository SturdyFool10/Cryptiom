//! A running call: one thread that moves audio between the devices and the relay.
//!
//! The thread owns the audio streams (some platforms' streams cannot cross threads) and the media pipe. The
//! rest of the app talks to it through [`CallHandle`]: mute, deafen, new keys, stop, and a status it can read.

use cryptiom_core::MutexExt;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::audio::AudioBackend;
use cryptiom_client_model::audio::Audio;
use crate::media::{MediaPipe, level};
use crate::{ClientError, Result};

/// Frames quieter than this are not sent (voice activity detection), after a short hangover.
const VAD_LEVEL: f32 = 0.008;
/// How long the microphone stays open after the last loud frame, so the end of a word is not cut off (counted in frames of whatever size the format uses).
const HANGOVER: Duration = Duration::from_millis(300);
/// How often the call looks for work: sound captured, packets arrived. A packet that arrives waits at most this long to be played, and a frame this long to be sent, so
/// it is small (the sound system's own buffers are about as big).
const TICK: Duration = Duration::from_millis(5);
/// A participant counts as speaking for this long after their last audible frame.
pub const SPEAKING_FOR: Duration = Duration::from_millis(400);

/// The SFrame keys in force: this device's own sender key (named by `epoch`, its generation, and `my_leaf`) and the
/// sender keys other participants have sent it, each under its key id.
#[derive(Clone)]
pub struct CallKeys {
    pub epoch: u64,
    pub my_leaf: u32,
    pub keys: HashMap<u64, [u8; 32]>,
}

impl CallKeys {
    /// Keys for one generation: a base key per leaf, all under the same generation (used by tests and by a
    /// call that has only just started).
    pub fn from_bases(epoch: u64, my_leaf: u32, bases: HashMap<u32, [u8; 32]>) -> Self {
        Self { epoch, my_leaf, keys: bases.into_iter().map(|(leaf, k)| (crate::media::key_id(epoch, leaf), k)).collect() }
    }

    pub fn my_key(&self) -> Option<[u8; 32]> {
        self.keys.get(&crate::media::key_id(self.epoch, self.my_leaf)).copied()
    }
}

pub struct CallSetup {
    pub relay: SocketAddr,
    pub slot: u32,
    pub session_key: [u8; 32],
    pub ticket: Vec<u8>,
    pub keys: CallKeys,
    /// Whether this participant may transmit (a stage listener may not).
    pub can_speak: bool,
}

#[derive(Default)]
pub struct CallStatus {
    pub connected: bool,
    /// When each participant (by relay slot) was last heard.
    pub last_heard: HashMap<u32, Instant>,
    pub my_level: f32,
    pub error: Option<String>,
    /// How the connections are doing (see `media::LinkQuality`), and whether this computer is too slow to keep the call going on time.
    pub link: crate::media::LinkQuality,
    pub computer_behind: bool,
    /// How many channels the microphone is sent in just now (1 or 2); 0 before the first frame.
    pub send_channels: u8,
}

impl CallStatus {
    pub fn speaking(&self) -> Vec<u32> {
        self.last_heard.iter().filter(|(_, t)| t.elapsed() < SPEAKING_FOR).map(|(s, _)| *s).collect()
    }
}

/// A tick of the call loop this much behind is late: the computer is not keeping up with the work.
const LATE: Duration = Duration::from_millis(40);

enum Cmd {
    Mute(bool),
    Deafen(bool),
    Keys(CallKeys),
    Renew { session_key: [u8; 32], ticket: Vec<u8> },
    /// Whom to leave unheard (a moderator muted them), and who holds priority speaker (everyone else is turned down while they talk).
    Roles { unheard: Vec<u32>, priority: Vec<u32> },
    /// Plays a sound into the call: these 48 kHz mono samples are mixed into what this device sends (and played here too).
    Sound(Vec<i16>),
    StopSound,
    /// How one person is heard on this computer: their volume (1.0 is as sent), the device they go to (`None`: the voice output) and where around the
    /// listener they are (`None`: placed automatically).
    Route { slot: u32, gain: f32, output: Option<String>, azimuth: Option<f32> },
    /// Everyone else in the call now.
    People(Vec<u32>),
    /// The devices, the speaker layout, the microphone's channels and the placing of voices.
    Configure(Box<Audio>),
}

pub struct CallHandle {
    tx: Sender<Cmd>,
    pub status: Arc<Mutex<CallStatus>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl CallHandle {
    pub fn set_muted(&self, muted: bool) {
        let _ = self.tx.send(Cmd::Mute(muted));
    }

    pub fn set_deafened(&self, deafened: bool) {
        let _ = self.tx.send(Cmd::Deafen(deafened));
    }

    /// Plays a sound (decoded to the call's format) to everyone in the call, replacing one that is still playing.
    pub fn play_sound(&self, pcm: Vec<i16>) {
        let _ = self.tx.send(Cmd::Sound(pcm));
    }

    pub fn stop_sound(&self) {
        let _ = self.tx.send(Cmd::StopSound);
    }

    /// How participant `slot` is heard on this computer (nobody else hears the difference).
    pub fn set_route(&self, slot: u32, gain: f32, output: Option<String>, azimuth: Option<f32>) {
        let _ = self.tx.send(Cmd::Route { slot, gain, output, azimuth });
    }

    /// Who else is in the call, so voices placed automatically spread over the right number of people.
    pub fn set_people(&self, slots: Vec<u32>) {
        let _ = self.tx.send(Cmd::People(slots));
    }

    /// The sound settings: devices, speaker layout, microphone channels, whether voices are placed around the listener.
    pub fn configure(&self, audio: Audio) {
        let _ = self.tx.send(Cmd::Configure(Box::new(audio)));
    }

    /// What the server says about the others: slots whose audio is dropped, and slots that talk over everyone.
    pub fn set_roles(&self, unheard: Vec<u32>, priority: Vec<u32>) {
        let _ = self.tx.send(Cmd::Roles { unheard, priority });
    }

    /// A fresh relay ticket (the old session is about to end).
    pub fn renew(&self, session_key: [u8; 32], ticket: Vec<u8>) {
        let _ = self.tx.send(Cmd::Renew { session_key, ticket });
    }

    /// The channel group moved to a new epoch.
    pub fn set_keys(&self, keys: CallKeys) {
        let _ = self.tx.send(Cmd::Keys(keys));
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for CallHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn lookup(keys: &CallKeys) -> impl Fn(u64) -> Option<[u8; 32]> + '_ {
    move |k| keys.keys.get(&k).copied()
}

/// Starts a call. `open_audio` runs on the call thread and builds the devices (or a test double). Returns once
/// the relay has accepted this participant, or with the reason it could not.
pub fn start(setup: CallSetup, open_audio: impl FnOnce() -> Result<Box<dyn AudioBackend>> + Send + 'static) -> Result<CallHandle> {
    let status = Arc::new(Mutex::new(CallStatus::default()));
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = channel();
    let (ready_tx, ready_rx) = channel::<std::result::Result<(), String>>();
    let (st, sp) = (status.clone(), stop.clone());
    let thread = std::thread::Builder::new()
        .name("voice".into())
        .spawn(move || {
            let result = run(setup, open_audio, rx, &st, &sp, &ready_tx);
            if let Err(e) = result {
                let msg = e.to_string();
                let _ = ready_tx.send(Err(msg.clone()));
                let mut s = st.lock_or_recover();
                s.connected = false;
                s.error = Some(msg);
            }
        })
        .map_err(|e| ClientError::Local(e.to_string()))?;
    match ready_rx.recv_timeout(Duration::from_secs(10)) {
        Ok(Ok(())) => Ok(CallHandle { tx, status, stop, thread: Some(thread) }),
        Ok(Err(e)) => {
            let _ = thread.join();
            Err(ClientError::Local(e))
        }
        Err(_) => {
            stop.store(true, Ordering::Relaxed);
            Err(ClientError::Network("the call did not start in time".into()))
        }
    }
}

fn run(setup: CallSetup, open_audio: impl FnOnce() -> Result<Box<dyn AudioBackend>>, rx: Receiver<Cmd>, status: &Mutex<CallStatus>, stop: &AtomicBool, ready: &Sender<std::result::Result<(), String>>) -> Result<()> {
    let mut keys = setup.keys.clone();
    let my_base = keys.my_key().ok_or_else(|| ClientError::Local("no key for this device in the channel group".into()))?;
    let mut audio = open_audio()?;
    // A device that was missing is not a failed call: it carries on, and the person is told.
    if let Some(notice) = audio.notice() {
        status.lock_or_recover().error = Some(notice);
    }
    let mut pipe = MediaPipe::connect(setup.relay, setup.slot, &setup.session_key, setup.ticket, &my_base, keys.epoch, keys.my_leaf)?;
    status.lock_or_recover().connected = true;
    let _ = ready.send(Ok(()));
    tracing::info!(relay = %setup.relay, slot = setup.slot, can_speak = setup.can_speak, "the call is connected to the voice relay");
    // What went each way over the last few seconds, in the log: the first thing to read when someone cannot be heard.
    let (mut sent, mut received, mut dropped_unheard, mut counted) = (0u32, 0u32, 0u32, Instant::now());

    let (mut muted, mut deafened) = (false, false);
    let (mut unheard, mut priority): (Vec<u32>, Vec<u32>) = (Vec::new(), Vec::new());
    // A sound being played into the call, and how far along it is.
    let mut sound: Option<(Vec<i16>, usize)> = None;
    // `channels` is how many the frame has (a stereo microphone makes two); the sound is mono, and goes into every channel.
    let mix = |frame: &mut Vec<i16>, channels: usize, frame_samples: usize, sound: &mut Option<(Vec<i16>, usize)>, audio: &mut Box<dyn AudioBackend>, deafened: bool| {
        let Some((pcm, at)) = sound.as_mut() else { return };
        let end = (*at + frame_samples).min(pcm.len());
        let chunk: Vec<i16> = pcm.get(*at..end).unwrap_or_default().to_vec();
        frame.resize(frame_samples * channels, 0);
        for (i, s) in chunk.iter().enumerate() {
            for c in 0..channels {
                if let Some(f) = frame.get_mut(i * channels + c) {
                    *f = f.saturating_add(*s);
                }
            }
        }
        if !deafened {
            // Played here as stereo like everyone else: the same on both sides.
            let both: Vec<i16> = chunk.iter().flat_map(|s| [*s, *s]).collect();
            audio.play(0, &both);
        }
        *at = end;
        if end >= pcm.len() {
            *sound = None;
        }
    };
    let mut hangover = 0u32;
    // Whether this computer keeps up: ticks of the 20 ms loop that came late, and the sound output's own count of buffers it was late with, over a few seconds.
    let (mut late, mut behind, mut window, mut looked) = (0u32, false, Instant::now(), Instant::now());
    let tick = TICK;
    let mut next = Instant::now() + tick;
    // How much of each channel one frame holds (the format being sent decides), and when the next frame of a sound played into the call is due.
    let mut frame_samples = cryptiom_client_model::audio::VoiceFormat::default().frame_samples();
    let mut sound_due = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        while let Ok(cmd) = rx.try_recv() {
            match cmd {
                Cmd::Mute(m) => muted = m,
                Cmd::Deafen(d) => {
                    deafened = d;
                    if d {
                        audio.flush_playback();
                    }
                }
                Cmd::Renew { session_key, ticket } => pipe.renew(&session_key, ticket),
                Cmd::Roles { unheard: u, priority: p } => (unheard, priority) = (u, p),
                Cmd::Sound(pcm) => sound = Some((pcm, 0)),
                Cmd::StopSound => sound = None,
                Cmd::Route { slot, gain, output, azimuth } => audio.set_route(slot, gain, output.as_deref(), azimuth),
                Cmd::People(slots) => audio.set_people(&slots),
                Cmd::Configure(settings) => {
                    audio.configure(&settings);
                    frame_samples = settings.voice_format.frame_samples();
                    if let Err(e) = pipe.set_codec(settings.voice_format, settings.voice_bitrate()) {
                        tracing::warn!(error = %e, "the voice could not be set to the chosen format");
                    }
                    if let Some(notice) = audio.notice() {
                        status.lock_or_recover().error = Some(notice);
                    }
                }
                Cmd::Keys(k) => {
                    if let Some(b) = k.my_key() {
                        let _ = pipe.rekey(&b, k.epoch, k.my_leaf);
                    }
                    keys = k;
                }
            }
        }
        // A muted device, or one that may not speak, plays no sound into the call.
        if (muted || !setup.can_speak) && sound.is_some() {
            sound = None;
        }
        // Send everything captured since the last tick (normally one frame), unless muted or silent. A sound that is playing is mixed in
        // and sent whether or not anyone is talking.
        let mut sound_sent = false;
        while let Some(mut frame) = audio.capture_frame(frame_samples) {
            let channels = usize::from(audio.capture_channels().clamp(1, 2));
            let l = level(&frame);
            {
                let mut st = status.lock_or_recover();
                st.my_level = l;
                st.send_channels = u8::try_from(channels).unwrap_or(1);
            }
            if muted || !setup.can_speak {
                continue;
            }
            let had_sound = sound.is_some() && !sound_sent;
            if had_sound {
                mix(&mut frame, channels, frame_samples, &mut sound, &mut audio, deafened);
                sound_sent = true;
            }
            if l >= VAD_LEVEL {
                hangover = (HANGOVER.as_micros() / (frame_samples as u128 * 1_000_000 / u128::from(crate::media::SAMPLE_RATE)).max(1)) as u32;
            }
            if hangover > 0 || had_sound {
                hangover = hangover.saturating_sub(1);
                if pipe.send_pcm(&frame, channels as u8).is_err() {
                    break;
                }
                sent += 1;
            }
        }
        if sound.is_some() && !sound_sent && Instant::now() >= sound_due {
            // No microphone frame came: the sound goes by itself, a frame at a time at the pace of the format.
            sound_due = Instant::now() + Duration::from_micros(frame_samples as u64 * 1_000_000 / u64::from(crate::media::SAMPLE_RATE));
            let mut frame = Vec::new();
            mix(&mut frame, 1, frame_samples, &mut sound, &mut audio, deafened);
            let _ = pipe.send_pcm(&frame, 1);
        }
        for mut inc in pipe.poll(&lookup(&keys)) {
            received += 1;
            if unheard.contains(&inc.slot) {
                dropped_unheard += 1;
                continue;
            }
            // Speaking indicators come from the decoded audio, after decryption (RFC 0001 section 16.3).
            if level(&inc.pcm) > 0.01 {
                status.lock_or_recover().last_heard.insert(inc.slot, Instant::now());
            }
            if !deafened {
                // While someone with priority speaker is talking, everyone else is quieter.
                let ducked = !priority.contains(&inc.slot) && priority.iter().any(|s| status.lock_or_recover().last_heard.get(s).is_some_and(|t| t.elapsed() < Duration::from_millis(600)));
                if ducked {
                    for x in &mut inc.pcm {
                        *x /= 4;
                    }
                }
                audio.play(inc.slot, &inc.pcm);
            }
        }
        pipe.keep_alive();
        if counted.elapsed() >= Duration::from_secs(5) {
            tracing::info!(sent, received, dropped_unheard, muted, deafened, mic_level = status.lock_or_recover().my_level, "call traffic over the last 5 seconds");
            (sent, received, dropped_unheard, counted) = (0, 0, 0, Instant::now());
        }
        // How the call is doing, for the warnings next to names.
        if looked.elapsed() >= Duration::from_millis(500) {
            looked = Instant::now();
            let link = pipe.link();
            let mut st = status.lock_or_recover();
            st.link = link;
            st.computer_behind = behind;
        }
        let now = Instant::now();
        if next > now {
            std::thread::sleep(next - now);
        } else if now.duration_since(next) > LATE {
            late += 1;
        }
        if window.elapsed() >= Duration::from_secs(4) {
            behind = late >= 6 || audio.behind();
            (late, window) = (0, Instant::now());
        }
        next += tick;
        // If we fell far behind (a stalled machine), do not try to catch up with a burst.
        if next + Duration::from_millis(200) < Instant::now() {
            next = Instant::now() + tick;
        }
    }
    pipe.leave();
    status.lock_or_recover().connected = false;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audio::SyntheticAudio;
    use cryptiom_core::UtcMicros;
    use cryptiom_crypto_suite::hpke;
    use cryptiom_crypto_suite::sign::SigningKey;
    use cryptiom_voice::relay::{MediaTicket, Relay, RelayConfig};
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
}

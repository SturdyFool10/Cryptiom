//! A running call: one thread that moves audio between the devices and the relay.
//!
//! The thread owns the audio streams (some platforms' streams cannot cross threads) and the media pipe. The
//! rest of the app talks to it through [`CallHandle`]: mute, deafen, new keys, stop, and a status it can read.

use shared_core::MutexExt;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::audio::AudioBackend;
use client_model::audio::Audio;
use crate::media::{MediaPipe, VideoPacket, level};
use crate::video_call::{Outlet, SenderInfo, VideoHub, VideoSender};
use client_model::video::{Video, VideoFormat};
use webcam::capture::FrameSource;
use crate::{ClientError, Result};

use constants::frontend::client::call::VAD_LEVEL;
use constants::frontend::client::call::TICK;
pub use constants::frontend::client::call::SPEAKING_FOR;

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
    /// How loud the microphone is after voice isolation and before the noise gate: what level displays show, whether or not the gate lets it through.
    pub my_level: f32,
    pub error: Option<String>,
    /// How the connections are doing (see `media::LinkQuality`), and whether this computer is too slow to keep the call going on time.
    pub link: crate::media::LinkQuality,
    pub computer_behind: bool,
    /// How many channels the microphone is sent in just now (1 or 2); 0 before the first frame.
    pub send_channels: u8,
    /// When a frame with sound in it (not silence let through by the hold time) was last sent: what you are heard speaking by.
    pub last_loud: Option<Instant>,
    /// How different the two channels this computer sends are while it sends sound (0: the same on both, 1: nothing in common); `None` when it sends one channel or nothing yet.
    pub send_width: Option<f32>,
    /// For each participant (by relay slot) who has sounded lately: how different the two sides of what arrives from them are, and when that was last seen.
    pub heard_width: HashMap<u32, (f32, Instant)>,
}

impl CallStatus {
    pub fn speaking(&self) -> Vec<u32> {
        self.last_heard.iter().filter(|(_, t)| t.elapsed() < SPEAKING_FOR).map(|(s, _)| *s).collect()
    }
}

use constants::frontend::client::call::LATE;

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
    /// One encoded picture of this device's camera, to be sent.
    Video(Box<(VideoFormat, bool, Vec<u8>)>),
}

pub struct CallHandle {
    tx: Sender<Cmd>,
    pub status: Arc<Mutex<CallStatus>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    /// The pictures of everyone's cameras (this one's too), as they are being shown. Empty when no one has a camera on.
    pub video: Arc<VideoHub>,
    /// How many of this device's pictures are waiting to be sent (when the call falls behind, new ones are not made to wait behind them).
    queued: Arc<AtomicUsize>,
    pub(crate) slot: u32,
    camera: Mutex<Option<VideoSender>>,
    /// Who was in the call at the last look, so that someone arriving gets a key frame to start from.
    known: Mutex<std::collections::HashSet<u32>>,
    decoder: Option<JoinHandle<()>>,
    /// Whose pictures are shown: the people who have said they have a camera on.
    allowed: Arc<Mutex<std::collections::HashSet<u32>>>,
}

/// Where a camera's pictures go: to the call thread, which seals and sends them.
struct Outbox {
    tx: Sender<Cmd>,
    queued: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
}

impl Outlet for Outbox {
    fn send(&self, format: VideoFormat, key: bool, data: Vec<u8>) -> bool {
        if self.stop.load(Ordering::Relaxed) {
            return false;
        }
        // A picture is no use late: with a backlog, a delta picture is dropped (the receiver waits for the next key frame, which is not dropped).
        if self.queued.load(Ordering::Relaxed) > MAX_QUEUED_PICTURES && !key {
            return true;
        }
        self.queued.fetch_add(1, Ordering::Relaxed);
        self.tx.send(Cmd::Video(Box::new((format, key, data)))).is_ok()
    }
}

const MAX_QUEUED_PICTURES: usize = 6;

/// What the call thread needs for video, besides the pipe.
struct VideoLink {
    to_decoder: SyncSender<VideoPacket>,
    queued: Arc<AtomicUsize>,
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

    /// Who else is in the call, so voices placed automatically spread over the right number of people. Someone who has just come in is sent a key frame, if a camera is on.
    pub fn set_people(&self, slots: Vec<u32>) {
        let arrived = {
            let mut known = self.known.lock_or_recover();
            let arrived = slots.iter().any(|s| !known.contains(s));
            *known = slots.iter().copied().collect();
            arrived
        };
        if arrived && let Some(camera) = self.camera.lock_or_recover().as_ref() {
            camera.request_key();
        }
        let _ = self.tx.send(Cmd::People(slots));
    }

    /// Whose pictures to show: the people the server says have a camera on. Pictures of anyone else are dropped, and what is on screen of them is let go of.
    pub fn set_video_from(&self, slots: Vec<u32>) {
        let now: std::collections::HashSet<u32> = slots.into_iter().collect();
        let gone: Vec<u32> = self.allowed.lock_or_recover().difference(&now).copied().collect();
        *self.allowed.lock_or_recover() = now;
        for slot in gone {
            self.video.remove(slot);
        }
    }

    /// Turns a camera on for this call: its pictures are encoded as the settings ask and sent, sealed like the sound is. A camera that was on is replaced.
    pub fn start_camera(&self, open: impl FnOnce() -> std::result::Result<Box<dyn FrameSource>, String> + Send + 'static, video: Video) {
        let outlet: Arc<dyn Outlet> = Arc::new(Outbox { tx: self.tx.clone(), queued: self.queued.clone(), stop: self.stop.clone() });
        *self.camera.lock_or_recover() = Some(VideoSender::start(Box::new(open), video, outlet, self.video.clone(), self.slot));
    }

    /// Turns the camera off. The last picture of it is let go of at once.
    pub fn stop_camera(&self) {
        let camera = self.camera.lock_or_recover().take();
        finish_within(CAMERA_STOP_WAIT, "the camera", move || drop(camera));
        self.video.remove(self.slot);
    }

    /// What the camera is doing, if one is on: how it encodes, or why it stopped.
    pub fn camera(&self) -> Option<SenderInfo> {
        self.camera.lock_or_recover().as_ref().map(|c| {
            let mut info = c.info.lock_or_recover().clone();
            if info.error.is_none() && !c.running() {
                info.error = Some("the camera stopped".into());
            }
            info
        })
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

    /// Ends the call: the camera, the sound and the picture decoder are stopped and let go of. Waits for them only so long (see `finish_within`): a sound device that is stuck
    /// is left to finish on its own, and the call is over here all the same.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let (camera, sound, decoder) = (self.camera.lock_or_recover().take(), self.thread.take(), self.decoder.take());
        finish_within(CALL_STOP_WAIT, "the call's sound", move || {
            drop(camera);
            if let Some(t) = sound {
                let _ = t.join();
            }
            if let Some(t) = decoder {
                let _ = t.join();
            }
        });
        self.video.clear();
    }
}

/// How long ending a call waits for its sound and pictures to stop, and turning a camera off waits for it.
const CALL_STOP_WAIT: Duration = Duration::from_millis(1500);
const CAMERA_STOP_WAIT: Duration = Duration::from_millis(1000);

/// Runs `finish` (which waits for something to stop: a thread, a device) on a thread of its own and waits for it at most `wait`. A device or a sound system that is stuck
/// (opening or closing it never returns) would otherwise stop everything that waits for it, which is the whole app's controls; this way what is stuck is left behind to finish
/// if it ever does, and the caller goes on.
fn finish_within(wait: Duration, what: &str, finish: impl FnOnce() + Send + 'static) {
    let (done, finished) = channel::<()>();
    let started = std::thread::Builder::new().name("let-go".into()).spawn(move || {
        finish();
        let _ = done.send(());
    });
    match started {
        Ok(_) if finished.recv_timeout(wait).is_err() => tracing::warn!(what, "did not stop in time (a device may be stuck); it is left to finish on its own"),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, what, "could not stop it on a thread of its own"),
    }
}

impl Drop for CallHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // The camera is off, and every picture let go of, whenever the call is.
        *self.camera.lock_or_recover() = None;
        self.video.clear();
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
    let slot = setup.slot;
    // Pictures that arrive are decoded on a thread of their own, so that decoding never makes the sound wait.
    let hub = Arc::new(VideoHub::default());
    let queued = Arc::new(AtomicUsize::new(0));
    let (to_decoder, pictures) = sync_channel::<VideoPacket>(64);
    let allowed = Arc::new(Mutex::new(std::collections::HashSet::new()));
    let decoder = {
        let (hub, stop, allowed) = (hub.clone(), stop.clone(), allowed.clone());
        std::thread::Builder::new().name("video-decode".into()).spawn(move || crate::video_call::receive(pictures, hub, stop, allowed)).ok()
    };
    let link = VideoLink { to_decoder, queued: queued.clone() };
    let thread = std::thread::Builder::new()
        .name("voice".into())
        .spawn(move || {
            let result = run(setup, open_audio, rx, &st, &sp, &ready_tx, link);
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
        Ok(Ok(())) => Ok(CallHandle { tx, status, stop, thread: Some(thread), video: hub, queued, slot, camera: Mutex::new(None), known: Mutex::new(Default::default()), decoder, allowed }),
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

fn run(setup: CallSetup, open_audio: impl FnOnce() -> Result<Box<dyn AudioBackend>>, rx: Receiver<Cmd>, status: &Mutex<CallStatus>, stop: &AtomicBool, ready: &Sender<std::result::Result<(), String>>, video: VideoLink) -> Result<()> {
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
    // What is handed to the encoder, and what arrives from each person (see `levels`).
    let mut send_meter = crate::levels::LevelLog::new("call.send");
    let mut recv_meters: HashMap<u32, crate::levels::LevelLog> = HashMap::new();
    // The noise gate, as a level of the sound (root-mean-square); `None` sends everything.
    let mut gate: Option<f32> = Some(VAD_LEVEL);
    // Whether what is sent looks the same whether or not anyone is speaking (the default): see `Audio::reveal_speaking`.
    let mut hide_speaking = true;
    // How long the gate stays open after the sound falls below its level.
    let mut hold = client_model::audio::Audio::default().gate_hold();
    // Whether this computer keeps up: ticks of the 20 ms loop that came late, and the sound output's own count of buffers it was late with, over a few seconds.
    let (mut late, mut behind, mut window, mut looked) = (0u32, false, Instant::now(), Instant::now());
    let tick = TICK;
    let mut next = Instant::now() + tick;
    // How much of each channel one frame holds (the format being sent decides), and when the next frame of a sound played into the call is due.
    let mut frame_samples = client_model::audio::VoiceFormat::default().frame_samples();
    let mut sound_due = Instant::now();
    // Who media keeps arriving from that cannot be decrypted (no call key from them), by slot: since when, and the last time. A person this lasts for is one nobody can
    // hear from this device, and there would otherwise be nothing to say so.
    let mut undecryptable: HashMap<u32, (Instant, Instant)> = HashMap::new();
    let mut key_warning = false;
    while !stop.load(Ordering::Relaxed) && !crate::shutting_down() {
        while let Ok(cmd) = rx.try_recv() {
            match cmd {
                Cmd::Mute(m) => {
                    muted = m;
                    // Whatever the gate was still holding open ends with the mute.
                    if m {
                        hangover = 0;
                    }
                }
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
                Cmd::Video(picture) => {
                    video.queued.fetch_sub(1, Ordering::Relaxed);
                    let (format, key, data) = *picture;
                    let _ = pipe.send_video(format, key, &data);
                }
                Cmd::Configure(settings) => {
                    audio.configure(&settings);
                    frame_samples = settings.voice_format.frame_samples();
                    gate = settings.gate().map(|db| 10f32.powf(f32::from(db) / 20.0));
                    hold = settings.gate_hold();
                    hide_speaking = !settings.reveal_speaking;
                    if let Err(e) = pipe.set_constant(hide_speaking) {
                        tracing::warn!(error = %e, "the voice could not be set to a constant rate");
                    }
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
                if channels == 2 && l > 0.01 {
                    let w = crate::media::stereo_width(&frame);
                    st.send_width = Some(st.send_width.map_or(w, |old| old * 0.9 + w * 0.1));
                }
            }
            if muted || !setup.can_speak {
                continue;
            }
            let had_sound = sound.is_some() && !sound_sent;
            if had_sound {
                mix(&mut frame, channels, frame_samples, &mut sound, &mut audio, deafened);
                sound_sent = true;
            }
            // The gate opens when any channel of the microphone (or the soundboard) is above its level, and stays open for the hold time after.
            let heard = audio.gate_level().unwrap_or(l);
            if gate.is_none_or(|g| heard >= g) {
                let frame_us = (frame_samples as u128 * 1_000_000 / u128::from(crate::media::SAMPLE_RATE)).max(1);
                // The frame that opened it is one of the frames sent.
                hangover = u32::try_from(hold.as_micros().div_ceil(frame_us)).unwrap_or(u32::MAX).saturating_add(1);
            }
            if hangover > 0 || had_sound {
                hangover = hangover.saturating_sub(1);
                send_meter.push_i16(channels, &frame, &format!("to the encoder, gate level {:.1} dB", client_model::audio::level_db(heard)));
                if pipe.send_pcm(&frame, channels as u8).is_err() {
                    break;
                }
                sent += 1;
                if l > 0.02 {
                    status.lock_or_recover().last_loud = Some(Instant::now());
                }
            } else if hide_speaking {
                // The gate is shut, and the quiet is sent as encoded silence at the same rate, so that the relay and the server cannot tell from the packets when this person speaks.
                if pipe.send_pcm(&vec![0i16; frame.len()], channels as u8).is_err() {
                    break;
                }
            }
        }
        if sound.is_some() && !sound_sent && Instant::now() >= sound_due {
            // No microphone frame came: the sound goes by itself, a frame at a time at the pace of the format.
            sound_due = Instant::now() + Duration::from_micros(frame_samples as u64 * 1_000_000 / u64::from(crate::media::SAMPLE_RATE));
            let mut frame = Vec::new();
            mix(&mut frame, 1, frame_samples, &mut sound, &mut audio, deafened);
            let _ = pipe.send_pcm(&frame, 1);
        }
        let heard = pipe.poll(&lookup(&keys));
        // Pictures that arrived whole go to the thread that decodes them; one that cannot be taken (a backlog) is let go of.
        for picture in pipe.take_video() {
            let _ = video.to_decoder.try_send(picture);
        }
        for mut inc in heard {
            received += 1;
            recv_meters.entry(inc.slot).or_insert_with(|| crate::levels::LevelLog::new(format!("call.received[{}]", inc.slot))).push_i16(2, &inc.pcm, &format!("{} from the sender, who sent {} channel{}", inc.codec, inc.sent_channels, if inc.sent_channels == 1 { "" } else { "s" }));
            if unheard.contains(&inc.slot) {
                dropped_unheard += 1;
                continue;
            }
            // Speaking indicators come from the decoded audio, after decryption (RFC 0001 section 16.3).
            if level(&inc.pcm) > 0.01 {
                let width = crate::media::stereo_width(&inc.pcm);
                let mut st = status.lock_or_recover();
                st.last_heard.insert(inc.slot, Instant::now());
                let smoothed = st.heard_width.get(&inc.slot).filter(|(_, at)| at.elapsed() < Duration::from_secs(2)).map_or(width, |(old, _)| old * 0.9 + width * 0.1);
                st.heard_width.insert(inc.slot, (smoothed, Instant::now()));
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
        // Media that could not be decrypted: counted by the pipe; a sender it keeps happening for is warned about (once in the log, and in the call's own error line).
        let now_failing = pipe.take_undecrypted();
        let seen = Instant::now();
        for slot in now_failing.keys() {
            undecryptable.entry(*slot).and_modify(|(_, last)| *last = seen).or_insert((seen, seen));
        }
        undecryptable.retain(|_, (_, last)| last.elapsed() < Duration::from_secs(2));
        let stuck = undecryptable.values().filter(|(first, _)| first.elapsed() >= Duration::from_secs(3)).count();
        if stuck > 0 && !key_warning {
            key_warning = true;
            tracing::warn!(people = stuck, "media is arriving from people whose call key this device does not have, so they cannot be heard (their key may still be on its way)");
            let mut st = status.lock_or_recover();
            if st.error.is_none() {
                st.error = Some(format!("Cannot hear {} yet: their call key has not arrived.", if stuck == 1 { "someone" } else { "some people" }));
            }
        } else if stuck == 0 && key_warning {
            key_warning = false;
            tracing::info!("call keys have arrived for everyone who was speaking");
            let mut st = status.lock_or_recover();
            if st.error.as_deref().is_some_and(|e| e.starts_with("Cannot hear ")) {
                st.error = None;
            }
        }
        if counted.elapsed() >= Duration::from_secs(5) {
            tracing::trace!(sent, received, dropped_unheard, muted, deafened, mic_level = status.lock_or_recover().my_level, "call traffic over the last 5 seconds");
            (sent, received, dropped_unheard, counted) = (0, 0, 0, Instant::now());
        }
        // How the call is doing, for the warnings next to names.
        if looked.elapsed() >= Duration::from_millis(500) {
            looked = Instant::now();
            let link = pipe.link();
            let mut st = status.lock_or_recover();
            st.link = link;
            st.computer_behind = behind;
            // A device that failed to open, or is not starting, is said as it happens (they open in the background).
            if st.error.is_none() && let Some(notice) = audio.notice() {
                st.error = Some(notice);
            }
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
mod tests;

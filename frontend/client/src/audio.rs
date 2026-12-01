//! Microphone and speakers.
//!
//! The call works in 48 kHz 16-bit PCM in 20 ms frames: a voice is mono or stereo on the wire (a stereo or dual-channel microphone sends both sides), and
//! everyone arrives as stereo. Devices are opened at their own rate and layout (`cryptiom-audio`); sound is converted at the edge: a straight-line resampler where
//! the rate is not 48 kHz, and a microphone with any number of channels is reduced to one or two as the settings say.
//!
//! Out of the speakers a voice goes where the layout says: to the front pair as it arrived, or, with voices placed around the listener (`spatial`), panned
//! between the nearest speakers of a quad, 5.1 or 7.1 layout, or rendered for the ears with headphones. Everyone is heard on the voice output unless this computer
//! has chosen another output for them; each distinct output is its own stream with its own mix, opened the first time somebody needs it, and each person has a
//! volume and a position of their own. An output that cannot be opened (a virtual cable that is not there) falls back to the voice output, so nobody goes silent
//! for it. Nothing here fails the call for want of a device except having neither speakers nor a microphone.

use cryptiom_core::MutexExt;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cryptiom_audio::{Input, LinearFrames, Output};
use cryptiom_client_model::audio::{Audio, MicChannels, Speakers};

use crate::media::{FRAME_SAMPLES, SAMPLE_RATE};
use crate::spatial::{Binaural, MAX_CHANNELS, auto_azimuth, pan_gains};
use crate::{ClientError, Result};

/// What the call loop needs from an audio system.
pub trait AudioBackend {
    /// The next `samples` samples (of each channel; 960 is 20 ms) of microphone audio, if a whole frame is ready: [`capture_channels`](Self::capture_channels)
    /// channels, interleaved. The size follows the format being sent, so a word is not held back waiting for more than the format needs.
    fn capture_frame(&mut self, samples: usize) -> Option<Vec<i16>>;
    /// How many channels `capture_frame` gives (1 or 2).
    fn capture_channels(&self) -> u8 {
        1
    }
    /// Queues decoded audio from participant `slot` for playback: stereo, interleaved.
    fn play(&mut self, slot: u32, pcm: &[i16]);
    /// Drops everything queued (when deafening).
    fn flush_playback(&mut self);
    /// How participant `slot` is heard: `gain` (1.0 is as sent), the device they go to (`None`: the voice output) and where around the listener they are
    /// (`None`: placed automatically).
    fn set_route(&mut self, _slot: u32, _gain: f32, _output: Option<&str>, _azimuth: Option<f32>) {}
    /// Everyone else in the call now, so automatic places spread over the right number of people.
    fn set_people(&mut self, _slots: &[u32]) {}
    /// The devices, the speaker layout, which microphone channels are used, and whether voices are placed around the listener.
    fn configure(&mut self, _audio: &Audio) {}
    /// Whether the sound output has been late with its buffers lately (this computer is too slow); asking starts the count again.
    fn behind(&mut self) -> bool {
        false
    }
    /// A problem the person should be told about (no microphone found, say) while the call carries on.
    fn notice(&self) -> Option<String> {
        None
    }
}

fn audio(msg: impl std::fmt::Display) -> ClientError {
    ClientError::Local(msg.to_string())
}

/// Per-participant queues (stereo, interleaved), mixed for the speakers by the output callback.
struct Playback {
    queues: HashMap<u32, VecDeque<i16>>,
    primed: HashMap<u32, bool>,
    /// Each person's volume; someone not here is at 1.0.
    gains: HashMap<u32, f32>,
    /// Where each person is, and the speaker gains for it.
    spots: HashMap<u32, (f32, [f32; MAX_CHANNELS])>,
    binaural: HashMap<u32, Binaural>,
    /// How much each person's buffer has grown to, and when it last ran dry.
    jitter: HashMap<u32, Jitter>,
    layout: Speakers,
    channels: usize,
    spatial: bool,
    /// Buffers the output callback took most of the time it had to fill (or more): a computer that is not keeping up.
    overruns: u32,
}

/// The buffer that smooths the arrival of packets, in interleaved samples of stereo (so 1920 is 20 ms). Playing starts when a person's queue holds two packets (but
/// never less than 20 ms): the least that survives packets arriving a little unevenly. Each time the queue runs dry (the packets were later than that) the
/// buffer grows by 10 ms, up to 120 ms; after ten seconds without that it shrinks by 5 ms, back down to the least. The delay the buffer adds is therefore
/// what this connection needs, not a fixed amount: a steady one plays almost at once, an uneven one pays only for as long as it is uneven.
const MIN_PRIME: usize = FRAME_SAMPLES * 2;
const MAX_EXTRA: usize = FRAME_SAMPLES * 2 * 6;
const GROW: usize = FRAME_SAMPLES;
const SHRINK: usize = FRAME_SAMPLES / 2;
const SHRINK_AFTER: Duration = Duration::from_secs(10);
/// The biggest piece counted as a packet (20 ms): a push of more is several.
const MAX_CHUNK: usize = FRAME_SAMPLES * 2;
/// The hard limit of what is kept for one person (250 ms).
const MAX_QUEUE: usize = FRAME_SAMPLES * 2 * 12;
/// What a queue starts with before it has been through a hiccup, for the tests: two packets of 20 ms.
#[cfg(test)]
const PRIME_SAMPLES: usize = FRAME_SAMPLES * 2 * 2;
/// How long to leave a device alone after it failed to open.
const RETRY_AFTER: Duration = Duration::from_secs(5);

/// The layout to use when `requested` was asked for and the device gave `got` channels: what was asked for if the device has that many, else what the device is.
fn effective(requested: Speakers, got: u16) -> Speakers {
    match requested {
        Speakers::Auto => Speakers::from_channels(got),
        other if other.channel_count() == got => other,
        _ => Speakers::from_channels(got),
    }
}

/// One person's jitter buffer: the size of their packets, and the extra the connection has needed.
struct Jitter {
    chunk: usize,
    extra: usize,
    since_dry: Instant,
}

impl Jitter {
    fn target(&self) -> usize {
        (self.chunk * 2).max(MIN_PRIME) + self.extra
    }
}

impl Playback {
    fn new(layout: Speakers, channels: usize, spatial: bool) -> Self {
        Self { queues: HashMap::new(), primed: HashMap::new(), gains: HashMap::new(), spots: HashMap::new(), binaural: HashMap::new(), jitter: HashMap::new(), layout, channels, spatial, overruns: 0 }
    }

    fn push(&mut self, slot: u32, pcm: &[i16]) {
        let jitter = self.jitter.entry(slot).or_insert_with(|| Jitter { chunk: MAX_CHUNK, extra: 0, since_dry: Instant::now() });
        jitter.chunk = pcm.len().clamp(2, MAX_CHUNK);
        if jitter.extra > 0 && jitter.since_dry.elapsed() >= SHRINK_AFTER {
            jitter.extra = jitter.extra.saturating_sub(SHRINK);
            jitter.since_dry = Instant::now();
        }
        let (target, chunk) = (jitter.target(), jitter.chunk);
        let q = self.queues.entry(slot).or_default();
        q.extend(pcm.iter().copied());
        // A burst (a stall, then everything at once) is not played late: what is more than the buffer and two packets is dropped from the front, back to the buffer
        // (a moment of speech is lost; the alternative is that the whole conversation runs behind from then on).
        if q.len() > target + chunk * 2 + MIN_PRIME {
            let drop = q.len() - target;
            // An even number, so the two sides of a sample stay together.
            q.drain(..drop - drop % 2);
        }
        while q.len() > MAX_QUEUE {
            q.pop_front();
        }
        if q.len() >= target {
            self.primed.insert(slot, true);
        }
    }

    /// Puts a person at an angle (the speaker gains are worked out only when it changes).
    fn place(&mut self, slot: u32, azimuth: f32) {
        if self.spots.get(&slot).is_none_or(|(at, _)| (*at - azimuth).abs() > 0.01) {
            self.spots.insert(slot, (azimuth, pan_gains(self.layout, azimuth)));
        }
    }

    /// One mixed frame, a sample for each channel of the layout.
    fn next_frame(&mut self) -> [f32; MAX_CHANNELS] {
        let mut out = [0.0f32; MAX_CHANNELS];
        for (slot, q) in &mut self.queues {
            if !self.primed.get(slot).copied().unwrap_or(false) {
                continue;
            }
            let (Some(left), Some(right)) = (q.pop_front(), q.pop_front()) else {
                // Ran dry: wait until it refills before playing again, with more in the buffer the next time.
                self.primed.insert(*slot, false);
                if let Some(j) = self.jitter.get_mut(slot) {
                    j.extra = (j.extra + GROW).min(MAX_EXTRA);
                    j.since_dry = Instant::now();
                }
                continue;
            };
            let gain = self.gains.get(slot).copied().unwrap_or(1.0) / 32768.0;
            let (left, right) = (f32::from(left) * gain, f32::from(right) * gain);
            match self.spots.get(slot).filter(|_| self.spatial && self.layout != Speakers::Mono) {
                Some((azimuth, pan)) => {
                    // Placed in the room: one voice, from one place.
                    let voice = (left + right) / 2.0;
                    if self.layout == Speakers::Headphones {
                        let (l, r) = self.binaural.entry(*slot).or_default().process(voice, *azimuth);
                        out[0] += l;
                        out[1] += r;
                    } else {
                        for (o, g) in out.iter_mut().zip(pan) {
                            *o += voice * g;
                        }
                    }
                }
                None if self.layout == Speakers::Mono || self.channels == 1 => out[0] += (left + right) / 2.0,
                // As it arrived: the left on the front left, the right on the front right.
                None => {
                    out[0] += left;
                    out[1] += right;
                }
            }
        }
        for o in &mut out {
            *o = o.clamp(-1.0, 1.0);
        }
        out
    }

    fn forget(&mut self, slot: u32) {
        self.queues.remove(&slot);
        self.primed.remove(&slot);
    }
}

#[derive(Clone, Default)]
struct Route {
    gain: Option<f32>,
    device: Option<String>,
    azimuth: Option<f32>,
}

/// One open voice output and what it plays.
struct Voice {
    playback: Arc<Mutex<Playback>>,
    _output: Output,
}

fn open_voice(device: Option<&str>, requested: Speakers, spatial: bool) -> std::result::Result<Voice, String> {
    let playback = Arc::new(Mutex::new(Playback::new(Speakers::Stereo, 2, spatial)));
    let source = playback.clone();
    let output = Output::open_live(device, requested.channels(), move |format| {
        let channels = usize::from(format.channels.max(1));
        {
            let mut p = source.lock_or_recover();
            p.layout = effective(requested, format.channels);
            p.channels = channels;
        }
        let mut resampler = (format.rate != SAMPLE_RATE).then(|| LinearFrames::<MAX_CHANNELS>::new(SAMPLE_RATE, format.rate));
        let rate = format.rate.max(1);
        Box::new(move |out: &mut [f32]| {
            let started = Instant::now();
            let mut p = source.lock_or_recover();
            for frame in out.chunks_mut(channels) {
                let mixed = match resampler.as_mut() {
                    Some(r) => r.next(&mut std::iter::from_fn(|| Some(p.next_frame()))).unwrap_or([0.0; MAX_CHANNELS]),
                    None => p.next_frame(),
                };
                for (c, sample) in frame.iter_mut().enumerate() {
                    *sample = mixed.get(c).copied().unwrap_or(0.0);
                }
            }
            // A buffer is `frames / rate` seconds of sound; filling it must not take most of that.
            let budget = Duration::from_secs_f64((out.len() / channels) as f64 / f64::from(rate));
            if started.elapsed() > budget.mul_f64(0.8) {
                p.overruns = p.overruns.saturating_add(1);
            }
        })
    })?;
    Ok(Voice { playback, _output: output })
}

fn to_i16(v: f32) -> i16 {
    (v.clamp(-1.0, 1.0) * 32767.0) as i16
}

/// Opens the microphone, reducing however many channels it has to what `mode` says. Says in `out_channels` whether the frames are one or two.
fn open_microphone(device: Option<&str>, mode: MicChannels, sink: Arc<Mutex<VecDeque<i16>>>, out_channels: Arc<AtomicU8>) -> std::result::Result<Input, String> {
    let at_least = match mode {
        MicChannels::Mix => 0,
        MicChannels::Stereo => 2,
        MicChannels::Only(k) => u16::from(k) + 1,
    };
    Input::open_live(device, at_least, move |format| {
        let channels = usize::from(format.channels.max(1));
        let two = mode == MicChannels::Stereo && channels >= 2;
        out_channels.store(if two { 2 } else { 1 }, Ordering::Relaxed);
        let mut resampler = (format.rate != SAMPLE_RATE).then(|| LinearFrames::<2>::new(format.rate, SAMPLE_RATE));
        let mut frames: Vec<[f32; 2]> = Vec::new();
        Box::new(move |data: &[f32]| {
            frames.clear();
            frames.extend(data.chunks(channels).map(|f| match mode {
                MicChannels::Mix => {
                    let mixed = f.iter().sum::<f32>() / channels as f32;
                    [mixed, mixed]
                }
                MicChannels::Stereo => {
                    let left = f.first().copied().unwrap_or(0.0);
                    [left, f.get(1).copied().unwrap_or(left)]
                }
                MicChannels::Only(k) => {
                    let only = f.get(usize::from(k)).copied().unwrap_or(0.0);
                    [only, only]
                }
            }));
            let mut q = sink.lock_or_recover();
            let mut push = |frame: [f32; 2]| {
                q.push_back(to_i16(frame[0]));
                if two {
                    q.push_back(to_i16(frame[1]));
                }
            };
            match resampler.as_mut() {
                Some(r) => {
                    let mut it = frames.iter().copied();
                    while let Some(frame) = r.next(&mut it) {
                        push(frame);
                    }
                }
                None => frames.iter().for_each(|frame| push(*frame)),
            }
            // Never let an unread microphone buffer grow without bound.
            let keep = SAMPLE_RATE as usize * if two { 2 } else { 1 };
            while q.len() > keep {
                q.pop_front();
            }
        })
    })
}

pub struct CpalAudio {
    capture: Arc<Mutex<VecDeque<i16>>>,
    mic_channels: Arc<AtomicU8>,
    /// The open outputs, by the device asked for (`None`: the system's default).
    voices: HashMap<Option<String>, Voice>,
    /// When each device that would not open may be tried again.
    failed: HashMap<Option<String>, Instant>,
    routes: HashMap<u32, Route>,
    /// Everyone else in the call, in order, for automatic places.
    people: Vec<u32>,
    settings: Audio,
    want_microphone: bool,
    input: Option<Input>,
    notice: Option<String>,
}

impl CpalAudio {
    /// Opens the speakers (the voice output) and, if `want_microphone`, the microphone. A computer with no microphone still listens, and one with no
    /// speakers still talks; with neither there is nothing to do and this says so.
    pub fn open(want_microphone: bool, settings: &Audio) -> Result<Self> {
        let mut this = Self {
            capture: Arc::new(Mutex::new(VecDeque::new())),
            mic_channels: Arc::new(AtomicU8::new(1)),
            voices: HashMap::new(),
            failed: HashMap::new(),
            routes: HashMap::new(),
            people: Vec::new(),
            settings: settings.clone(),
            want_microphone,
            input: None,
            notice: None,
        };
        let key = this.settings.voice.clone();
        let speakers = this.ensure(&key);
        let mut problems = Vec::new();
        if !speakers {
            problems.push("no speakers or headphones could be used, so you cannot hear the call".to_owned());
        }
        if want_microphone && let Err(e) = this.open_input() {
            problems.push(format!("the microphone could not be used, so you cannot be heard ({e})"));
        }
        if !speakers && (!want_microphone || this.input.is_none()) {
            return Err(audio(format!("there is no sound device this call can use: {}", problems.join("; "))));
        }
        this.notice = (!problems.is_empty()).then(|| problems.join("; "));
        Ok(this)
    }

    fn open_input(&mut self) -> std::result::Result<(), String> {
        self.input = None;
        self.capture.lock_or_recover().clear();
        self.input = Some(open_microphone(self.settings.microphone.as_deref(), self.settings.microphone_channels, self.capture.clone(), self.mic_channels.clone())?);
        Ok(())
    }

    /// Whether the output for `key` is open (opening it if it is not, unless it failed a moment ago).
    fn ensure(&mut self, key: &Option<String>) -> bool {
        if self.voices.contains_key(key) {
            return true;
        }
        if self.failed.get(key).is_some_and(|at| at.elapsed() < RETRY_AFTER) {
            return false;
        }
        // The speaker layout chosen is for the voice output; another device a person is sent to is used as it reports itself.
        let requested = if *key == self.settings.voice { self.settings.voice_speakers } else { Speakers::Auto };
        match open_voice(key.as_deref(), requested, self.settings.spatial_voice) {
            Ok(v) => {
                self.failed.remove(key);
                self.voices.insert(key.clone(), v);
                true
            }
            Err(e) => {
                tracing::warn!(device = ?key, error = %e, "an output for the call could not be opened");
                self.failed.insert(key.clone(), Instant::now());
                false
            }
        }
    }

    /// Where `slot` is: chosen, else their place among everyone in the call.
    fn azimuth_of(&self, slot: u32) -> f32 {
        self.routes.get(&slot).and_then(|r| r.azimuth).unwrap_or_else(|| auto_azimuth(self.people.iter().position(|s| *s == slot).unwrap_or(0), self.people.len()))
    }
}

impl AudioBackend for CpalAudio {
    fn capture_frame(&mut self, samples: usize) -> Option<Vec<i16>> {
        let n = samples * usize::from(self.capture_channels());
        let mut q = self.capture.lock_or_recover();
        (q.len() >= n).then(|| q.drain(..n).collect())
    }

    fn capture_channels(&self) -> u8 {
        self.mic_channels.load(Ordering::Relaxed).clamp(1, 2)
    }

    fn play(&mut self, slot: u32, pcm: &[i16]) {
        let route = self.routes.get(&slot).cloned().unwrap_or_default();
        let voice_device = self.settings.voice.clone();
        let wanted = route.device.clone().or_else(|| voice_device.clone());
        let key = if route.device.is_some() && self.ensure(&wanted) { wanted } else { voice_device };
        if !self.ensure(&key) {
            return;
        }
        let azimuth = self.azimuth_of(slot);
        if let Some(voice) = self.voices.get(&key) {
            let mut p = voice.playback.lock_or_recover();
            p.gains.insert(slot, route.gain.unwrap_or(1.0));
            p.place(slot, azimuth);
            p.push(slot, pcm);
        }
    }

    fn flush_playback(&mut self) {
        for voice in self.voices.values() {
            let mut p = voice.playback.lock_or_recover();
            p.queues.clear();
            p.primed.clear();
        }
    }

    fn set_route(&mut self, slot: u32, gain: f32, output: Option<&str>, azimuth: Option<f32>) {
        let device = output.map(str::to_owned);
        let moved = self.routes.get(&slot).is_some_and(|r| r.device != device);
        self.routes.insert(slot, Route { gain: Some(gain), device, azimuth });
        // The volume applies at once, on whichever output has them; a person sent somewhere else stops on the old one.
        for voice in self.voices.values() {
            let mut p = voice.playback.lock_or_recover();
            if moved {
                p.forget(slot);
            }
            if p.gains.contains_key(&slot) {
                p.gains.insert(slot, gain);
            }
        }
    }

    fn set_people(&mut self, slots: &[u32]) {
        let mut slots = slots.to_vec();
        slots.sort_unstable();
        slots.dedup();
        self.people = slots;
    }

    fn configure(&mut self, audio: &Audio) {
        let old = std::mem::replace(&mut self.settings, audio.clone());
        // Another device or layout: the voice output is opened again, as it is next needed (whoever was on it moves with it).
        if old.voice != audio.voice || old.voice_speakers != audio.voice_speakers {
            self.voices.remove(&old.voice);
            self.failed.remove(&old.voice);
            self.failed.remove(&audio.voice);
        }
        if old.spatial_voice != audio.spatial_voice {
            for voice in self.voices.values() {
                voice.playback.lock_or_recover().spatial = audio.spatial_voice;
            }
        }
        if (old.microphone != audio.microphone || old.microphone_channels != audio.microphone_channels) && self.want_microphone {
            self.notice = self.open_input().err().map(|e| format!("the microphone could not be used, so you cannot be heard ({e})"));
        }
    }

    fn behind(&mut self) -> bool {
        let overruns: u32 = self.voices.values().map(|v| std::mem::take(&mut v.playback.lock_or_recover().overruns)).sum();
        overruns >= 3
    }

    fn notice(&self) -> Option<String> {
        self.notice.clone()
    }
}

/// What a [`SyntheticAudio`] was asked to play: `(participant slot, samples)`.
pub type PlayedFrames = Arc<Mutex<Vec<(u32, Vec<i16>)>>>;

/// A fake audio system for tests and machines without devices: produces a tone, records what it is given.
pub struct SyntheticAudio {
    pub tone_hz: Option<f32>,
    phase: usize,
    /// When the next 20 ms frame becomes available, like a real microphone.
    next_at: std::time::Instant,
    pub played: PlayedFrames,
}

impl SyntheticAudio {
    pub fn new(tone_hz: Option<f32>) -> (Self, PlayedFrames) {
        let played = Arc::new(Mutex::new(Vec::new()));
        (Self { tone_hz, phase: 0, next_at: std::time::Instant::now(), played: played.clone() }, played)
    }
}

impl AudioBackend for SyntheticAudio {
    fn capture_frame(&mut self, samples: usize) -> Option<Vec<i16>> {
        let hz = self.tone_hz?;
        if std::time::Instant::now() < self.next_at {
            return None;
        }
        self.next_at += std::time::Duration::from_micros(samples as u64 * 1_000_000 / u64::from(SAMPLE_RATE));
        let frame = (0..samples).map(|i| (((self.phase + i) as f32 * hz * std::f32::consts::TAU / SAMPLE_RATE as f32).sin() * 12000.0) as i16).collect();
        self.phase += samples;
        Some(frame)
    }

    fn play(&mut self, slot: u32, pcm: &[i16]) {
        self.played.lock_or_recover().push((slot, pcm.to_vec()));
    }

    fn flush_playback(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stereo(level: i16, frames: usize) -> Vec<i16> {
        vec![level; frames * 2]
    }

    #[test]
    fn playback_waits_to_fill_then_mixes_and_clips() {
        let mut p = Playback::new(Speakers::Stereo, 2, false);
        p.push(1, &stereo(1000, FRAME_SAMPLES));
        assert_eq!(p.next_frame()[0], 0.0, "not enough buffered yet: silence, not a stutter");
        p.push(1, &stereo(1000, FRAME_SAMPLES * 2));
        p.push(2, &stereo(1000, FRAME_SAMPLES * 3));
        let v = p.next_frame()[0];
        assert!((v - 2000.0 / 32768.0).abs() < 1e-6, "two speakers are summed: {v}");
        let mut loud = Playback::new(Speakers::Stereo, 2, false);
        loud.push(1, &stereo(30000, PRIME_SAMPLES));
        loud.push(2, &stereo(30000, PRIME_SAMPLES));
        assert!(loud.next_frame()[0] <= 1.0, "clipped, not wrapped");
        // A queue that runs dry stops until it refills.
        let mut dry = Playback::new(Speakers::Stereo, 2, false);
        dry.push(1, &stereo(500, PRIME_SAMPLES / 2));
        for _ in 0..PRIME_SAMPLES / 2 + 5 {
            dry.next_frame();
        }
        dry.push(1, &stereo(500, FRAME_SAMPLES));
        assert_eq!(dry.next_frame()[0], 0.0);
    }

    #[test]
    fn the_queue_is_bounded() {
        let mut p = Playback::new(Speakers::Stereo, 2, false);
        for _ in 0..100 {
            p.push(1, &stereo(1, FRAME_SAMPLES));
        }
        assert!(p.queues[&1].len() <= MAX_QUEUE);
    }

    #[test]
    fn a_stereo_voice_keeps_its_sides_and_a_persons_volume_applies() {
        let mut p = Playback::new(Speakers::Stereo, 2, false);
        // Loud left, quiet right, at half volume.
        let pcm: Vec<i16> = (0..PRIME_SAMPLES / 2).flat_map(|_| [8000i16, 2000]).collect();
        p.gains.insert(1, 0.5);
        p.push(1, &pcm);
        let f = p.next_frame();
        assert!((f[0] - 4000.0 / 32768.0).abs() < 1e-6 && (f[1] - 1000.0 / 32768.0).abs() < 1e-6, "{f:?}");
        assert_eq!(f[2], 0.0);
    }

    #[test]
    fn a_placed_voice_comes_from_its_side_on_speakers_and_on_the_right_surround_channel() {
        let mut p = Playback::new(Speakers::Stereo, 2, true);
        p.push(1, &stereo(8000, PRIME_SAMPLES));
        p.place(1, -25.0);
        let f = p.next_frame();
        assert!(f[0] > f[1] * 4.0, "to the left: {f:?}");
        let mut s = Playback::new(Speakers::Surround71, 8, true);
        s.push(1, &stereo(8000, PRIME_SAMPLES));
        s.place(1, 90.0);
        let f = s.next_frame();
        assert!(f[7] > 0.2 && f[0] == 0.0 && f[3] == 0.0, "to the right is the right side speaker: {f:?}");
        let mut h = Playback::new(Speakers::Headphones, 2, true);
        h.push(1, &stereo(8000, PRIME_SAMPLES));
        h.place(1, 90.0);
        let mut loudest = (0.0f32, 0.0f32);
        for _ in 0..200 {
            let f = h.next_frame();
            loudest = (loudest.0.max(f[0].abs()), loudest.1.max(f[1].abs()));
        }
        assert!(loudest.1 > loudest.0, "the right ear is louder: {loudest:?}");
    }

    #[test]
    fn what_a_device_gives_decides_the_layout() {
        assert_eq!(effective(Speakers::Surround51, 6), Speakers::Surround51);
        assert_eq!(effective(Speakers::Surround51, 2), Speakers::Stereo, "asked for 5.1, the device has two");
        assert_eq!(effective(Speakers::Auto, 8), Speakers::Surround71);
        assert_eq!(effective(Speakers::Headphones, 2), Speakers::Headphones);
    }
}

#[cfg(test)]
mod device_tests {
    use super::*;

    /// Needs real audio hardware: `cargo test -p cryptiom-client -- --ignored devices`.
    #[test]
    #[ignore = "needs a microphone and speakers"]
    fn devices_open_and_a_tone_plays() {
        let mut a = CpalAudio::open(true, &Audio::default()).expect("audio devices open");
        let tone: Vec<i16> = (0..FRAME_SAMPLES).flat_map(|i| { let v = ((i as f32 * 440.0 * std::f32::consts::TAU / SAMPLE_RATE as f32).sin() * 6000.0) as i16; [v, v] }).collect();
        for _ in 0..25 {
            a.play(1, &tone);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
        // The microphone has delivered something by now (silence is still samples).
        assert!(a.capture_frame(FRAME_SAMPLES).is_some(), "the microphone delivers frames");
    }
}

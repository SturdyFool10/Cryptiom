//! Where the sound of a video goes: the engine's audio (`sturdy::audio`) takes the decoded samples as a stream. What the device has played is the clock the
//! picture follows, so sound and picture stay together: it is what was pushed, less what the stream still holds.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sturdy::audio as engine;

/// The rate the sound is given to the engine at; the engine converts it to the device's.
const RATE: u32 = 48_000;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The engine's end of a ring: the stream the decoded sound is pushed into, and the voice that plays it.
struct Live {
    audio: Arc<engine::Audio>,
    stream: engine::Stream,
    voice: engine::Voice,
}

/// Decoded sound on its way to the device: interleaved 32-bit float, `channels` to a frame, at `rate`.
pub struct Ring {
    live: Mutex<Option<Live>>,
    /// Frames pushed into the current stream, and the frames played before it was made (a seek makes a new one).
    pushed: AtomicU64,
    base: AtomicU64,
    /// The clock as last read, so it never goes back.
    last: AtomicU64,
    rate: AtomicU32,
    /// Channels in each frame of the queue (2 for stereo, 6 for 5.1, 8 for 7.1): what the sound filter was asked to make.
    channels: AtomicU32,
    paused: AtomicBool,
    volume: AtomicU32,
    muted: AtomicBool,
}

impl Ring {
    pub fn new() -> Self {
        Self { live: Mutex::new(None), pushed: AtomicU64::new(0), base: AtomicU64::new(0), last: AtomicU64::new(0), rate: AtomicU32::new(RATE), channels: AtomicU32::new(2), paused: AtomicBool::new(true), volume: AtomicU32::new(1.0f32.to_bits()), muted: AtomicBool::new(false) }
    }

    /// The stream and voice for the engine `audio`, at the rate and channel count now set.
    fn make(&self, audio: Arc<engine::Audio>) -> Option<Live> {
        let options = engine::StreamOptions {
            channels: self.channels() as u32,
            sample_rate: self.rate(),
            // Said outright: a stream left to the engine's guess is passed channel for channel (a centre channel would go to a rear speaker, or be lost on stereo)
            // instead of being mixed by what each channel is.
            layout: match self.channels() {
                1 => engine::ChannelLayout::Mono,
                2 => engine::ChannelLayout::Stereo,
                4 => engine::ChannelLayout::Quad,
                6 => engine::ChannelLayout::Surround5_1,
                8 => engine::ChannelLayout::Surround7_1,
                _ => engine::ChannelLayout::Discrete,
            },
            buffer_seconds: 4.0,
            prefill_seconds: 0.0,
            max_latency_seconds: 0.0,
            // The picture follows what was played, so the sound is not stretched to follow the device's clock.
            adaptive_rate: false,
        };
        let stream = audio.create_stream(&options).map_err(|e| tracing::warn!(error = %e, "a stream for the sound of a video could not be made")).ok()?;
        let voice = audio.play(&stream, &engine::PlayOptions { volume: self.gain(), ..Default::default() })?;
        audio.set_paused(voice, self.paused.load(Ordering::Relaxed));
        Some(Live { audio, stream, voice })
    }

    /// Plays through `audio` from now on (what was queued before is gone).
    pub fn attach(&self, audio: Arc<engine::Audio>) {
        let mut live = lock(&self.live);
        let at = self.clock(live.as_ref());
        if let Some(old) = live.take() {
            old.audio.stop(old.voice, 0.0);
        }
        self.base.store(at, Ordering::Relaxed);
        self.pushed.store(0, Ordering::Relaxed);
        *live = self.make(audio);
    }

    /// Lets the device go.
    pub fn detach(&self) {
        let mut live = lock(&self.live);
        let at = self.clock(live.as_ref());
        if let Some(old) = live.take() {
            old.audio.stop(old.voice, 0.0);
        }
        self.base.store(at, Ordering::Relaxed);
        self.pushed.store(0, Ordering::Relaxed);
    }

    fn gain(&self) -> f32 {
        if self.muted() { 0.0 } else { self.volume() }
    }

    fn clock(&self, live: Option<&Live>) -> u64 {
        let played = match live {
            Some(l) => {
                let held = (l.stream.stats().buffered_seconds * f64::from(self.rate())).round().max(0.0) as u64;
                self.base.load(Ordering::Relaxed) + self.pushed.load(Ordering::Relaxed).saturating_sub(held)
            }
            None => self.base.load(Ordering::Relaxed),
        };
        self.last.fetch_max(played, Ordering::Relaxed).max(played)
    }

    /// Adds interleaved samples.
    ///
    /// A 7.1 queue is made by FFmpeg in the order of a WAVE file (front pair, centre, bass, *rear* pair, *side* pair); the engine's 7.1 has the sides before the rears (the
    /// order of Dolby and SMPTE), so the two pairs are swapped on the way in. (Quad and 5.1 agree: both have their surrounds in the same place in the list.)
    pub fn push(&self, samples: &[f32]) {
        if let Some(l) = lock(&self.live).as_ref() {
            let frames = if self.channels() == 8 {
                let swapped: Vec<f32> = samples.chunks(8).flat_map(|f| match f {
                    [a, b, c, d, rl, rr, sl, sr] => [*a, *b, *c, *d, *sl, *sr, *rl, *rr],
                    short => {
                        let mut padded = [0.0; 8];
                        padded.iter_mut().zip(short).for_each(|(p, v)| *p = *v);
                        padded
                    }
                }).collect();
                l.stream.push(&swapped)
            } else {
                l.stream.push(samples)
            };
            self.pushed.fetch_add(frames as u64, Ordering::Relaxed);
        }
    }

    /// Throws away everything queued (a seek).
    pub fn clear(&self) {
        let mut live = lock(&self.live);
        let at = self.clock(live.as_ref());
        if let Some(old) = live.take() {
            old.audio.stop(old.voice, 0.0);
            self.base.store(at, Ordering::Relaxed);
            self.pushed.store(0, Ordering::Relaxed);
            *live = self.make(old.audio.clone());
        }
    }

    /// How many seconds of sound are queued.
    pub fn queued_seconds(&self) -> f64 {
        lock(&self.live).as_ref().map_or(0.0, |l| l.stream.stats().buffered_seconds)
    }

    /// Frames the device has taken (never counted while paused or when it ran dry): the clock.
    pub fn consumed(&self) -> u64 {
        self.clock(lock(&self.live).as_ref())
    }

    pub fn rate(&self) -> u32 {
        self.rate.load(Ordering::Relaxed).max(1)
    }

    pub fn channels(&self) -> usize {
        self.channels.load(Ordering::Relaxed).max(1) as usize
    }

    pub fn set_channels(&self, channels: usize) {
        self.channels.store(channels.clamp(1, 8) as u32, Ordering::Relaxed);
    }

    pub fn set_rate(&self, rate: u32) {
        self.rate.store(rate, Ordering::Relaxed);
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Relaxed);
        if let Some(l) = lock(&self.live).as_ref() {
            l.audio.set_paused(l.voice, paused);
        }
    }

    pub fn set_volume(&self, volume: f32) {
        self.volume.store(volume.clamp(0.0, 1.0).to_bits(), Ordering::Relaxed);
        self.apply_gain();
    }

    pub fn volume(&self) -> f32 {
        f32::from_bits(self.volume.load(Ordering::Relaxed))
    }

    pub fn set_muted(&self, muted: bool) {
        self.muted.store(muted, Ordering::Relaxed);
        self.apply_gain();
    }

    pub fn muted(&self) -> bool {
        self.muted.load(Ordering::Relaxed)
    }

    fn apply_gain(&self) {
        if let Some(l) = lock(&self.live).as_ref() {
            l.audio.set_volume(l.voice, self.gain());
        }
    }
}

impl Default for Ring {
    fn default() -> Self {
        Self::new()
    }
}

/// The speakers to open when `channels` were asked for (`None`: what the device has, as the engine reports it; a count that is not a layout is stereo).
fn layout_of(channels: u16) -> (engine::OutputLayout, u16) {
    match channels {
        1 => (engine::OutputLayout::Mono, 1),
        4 => (engine::OutputLayout::Quad, 4),
        6 => (engine::OutputLayout::Surround5_1, 6),
        8 => (engine::OutputLayout::Surround7_1, 8),
        _ => (engine::OutputLayout::Stereo, 2),
    }
}

/// The open audio device. Dropping it closes it.
pub struct Output {
    ring: Arc<Ring>,
    _audio: Arc<engine::Audio>,
    /// The rate the sound must be given at.
    pub rate: u32,
    /// How many channels the device was opened with.
    pub channels: u16,
    /// What the device is called.
    pub name: String,
}

impl Output {
    /// Opens `device` (the system's default when `None`) and starts it (silent until the ring is unpaused). `channels` is the speakers wanted, else the device's own.
    pub fn open(ring: Arc<Ring>, device: Option<&str>, channels: Option<u16>) -> Result<Self, String> {
        let listed = engine::playback_devices();
        let found = listed.iter().find(|d| device.map_or(d.is_default, |name| d.name == name));
        let name = found.map_or_else(|| device.unwrap_or("the default output").to_owned(), |d| d.name.clone());
        let reported = found.map_or(2, |d| u16::try_from(d.max_channels).unwrap_or(2));
        let (layout, channels) = layout_of(channels.unwrap_or(reported));
        let audio = match device {
            Some(device) => engine::Audio::with_device(layout, device),
            None => engine::Audio::new(layout),
        }
        .map_err(|e| e.to_string())?;
        let info = audio.info();
        tracing::info!(device = %name, asked = ?channels, device_reported_channels = reported, output_channels = info.output_channels, backend = %info.backend, silent = info.silent, "the media output's speaker layout");
        let audio = Arc::new(audio);
        ring.set_rate(RATE);
        ring.set_channels(usize::from(channels));
        ring.attach(audio.clone());
        Ok(Self { ring, _audio: audio, rate: RATE, channels, name })
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        self.ring.detach();
    }
}

#[cfg(test)]
mod tests;

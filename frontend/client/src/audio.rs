//! Microphone and speakers.
//!
//! The call works in 48 kHz 16-bit PCM in 20 ms frames: a voice is mono or stereo on the wire (a stereo or dual-channel microphone sends both sides), and
//! everyone arrives as stereo. The sound itself is the engine's (`sturdy::audio`): it opens the devices, converts rates, mixes channel layouts, absorbs clock drift
//! and jitter, and places voices in the room. What is left here is the call's own business: which microphone channels are sent, voice isolation and the soundboard
//! on the way out, and on the way in one engine stream per person with their volume, their place and the output they are sent to.
//!
//! Everyone is heard on the voice output unless this computer has chosen another output for them; each distinct output is its own engine, opened the first time
//! somebody needs it. An output that cannot be opened (a virtual cable that is not there) falls back to the voice output, so nobody goes silent for it. Nothing
//! here fails the call for want of a device except having neither speakers nor a microphone.

use cryptiom_core::MutexExt;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cryptiom_client_model::audio::{Audio, MicChannels, Speakers};
use sturdy::audio as engine;
use sturdy::glam::{Quat, Vec3};

use crate::levels::LevelLog;
use crate::media::SAMPLE_RATE;
use crate::spatial::{auto_azimuth, stereo_offset};
use crate::Result;

/// What the call loop needs from an audio system.
pub trait AudioBackend {
    /// The next `samples` samples (of each channel; 960 is 20 ms) of microphone audio, if a whole frame is ready: [`capture_channels`](Self::capture_channels)
    /// channels, interleaved. The size follows the format being sent, so a word is not held back waiting for more than the format needs.
    ///
    /// The order of the microphone is fixed: the microphone, then voice isolation (when on), then the noise gate (when on). This gives the frame after
    /// isolation and before the gate, which is what level displays show; the call loop applies the gate to it, so only what passes the gate is sent.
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
    /// How loud the microphone is now for the noise gate: the loudest of its channels (or of the one channel in use), and of the soundboard input. `None` when this
    /// system does not measure channels one by one, and the level of the frame is used.
    fn gate_level(&self) -> Option<f32> {
        None
    }
    /// A problem the person should be told about (no microphone found, say) while the call carries on.
    fn notice(&self) -> Option<String> {
        None
    }
}

use cryptiom_constants::frontend::client::audio::RETRY_AFTER;

/// How often the microphone is looked after (the list of devices is asked for, a lost one is replaced, a returned one is taken back).
const MIC_TEND_EVERY: Duration = Duration::from_secs(1);

/// The names of the microphones this computer has, asked for on a thread of its own (listing devices can take a while) and read when it has answered.
struct MicList {
    names: Arc<Mutex<Option<Vec<String>>>>,
    asking: Arc<std::sync::atomic::AtomicBool>,
}

impl MicList {
    fn new() -> Self {
        Self { names: Arc::new(Mutex::new(None)), asking: Arc::new(std::sync::atomic::AtomicBool::new(false)) }
    }

    /// Asks again (unless a question is still out).
    fn ask(&self) {
        use std::sync::atomic::Ordering;
        if self.asking.swap(true, Ordering::AcqRel) {
            return;
        }
        let (names, asking) = (self.names.clone(), self.asking.clone());
        let started = std::thread::Builder::new().name("list microphones".into()).spawn(move || {
            let found: Vec<String> = engine::capture_devices().into_iter().map(|d| d.name).collect();
            // A list with nothing in it is a listing that failed, not a computer with no microphones: it says nothing.
            *names.lock_or_recover() = (!found.is_empty()).then_some(found);
            asking.store(false, Ordering::Release);
        });
        if started.is_err() {
            self.asking.store(false, Ordering::Release);
        }
    }

    fn latest(&self) -> Option<Vec<String>> {
        self.names.lock_or_recover().clone()
    }
}

/// How long a device may take to open before the person is told it is not starting.
const OPENING_TOO_LONG: Duration = Duration::from_secs(5);
/// How much audio the engine holds for one person before playing (the least that rides out packets arriving a little unevenly), and the most it lets build up
/// before dropping the oldest, so a stall never becomes a conversation that runs behind.
const PREFILL: f32 = 0.04;
const MAX_LATENCY: f32 = 0.25;
/// How often the engine's world is advanced (voices are handed to its spatializer then).
const WORLD_TICK: Duration = Duration::from_millis(20);
/// A microphone's unread audio is kept to this much.
const MIC_KEEP_SECONDS: usize = 1;

/// Something opened on a thread of its own.
///
/// Opening a device can take for ever when the device or the sound system is stuck (starting its stream never returns). The call thread must not be where that happens: it
/// would stop hearing and sending, stop taking changes of settings, and stop being able to leave. So the device is made on a thread, and the call looks at how it is getting
/// on. A thread that never returns is left behind (and drops what it was making if it ever does).
struct Opening<T> {
    state: Arc<Mutex<Slot<T>>>,
    since: Instant,
}

enum Slot<T> {
    Opening,
    Ready(Arc<T>),
    Failed(String),
}

impl<T: Send + Sync + 'static> Opening<T> {
    fn start(name: &str, make: impl FnOnce() -> std::result::Result<T, String> + Send + 'static) -> Self {
        let state = Arc::new(Mutex::new(Slot::Opening));
        let shared = state.clone();
        let started = std::thread::Builder::new().name(format!("open {name}")).spawn(move || {
            let made = make();
            *shared.lock_or_recover() = match made {
                Ok(device) => Slot::Ready(Arc::new(device)),
                Err(why) => Slot::Failed(why),
            };
        });
        if let Err(e) = started {
            *state.lock_or_recover() = Slot::Failed(e.to_string());
        }
        Self { state, since: Instant::now() }
    }

    /// Already open (for tests that bring their own engine).
    #[cfg(test)]
    fn open_already(device: T) -> Self {
        Self { state: Arc::new(Mutex::new(Slot::Ready(Arc::new(device)))), since: Instant::now() }
    }

    fn ready(&self) -> Option<Arc<T>> {
        match &*self.state.lock_or_recover() {
            Slot::Ready(device) => Some(device.clone()),
            _ => None,
        }
    }

    fn failure(&self) -> Option<String> {
        match &*self.state.lock_or_recover() {
            Slot::Failed(why) => Some(why.clone()),
            _ => None,
        }
    }

    /// What is wrong with it, in words, if anything: it failed, or it has not opened in a long while.
    fn problem(&self, what: &str) -> Option<String> {
        match &*self.state.lock_or_recover() {
            Slot::Failed(why) => Some(format!("{what} could not be used ({why})")),
            Slot::Opening if self.since.elapsed() > OPENING_TOO_LONG => Some(format!("{what} is not starting: the device or the sound system may be stuck (unplugging the device and plugging it in again, or restarting the sound system, usually clears it)")),
            _ => None,
        }
    }
}

fn output_layout(speakers: Speakers) -> engine::OutputLayout {
    match speakers {
        Speakers::Mono => engine::OutputLayout::Mono,
        Speakers::Auto | Speakers::Stereo | Speakers::Headphones => engine::OutputLayout::Stereo,
        Speakers::Quad => engine::OutputLayout::Quad,
        Speakers::Surround51 => engine::OutputLayout::Surround5_1,
        Speakers::Surround71 => engine::OutputLayout::Surround7_1,
    }
}

/// The speakers to use when `requested` was asked for on `device` (`None`: the default output): a layout that was chosen, else what the device says it has.
///
/// The sound systems of Linux (PulseAudio, PipeWire) answer 31 channels for every device and remix whatever is sent, so a count that is not one of the layouts is
/// not believed: such a device is stereo unless the person chose otherwise.
pub(crate) fn resolve_speakers(requested: Speakers, device: Option<&str>) -> (Speakers, u32) {
    let devices = engine::playback_devices();
    let found = devices.iter().find(|d| device.map_or(d.is_default, |name| d.name == name));
    let reported = found.map_or(0, |d| d.max_channels);
    let layout = match requested {
        Speakers::Auto => u16::try_from(reported).map_or(Speakers::Stereo, Speakers::from_channels),
        chosen => chosen,
    };
    (layout, reported)
}

/// One engine on one output device, with what is heard on it.
struct Speaker {
    engine: engine::Audio,
    layout: Speakers,
    /// The sound system could not be opened at all: the engine runs, but nothing is audible.
    silent: bool,
}

/// Starts opening the output `device` (on a thread of its own, see [`Opening`]).
fn open_speaker(device: Option<&str>, requested: Speakers) -> Opening<Speaker> {
    let device = device.map(str::to_owned);
    Opening::start("speakers", move || {
        let (layout, reported) = resolve_speakers(requested, device.as_deref());
        let opened = match device.as_deref() {
            Some(name) => engine::Audio::with_device(output_layout(layout), name),
            None => engine::Audio::new(output_layout(layout)),
        };
        let engine = opened.map_err(|e| e.to_string())?;
        let info = engine.info();
        tracing::info!(
            asked = ?requested, layout = ?layout, device_reported_channels = reported, output_channels = info.output_channels, backend = %info.backend, rate = info.sample_rate,
            latency_ms = info.output_latency_seconds * 1000.0, silent = info.silent, device = ?device,
            "the voice output's speaker layout"
        );
        engine.set_listener(Vec3::ZERO, Quat::IDENTITY, Vec3::ZERO);
        Ok(Speaker { engine, layout, silent: info.silent })
    })
}

/// One engine stream and the voice playing it: a person is one of these (stereo, heard as it arrived) or two (placed: their left and their right, each from its own
/// place).
struct Part {
    stream: engine::Stream,
    voice: engine::Voice,
    /// -1 for the left side of a placed person, 1 for the right, 0 for a whole stereo stream.
    side: f32,
}

/// One person being heard on an output.
struct Heard {
    parts: Vec<Part>,
    spatial: bool,
    volume: f32,
    azimuth: f32,
    /// How far either side of `azimuth` their left and right are (see `spatial::stereo_offset`).
    offset: f32,
    /// What is handed to the engine for this person, and how its queue is doing.
    meter: LevelLog,
}

/// Where a voice at `azimuth` (degrees seen from above, 0 ahead, 90 to the right) is in the engine's world: one metre from the listener, -Z being forward.
fn position(azimuth: f32) -> Vec3 {
    let a = azimuth.to_radians();
    Vec3::new(a.sin(), 0.0, -a.cos())
}

/// One voice output and the people heard on it.
struct Out {
    // Streams go before the engine, so they are let go first.
    heard: HashMap<u32, Heard>,
    speaker: Opening<Speaker>,
    ticked: Instant,
    /// What the engine mixed for the speakers (its master bus), the loudest and the average of the last second.
    mixed: (Instant, f32, f32, u32),
    name: String,
}

impl Out {
    fn new(speaker: Opening<Speaker>, name: &str) -> Self {
        Self { heard: HashMap::new(), speaker, ticked: Instant::now(), mixed: (Instant::now(), 0.0, 0.0, 0), name: name.to_owned() }
    }

    fn forget(&mut self, slot: u32) {
        if let (Some(heard), Some(speaker)) = (self.heard.remove(&slot), self.speaker.ready()) {
            for part in &heard.parts {
                speaker.engine.stop(part.voice, 0.0);
            }
        }
    }

    fn forget_all(&mut self) {
        let slots: Vec<u32> = self.heard.keys().copied().collect();
        for slot in slots {
            self.forget(slot);
        }
    }

    /// Plays `pcm` (stereo, interleaved) from `slot`, at `gain` and (for a placed voice) `azimuth`.
    fn hear(&mut self, slot: u32, pcm: &[i16], gain: f32, azimuth: f32, offset: f32, spatial: bool) {
        let Some(speaker) = self.speaker.ready() else { return };
        if self.heard.get(&slot).is_some_and(|h| h.spatial != spatial) {
            self.forget(slot);
        }
        if !self.heard.contains_key(&slot) {
            // Heard as it arrived, a person is one stereo stream (left on the left, right on the right). Placed, they are two one-channel streams, their left and their right,
            // each a voice at its own angle on either side of their place.
            let sides: &[f32] = if spatial { &[-1.0, 1.0] } else { &[0.0] };
            let mut parts = Vec::new();
            for side in sides {
                let options = engine::StreamOptions {
                    channels: if spatial { 1 } else { 2 },
                    sample_rate: SAMPLE_RATE,
                    layout: if spatial { engine::ChannelLayout::Mono } else { engine::ChannelLayout::Stereo },
                    buffer_seconds: 1.0,
                    prefill_seconds: PREFILL,
                    max_latency_seconds: MAX_LATENCY,
                    adaptive_rate: true,
                };
                let stream = match speaker.engine.create_stream(&options) {
                    Ok(stream) => stream,
                    Err(e) => {
                        tracing::warn!(error = %e, slot, "a stream for a person could not be made");
                        break;
                    }
                };
                let play = engine::PlayOptions { bus: None, volume: gain, pitch: 1.0, spatial, position: position(azimuth + side * offset), looping: false };
                let Some(voice) = speaker.engine.play(&stream, &play) else {
                    tracing::warn!(slot, "the sound engine has no room for another voice");
                    break;
                };
                parts.push(Part { stream, voice, side: *side });
            }
            if parts.len() != sides.len() {
                for part in &parts {
                    speaker.engine.stop(part.voice, 0.0);
                }
                return;
            }
            self.heard.insert(slot, Heard { parts, spatial, volume: gain, azimuth, offset, meter: LevelLog::new(format!("engine.in[{slot}]")) });
        }
        let Some(heard) = self.heard.get_mut(&slot) else { return };
        if (heard.volume - gain).abs() > 1e-4 {
            for part in &heard.parts {
                speaker.engine.set_volume(part.voice, gain);
            }
            heard.volume = gain;
        }
        if spatial && ((heard.azimuth - azimuth).abs() > 0.01 || (heard.offset - offset).abs() > 0.01) {
            for part in &heard.parts {
                speaker.engine.set_position(part.voice, position(azimuth + part.side * offset), Vec3::ZERO);
            }
            heard.azimuth = azimuth;
            heard.offset = offset;
        }
        let stats = heard.parts.first().map(|p| p.stream.stats()).unwrap_or_default();
        let note = format!("{}, volume {:.2}, buffered {:.0} ms, underruns {}, dropped {}, overflowed {}, rate adjustment {:+.4}%", if spatial { "placed (left and right, each from its own place)" } else { "stereo" }, gain, stats.buffered_seconds * 1000.0, stats.underruns, stats.dropped_frames, stats.overflowed_frames, stats.rate_adjustment * 100.0);
        heard.meter.push_i16(2, pcm, &note);
        if spatial {
            let side = |k: usize| -> Vec<f32> { pcm.chunks(2).map(|f| f.get(k).or(f.first()).map_or(0.0, |s| f32::from(*s) / 32768.0)).collect() };
            for part in &heard.parts {
                part.stream.push(&side(usize::from(part.side > 0.0)));
            }
        } else if let Some(part) = heard.parts.first() {
            part.stream.push_i16(pcm);
        }
    }

    /// Advances the engine's world now and then (it hands the placed voices to the spatializer there).
    fn tick(&mut self) {
        let elapsed = self.ticked.elapsed();
        if elapsed < WORLD_TICK {
            return;
        }
        if let Some(speaker) = self.speaker.ready() {
            speaker.engine.update(elapsed.as_secs_f32(), Vec3::ZERO, Quat::IDENTITY);
            // The engine's own mix, as it leaves for the device (only while somebody is being heard on this output).
            if !self.heard.is_empty() {
                let (peak, rms) = speaker.engine.bus_levels(speaker.engine.master_bus());
                self.mixed = (self.mixed.0, self.mixed.1.max(peak), self.mixed.2 + rms, self.mixed.3 + 1);
                if self.mixed.0.elapsed() >= Duration::from_secs(1) {
                    let info = speaker.engine.info();
                    let average = self.mixed.2 / self.mixed.3.max(1) as f32;
                    let to_db = |v: f32| if v <= 1e-5 { -100.0 } else { 20.0 * v.log10() };
                    tracing::trace!(target: crate::levels::TARGET, "engine.master[{}]: {} speakers, {:?} layout | mix peak {:.1} rms {:.1} | output latency {:.0} ms, {} people", self.name, info.output_channels, speaker.layout, to_db(self.mixed.1), to_db(average), info.output_latency_seconds * 1000.0, self.heard.len());
                    self.mixed = (Instant::now(), 0.0, 0.0, 0);
                }
            }
        }
        self.ticked = Instant::now();
    }
}

fn to_i16(v: f32) -> i16 {
    (v.clamp(-1.0, 1.0) * 32767.0) as i16
}

/// A microphone (or another input) the engine is capturing, and how it is reduced to what is sent.
struct Input {
    capture: Opening<Mutex<engine::Capture>>,
    mode: MicChannels,
    /// How many channels the frames have (1 or 2), once it is open and has been read.
    out_channels: u8,
    /// The level of each channel of the device, as the noise gate reads them.
    levels: Vec<f32>,
    scratch: Vec<f32>,
    logged: bool,
    /// What the device gives (each of its channels), and what is made of it for sending.
    raw_meter: LevelLog,
    reduced_meter: LevelLog,
}

impl Input {
    /// Starts opening `device`, reducing however many channels it has to what `mode` says.
    fn open(name: &str, device: Option<&str>, mode: MicChannels) -> Self {
        // Mixed (and Automatic) and Stereo ask for two channels: a device that has one gives that one. Only(k) asks for as many as it needs to reach channel k. (The sound
        // system does not say how many inputs a device really has: PulseAudio and PipeWire answer 31 for every device, so asking for all of them would open a 31-channel
        // stream of mostly nothing.)
        let wanted: u32 = match mode {
            MicChannels::Auto | MicChannels::Mix | MicChannels::Stereo => 2,
            MicChannels::Only(k) => u32::from(k) + 1,
        };
        let device = device.map(str::to_owned);
        let capture = Opening::start(name, move || {
            let mut last = String::new();
            for channels in [wanted, 1, 0] {
                match engine::Capture::start(device.as_deref(), SAMPLE_RATE, channels) {
                    Ok(capture) => return Ok(Mutex::new(capture)),
                    Err(e) => last = e.to_string(),
                }
            }
            Err(last)
        });
        Self { capture, mode, out_channels: 1, levels: Vec::new(), scratch: Vec::new(), logged: false, raw_meter: LevelLog::new(format!("{name}.capture")), reduced_meter: LevelLog::new(format!("{name}.reduced")) }
    }

    fn is_open(&self) -> bool {
        self.capture.ready().is_some()
    }

    /// The device could not be opened. (Silence is not loss: a microphone with a mute button of its own goes quiet, or stops giving audio, and is still there.)
    fn lost(&self) -> bool {
        self.capture.failure().is_some()
    }

    /// Moves what the device has captured into `sink` (16-bit, one or two channels as the mode says) and measures each channel of it.
    fn pump(&mut self, sink: &mut VecDeque<i16>) {
        let Some(capture) = self.capture.ready() else { return };
        let mut capture = capture.lock_or_recover();
        let channels = (capture.channels() as usize).max(1);
        if !self.logged {
            self.logged = true;
            tracing::info!(device = %capture.device_name(), channels, rate = capture.sample_rate(), mode = ?self.mode, "microphone opened");
        }
        let two = self.mode == MicChannels::Stereo && channels >= 2;
        self.out_channels = if two { 2 } else { 1 };
        self.scratch.resize(channels * (SAMPLE_RATE as usize / 10), 0.0);
        // A tenth of a second at a time, as much as is waiting.
        for _ in 0..8 {
            let frames = capture.read(&mut self.scratch);
            if frames == 0 {
                break;
            }
            let data = self.scratch.get(..frames * channels).unwrap_or(&[]);
            self.raw_meter.push_f32(channels, data, &format!("mode {:?}", self.mode));
            let before = sink.len();
            self.levels.clear();
            self.levels.extend((0..channels).map(|c| (data.iter().skip(c).step_by(channels).map(|s| s * s).sum::<f32>() / frames as f32).sqrt()));
            for f in data.chunks(channels) {
                match self.mode {
                    MicChannels::Auto | MicChannels::Mix => sink.push_back(to_i16(f.iter().sum::<f32>() / channels as f32)),
                    MicChannels::Stereo => {
                        let left = f.first().copied().unwrap_or(0.0);
                        sink.push_back(to_i16(left));
                        if two {
                            sink.push_back(to_i16(f.get(1).copied().unwrap_or(left)));
                        }
                    }
                    MicChannels::Only(k) => sink.push_back(to_i16(f.get(usize::from(k)).copied().unwrap_or(0.0))),
                }
            }
            let made: Vec<i16> = sink.iter().skip(before).copied().collect();
            self.reduced_meter.push_i16(usize::from(self.out_channels), &made, "sent as");
        }
        // Never let an unread microphone buffer grow without bound.
        let keep = SAMPLE_RATE as usize * MIC_KEEP_SECONDS * usize::from(self.out_channels);
        while sink.len() > keep {
            sink.pop_front();
        }
    }

    fn level(&self, only: Option<usize>) -> Option<f32> {
        match only {
            Some(k) => self.levels.get(k).copied(),
            None => self.levels.iter().copied().reduce(f32::max),
        }
    }
}

pub struct EngineAudio {
    isolated_meter: LevelLog,
    capture: VecDeque<i16>,
    /// The soundboard input's samples (mono), mixed into the microphone's frames.
    soundboard: VecDeque<i16>,
    soundboard_input: Option<Input>,
    /// Voice isolation of the main microphone, while it is on (the filters work off this thread, see `isolation`), and the level of the sound it gave back last.
    isolator: Option<cryptiom_isolation::Isolator>,
    clean_level: f32,
    /// The open outputs, by the device asked for (`None`: the system's default).
    voices: HashMap<Option<String>, Out>,
    /// When each device that would not open may be tried again.
    failed: HashMap<Option<String>, Instant>,
    routes: HashMap<u32, Route>,
    /// Everyone else in the call, in order, for automatic places.
    people: Vec<u32>,
    settings: Audio,
    want_microphone: bool,
    input: Option<Input>,
    notice: Option<String>,
    /// The chosen microphone is gone, and the default one is being used until it is back.
    on_default: bool,
    mics: MicList,
    mic_tended: Instant,
}

impl Drop for EngineAudio {
    /// The devices are closed on a thread of their own. Closing the microphone through the sound system (PulseAudio, here) can wait for ever for the sound server to answer, and
    /// the call, and everything that waits for it to end, must not be where that happens: the call is over for the person at once, and what is stuck is left behind (and
    /// let go of if it ever answers).
    fn drop(&mut self) {
        let (isolator, soundboard, input, voices) = (self.isolator.take(), self.soundboard_input.take(), self.input.take(), std::mem::take(&mut self.voices));
        let closing = std::thread::Builder::new().name("close-audio".into()).spawn(move || {
            drop(isolator);
            drop(soundboard);
            drop(input);
            drop(voices);
        });
        if let Err(e) = closing {
            tracing::warn!(error = %e, "the sound devices could not be closed on a thread of their own");
        }
    }
}

#[derive(Clone, Default)]
struct Route {
    gain: Option<f32>,
    device: Option<String>,
    azimuth: Option<f32>,
}

impl EngineAudio {
    /// Opens the speakers (the voice output) and, if `want_microphone`, the microphone. A computer with no microphone still listens, and one with no
    /// speakers still talks; with neither there is nothing to do and this says so.
    pub fn open(want_microphone: bool, settings: &Audio) -> Result<Self> {
        let mut this = Self {
            isolated_meter: LevelLog::new("mic.isolated"),
            capture: VecDeque::new(),
            soundboard: VecDeque::new(),
            soundboard_input: None,
            isolator: None,
            clean_level: 0.0,
            voices: HashMap::new(),
            failed: HashMap::new(),
            routes: HashMap::new(),
            people: Vec::new(),
            settings: settings.clone(),
            want_microphone,
            input: None,
            notice: None,
            on_default: false,
            mics: MicList::new(),
            mic_tended: Instant::now(),
        };
        let key = this.settings.voice.clone();
        // The devices open on threads of their own (see `Opening`): a call starts at once, and one that is stuck is reported by `notice` once it has been given its time.
        this.ensure(&key);
        if want_microphone {
            this.open_input();
        }
        if want_microphone && this.settings.soundboard {
            this.open_soundboard();
        }
        Ok(this)
    }

    /// Starts opening the microphone (the one before it, if any, is let go first).
    fn open_input(&mut self) {
        self.input = None;
        self.capture.clear();
        // While the chosen microphone is gone, the default one stands in.
        let device = if self.on_default { None } else { self.settings.microphone.as_deref() };
        self.input = Some(Input::open("microphone", device, self.settings.mic_mode()));
    }

    /// Once a second: a microphone that went away (not one that is only muted) is replaced by the default one, and the person's own choice is kept an eye on and taken back as soon as it is there again.
    fn tend_microphone(&mut self) {
        if !self.want_microphone || self.mic_tended.elapsed() < MIC_TEND_EVERY {
            return;
        }
        self.mic_tended = Instant::now();
        self.mics.ask();
        let lost = self.input.as_ref().is_some_and(Input::lost);
        let Some(chosen) = self.settings.microphone.clone() else {
            // The default microphone: when it could not be opened, try again (it may be another device now, or the same one plugged back in).
            if lost {
                tracing::info!("the default microphone could not be opened: trying again");
                self.open_input();
            }
            return;
        };
        // Unknown (the list has not come yet, or failed) is not the same as gone.
        let present = self.mics.latest().map(|names| names.contains(&chosen));
        if self.on_default {
            if present == Some(true) {
                tracing::info!(microphone = %chosen, "the chosen microphone is back: using it again");
                self.on_default = false;
                self.notice = None;
                self.open_input();
            } else if lost {
                self.open_input();
            }
        } else if present == Some(false) || lost {
            tracing::warn!(microphone = %chosen, "the chosen microphone is gone: using the default one until it is back");
            self.on_default = true;
            self.notice = Some(format!("The microphone \"{chosen}\" was disconnected; the default one is in use until it is back."));
            self.open_input();
        }
    }

    /// Starts, changes or stops voice isolation to match the settings: it filters the main microphone only, so it needs one.
    fn sync_isolation(&mut self) {
        let cfg = self.settings.isolation.clamped();
        let channels = usize::from(self.capture_channels());
        // Only once the microphone is open: how many channels it has is not known before.
        let wanted = cfg.active() && self.want_microphone && self.input.as_ref().is_some_and(Input::is_open);
        let same = self.isolator.as_ref().is_some_and(|iso| wanted && iso.channels() == channels);
        if same {
            if let Some(iso) = self.isolator.as_ref() {
                iso.configure(cfg);
            }
        } else if wanted {
            self.isolator = Some(cryptiom_isolation::Isolator::start(channels, cfg));
        } else {
            self.isolator = None;
        }
        if !same {
            self.clean_level = 0.0;
        }
    }

    /// Opens the second input, which is read as one channel and mixed into what is sent.
    fn open_soundboard(&mut self) {
        self.soundboard_input = None;
        self.soundboard.clear();
        if self.settings.soundboard {
            self.soundboard_input = Some(Input::open("soundboard input", self.settings.soundboard_device.as_deref(), MicChannels::Mix));
        }
    }

    /// Whether the output for `key` is open (opening it if it is not, unless it failed a moment ago).
    fn ensure(&mut self, key: &Option<String>) -> bool {
        // An output that failed to open is let go, to be tried again after a while.
        if let Some(why) = self.voices.get(key).and_then(|o| o.speaker.failure()) {
            tracing::warn!(device = ?key, error = %why, "an output for the call could not be opened");
            self.voices.remove(key);
            self.failed.insert(key.clone(), Instant::now());
        }
        if self.voices.contains_key(key) {
            return true;
        }
        if self.failed.get(key).is_some_and(|at| at.elapsed() < RETRY_AFTER) {
            return false;
        }
        // The speaker layout chosen is for the voice output; another device a person is sent to is used as it reports itself.
        let requested = if *key == self.settings.voice { self.settings.voice_speakers } else { Speakers::Auto };
        self.failed.remove(key);
        self.voices.insert(key.clone(), Out::new(open_speaker(key.as_deref(), requested), key.as_deref().unwrap_or("default output")));
        true
    }

    /// Where `slot` is: chosen, else their place among everyone in the call.
    fn azimuth_of(&self, slot: u32) -> f32 {
        self.routes.get(&slot).and_then(|r| r.azimuth).unwrap_or_else(|| auto_azimuth(self.people.iter().position(|s| *s == slot).unwrap_or(0), self.people.len()))
    }
}

impl AudioBackend for EngineAudio {
    fn capture_frame(&mut self, samples: usize) -> Option<Vec<i16>> {
        self.tend_microphone();
        for out in self.voices.values_mut() {
            out.tick();
        }
        if let Some(input) = self.input.as_mut() {
            input.pump(&mut self.capture);
        }
        if let Some(board) = self.soundboard_input.as_mut() {
            board.pump(&mut self.soundboard);
        }
        // The microphone opens in the background, so how many channels it has is known only once it is open (and again when it is opened for another choice): the filters
        // are made then, for that many.
        if self.want_microphone && self.settings.isolation.clamped().active() && self.input.as_ref().is_some_and(Input::is_open) && self.isolator.as_ref().is_none_or(|iso| iso.channels() != usize::from(self.capture_channels())) {
            self.sync_isolation();
        }
        let channels = usize::from(self.capture_channels());
        let n = samples * channels;
        let mut frame: Vec<i16> = if let Some(iso) = self.isolator.as_ref() {
            // Everything the microphone has made goes to the filters (which work off this thread), and what they have finished comes back.
            let whole = self.capture.len() - self.capture.len() % channels.max(1);
            if whole > 0 {
                let raw: Vec<i16> = self.capture.drain(..whole).collect();
                iso.feed(&raw);
            }
            let clean = iso.take(n)?;
            // What the noise gate hears is what is sent, so it hears the isolated voice.
            let per = clean.len() / channels.max(1);
            self.clean_level = (0..channels).map(|c| (clean.iter().skip(c).step_by(channels).map(|s| (f32::from(*s) / 32768.0).powi(2)).sum::<f32>() / per.max(1) as f32).sqrt()).fold(0.0, f32::max);
            self.isolated_meter.push_i16(channels, &clean, "after the voice filters");
            clean
        } else if self.capture.len() >= n {
            self.capture.drain(..n).collect()
        } else if self.input.is_none() && self.soundboard_input.is_some() && self.soundboard.len() >= samples {
            // No microphone, only the soundboard: its sound is the frame, as one channel.
            vec![0; n]
        } else {
            return None;
        };
        if self.soundboard_input.is_some() {
            for (i, chunk) in frame.chunks_mut(channels.max(1)).enumerate() {
                let extra = self.soundboard.pop_front().unwrap_or(0);
                if i < samples {
                    for sample in chunk {
                        *sample = sample.saturating_add(extra);
                    }
                }
            }
            // What the soundboard made faster than the call reads it is dropped, so it never runs behind.
            while self.soundboard.len() > samples * 2 {
                self.soundboard.pop_front();
            }
        }
        Some(frame)
    }

    fn capture_channels(&self) -> u8 {
        self.input.as_ref().map_or(1, |i| i.out_channels).clamp(1, 2)
    }

    fn play(&mut self, slot: u32, pcm: &[i16]) {
        let route = self.routes.get(&slot).cloned().unwrap_or_default();
        let voice_device = self.settings.voice.clone();
        let wanted = route.device.clone().or_else(|| voice_device.clone());
        let key = if route.device.is_some() && self.ensure(&wanted) { wanted } else { voice_device };
        if !self.ensure(&key) {
            return;
        }
        let (azimuth, gain, spatial) = (self.azimuth_of(slot), route.gain.unwrap_or(1.0), self.settings.spatial_voice);
        let offset = stereo_offset(self.people.len());
        if let Some(out) = self.voices.get_mut(&key) {
            // Placing a voice around one speaker means nothing.
            let placed = spatial && out.speaker.ready().is_some_and(|s| s.layout != Speakers::Mono);
            out.hear(slot, pcm, gain, azimuth, offset, placed);
        }
    }

    fn flush_playback(&mut self) {
        for out in self.voices.values_mut() {
            out.forget_all();
        }
    }

    fn set_route(&mut self, slot: u32, gain: f32, output: Option<&str>, azimuth: Option<f32>) {
        let device = output.map(str::to_owned);
        let moved = self.routes.get(&slot).is_some_and(|r| r.device != device);
        self.routes.insert(slot, Route { gain: Some(gain), device, azimuth });
        // The volume applies at once, on whichever output has them; a person sent somewhere else stops on the old one.
        for out in self.voices.values_mut() {
            if moved {
                out.forget(slot);
            } else if let (Some(heard), Some(speaker)) = (out.heard.get_mut(&slot), out.speaker.ready()) {
                for part in &heard.parts {
                    speaker.engine.set_volume(part.voice, gain);
                }
                heard.volume = gain;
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
            for out in self.voices.values_mut() {
                out.forget_all();
            }
        }
        if (old.soundboard != audio.soundboard || old.soundboard_device != audio.soundboard_device) && self.want_microphone {
            self.open_soundboard();
        }
        if (old.microphone != audio.microphone || old.mic_mode() != audio.mic_mode()) && self.want_microphone {
            self.notice = None;
            self.on_default = false;
            self.open_input();
        }
        // Isolation follows the settings, and the microphone it is filtering (a changed microphone or channel count makes it again).
        if old.microphone != audio.microphone || old.mic_mode() != audio.mic_mode() {
            self.isolator = None;
        }
        self.sync_isolation();
    }

    fn behind(&mut self) -> bool {
        // The engine's own mixer runs on the device's clock and does not report being late; only the filters can fall behind.
        self.isolator.as_ref().is_some_and(cryptiom_isolation::Isolator::behind)
    }

    fn notice(&self) -> Option<String> {
        // A device that failed or is not starting is said so, as it happens (devices open in the background).
        let mic = self.input.as_ref().and_then(|i| i.capture.problem("the microphone")).map(|p| format!("{p}, so you cannot be heard"));
        let output = self.voices.get(&self.settings.voice);
        let speakers = output.and_then(|o| o.speaker.problem("the speakers")).map(|p| format!("{p}, so you cannot hear the call"));
        let silent = output.and_then(|o| o.speaker.ready()).filter(|s| s.silent).map(|_| "no sound output could be opened, so you cannot hear the call".to_owned());
        let board = self.soundboard_input.as_ref().and_then(|i| i.capture.problem("the soundboard input"));
        self.notice.clone().or(mic).or(speakers).or(silent).or(board).or_else(|| self.isolator.as_ref().and_then(cryptiom_isolation::Isolator::note))
    }

    fn gate_level(&self) -> Option<f32> {
        let only = match self.settings.microphone_channels {
            MicChannels::Only(k) => Some(usize::from(k)),
            _ => None,
        };
        // With voice isolation on, the gate hears the isolated voice (what is sent); otherwise each channel of the microphone as it is.
        let mic = if self.isolator.is_some() { Some(self.clean_level) } else { self.input.as_ref().and_then(|i| i.level(only)) };
        let board = self.soundboard_input.as_ref().and_then(|i| i.level(None));
        match (mic, board) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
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
    /// One for a mono microphone; two for a stereo one, which has the tone on the left and nothing on the right.
    channels: u8,
}

impl SyntheticAudio {
    pub fn new(tone_hz: Option<f32>) -> (Self, PlayedFrames) {
        let played = Arc::new(Mutex::new(Vec::new()));
        (Self { tone_hz, phase: 0, next_at: std::time::Instant::now(), played: played.clone(), channels: 1 }, played)
    }

    /// A stereo microphone: the tone on the left, silence on the right.
    pub fn stereo(tone_hz: f32) -> (Self, PlayedFrames) {
        let (mut this, played) = Self::new(Some(tone_hz));
        this.channels = 2;
        (this, played)
    }
}

impl AudioBackend for SyntheticAudio {
    fn capture_frame(&mut self, samples: usize) -> Option<Vec<i16>> {
        let hz = self.tone_hz?;
        if std::time::Instant::now() < self.next_at {
            return None;
        }
        self.next_at += std::time::Duration::from_micros(samples as u64 * 1_000_000 / u64::from(SAMPLE_RATE));
        let tone = |i: usize| (((self.phase + i) as f32 * hz * std::f32::consts::TAU / SAMPLE_RATE as f32).sin() * 12000.0) as i16;
        let frame = if self.channels >= 2 { (0..samples).flat_map(|i| [tone(i), 0]).collect() } else { (0..samples).map(tone).collect() };
        self.phase += samples;
        Some(frame)
    }

    fn capture_channels(&self) -> u8 {
        self.channels
    }

    fn play(&mut self, slot: u32, pcm: &[i16]) {
        self.played.lock_or_recover().push((slot, pcm.to_vec()));
    }

    fn flush_playback(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speakers_map_to_the_engine_layouts() {
        assert_eq!(output_layout(Speakers::Surround71), engine::OutputLayout::Surround7_1);
        assert_eq!(output_layout(Speakers::Headphones), engine::OutputLayout::Stereo);
        assert_eq!(output_layout(Speakers::Mono), engine::OutputLayout::Mono);
    }

    #[test]
    fn a_voice_to_the_right_is_placed_on_the_right() {
        let p = position(90.0);
        assert!(p.x > 0.99 && p.z.abs() < 1e-4, "{p:?}");
        let ahead = position(0.0);
        assert!(ahead.z < -0.99, "forward is -Z: {ahead:?}");
    }

    /// What each speaker of a headless engine with `layout` (`channels` of them) plays when a person (stereo, `left` and `right` as sent) is heard through `Out::hear`.
    fn heard(layout: engine::OutputLayout, speakers: Speakers, channels: usize, left: i16, right: i16, azimuth: Option<f32>) -> Vec<f32> {
        heard_apart(layout, speakers, channels, left, right, azimuth, 45.0)
    }

    /// [`heard`] with the two sides of a placed voice `offset` degrees either side of its place.
    fn heard_apart(layout: engine::OutputLayout, speakers: Speakers, channels: usize, left: i16, right: i16, azimuth: Option<f32>, offset: f32) -> Vec<f32> {
        let engine = engine::Audio::headless(layout, 48_000, 0).expect("a headless engine");
        let mut out = Out::new(Opening::open_already(Speaker { engine, layout: speakers, silent: false }), "test");
        let pcm: Vec<i16> = (0..4800).flat_map(|i| { let v = ((i as f32) * 0.05).sin(); [(f32::from(left) * v) as i16, (f32::from(right) * v) as i16] }).collect();
        out.hear(1, &pcm, 1.0, azimuth.unwrap_or(0.0), offset, azimuth.is_some());
        let speaker = out.speaker.ready().expect("open");
        let mut mixed = vec![0.0f32; channels * 4800];
        speaker.engine.pull(&mut mixed, 2400);
        speaker.engine.pull(&mut mixed, 2400);
        (0..channels).map(|c| (mixed.iter().take(channels * 2400).skip(c).step_by(channels).map(|v| v * v).sum::<f32>() / 2400.0).sqrt()).collect()
    }

    #[test]
    fn a_stereo_voice_keeps_its_sides_on_every_kind_of_speakers() {
        let (loud, silent) = (|v: f32| v > 0.1, |v: f32| v < 0.005);
        for (layout, speakers, n) in [
            (engine::OutputLayout::Stereo, Speakers::Stereo, 2),
            (engine::OutputLayout::Quad, Speakers::Quad, 4),
            (engine::OutputLayout::Surround5_1, Speakers::Surround51, 6),
            (engine::OutputLayout::Surround7_1, Speakers::Surround71, 8),
        ] {
            let left = heard(layout, speakers, n, 20000, 0, None);
            assert!(loud(left[0]) && left.iter().skip(1).all(|v| silent(*v)), "{speakers:?}: a voice on the left only is heard on the front left only: {left:?}");
            let right = heard(layout, speakers, n, 0, 20000, None);
            assert!(loud(right[1]) && silent(right[0]) && right.iter().skip(2).all(|v| silent(*v)), "{speakers:?}: and on the right only on the front right: {right:?}");
        }
        // Mono speakers: both sides, together.
        let mono = heard(engine::OutputLayout::Mono, Speakers::Mono, 1, 20000, 0, None);
        assert!(loud(mono[0]), "{mono:?}");
    }

    #[test]
    fn a_placed_stereo_voice_keeps_its_left_and_right() {
        // Straight ahead, on stereo speakers and on 7.1: a voice that is louder on the left than on the right is still louder on the left.
        let stereo = heard(engine::OutputLayout::Stereo, Speakers::Stereo, 2, 16000, 4000, Some(0.0));
        assert!(stereo[0] > stereo[1] * 2.0, "left louder than right on stereo: {stereo:?}");
        let flipped = heard(engine::OutputLayout::Stereo, Speakers::Stereo, 2, 4000, 16000, Some(0.0));
        assert!(flipped[1] > flipped[0] * 2.0, "and the other way round: {flipped:?}");
        let surround = heard(engine::OutputLayout::Surround7_1, Speakers::Surround71, 8, 16000, 4000, Some(0.0));
        assert!(surround[0] > surround[1], "left louder than right on 7.1: {surround:?}");
        // The same on both sides (a mono microphone) is heard from the middle.
        let mono = heard(engine::OutputLayout::Stereo, Speakers::Stereo, 2, 12000, 12000, Some(0.0));
        assert!((mono[0] - mono[1]).abs() < mono[0] * 0.1, "a mono voice is centred: {mono:?}");
    }

    #[test]
    fn a_placed_stereo_voice_plays_its_sides_from_either_side_of_its_slice() {
        // Alone, a person has a 15 degree slice: their left is 3.75 degrees to the left of its middle and their right 3.75 to the right, so a voice that is only on the left is
        // heard a little left of the middle and one that is only on the right a little right of it.
        let left_only = heard_apart(engine::OutputLayout::Stereo, Speakers::Stereo, 2, 16000, 0, Some(0.0), 3.75);
        assert!(left_only[0] > left_only[1], "left only is the left of the two: {left_only:?}");
        let left_only = heard(engine::OutputLayout::Surround7_1, Speakers::Surround71, 8, 16000, 0, Some(0.0));
        assert!(left_only[0] > 0.05 && left_only[1] < 0.005, "left only: front left, not front right: {left_only:?}");
        let right_only = heard(engine::OutputLayout::Surround7_1, Speakers::Surround71, 8, 0, 16000, Some(0.0));
        assert!(right_only[1] > 0.05 && right_only[0] < 0.005, "right only: front right, not front left: {right_only:?}");
    }

    #[test]
    fn a_placed_voice_comes_from_its_side() {
        let stereo = heard(engine::OutputLayout::Stereo, Speakers::Stereo, 2, 12000, 12000, Some(80.0));
        assert!(stereo[1] > stereo[0] * 4.0, "to the right on stereo: {stereo:?}");
        let left = heard(engine::OutputLayout::Stereo, Speakers::Stereo, 2, 12000, 12000, Some(-80.0));
        assert!(left[0] > left[1] * 4.0, "to the left on stereo: {left:?}");
        let surround = heard_apart(engine::OutputLayout::Surround7_1, Speakers::Surround71, 8, 12000, 12000, Some(90.0), 0.0);
        let loudest = surround.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1)).map(|(c, _)| c);
        // (The engine's 7.1 has its side pair at 4 and 5; it maps each device's own order itself.)
        assert_eq!(loudest, Some(5), "to the right on 7.1 is the right side speaker: {surround:?}");
    }
}

#[cfg(test)]
mod device_tests {
    use super::*;
    use crate::media::FRAME_SAMPLES;

    /// Needs real audio hardware: `cargo test -p cryptiom-client -- --ignored devices`.
    #[test]
    #[ignore = "needs a microphone and speakers"]
    fn devices_open_and_a_tone_plays() {
        let mut a = EngineAudio::open(true, &Audio::default()).expect("audio devices open");
        let tone: Vec<i16> = (0..FRAME_SAMPLES).flat_map(|i| { let v = ((i as f32 * 440.0 * std::f32::consts::TAU / SAMPLE_RATE as f32).sin() * 6000.0) as i16; [v, v] }).collect();
        for _ in 0..25 {
            a.play(1, &tone);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
        // The microphone has delivered something by now (silence is still samples).
        assert!(a.capture_frame(FRAME_SAMPLES).is_some(), "the microphone delivers frames");
    }

    /// Closing a microphone straight on the thread that does it takes no time, though it has been read from and was opened on another thread. (The sound system used to
    /// wait for ever here, and the engine now stops the device first.) Needs a microphone; run with `--ignored`.
    #[test]
    #[ignore = "needs a microphone"]
    fn a_microphone_closes_at_once_on_the_thread_that_drops_it() {
        let opened = std::thread::spawn(|| engine::Capture::start(None, SAMPLE_RATE, 2).map_err(|e| e.to_string())).join().unwrap();
        let Ok(mut capture) = opened else { return };
        let mut scratch = vec![0.0f32; 2 * SAMPLE_RATE as usize / 10];
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(3) {
            capture.read(&mut scratch);
            std::thread::sleep(Duration::from_millis(20));
        }
        let at = Instant::now();
        drop(capture);
        eprintln!("microphone closed in {:?}", at.elapsed());
        assert!(at.elapsed() < Duration::from_millis(1500), "closing the microphone took {:?}", at.elapsed());
    }
}

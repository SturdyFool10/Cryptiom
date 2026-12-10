//! Native video playback, with FFmpeg.
//!
//! A [`Player`] plays a video that is in memory (an attachment, or a file a web page names): picture and sound, whatever codecs FFmpeg reads. The program
//! brings its own FFmpeg: it is built from source and linked in (the `build` feature of `ffmpeg-next`), so playback does not depend on which FFmpeg, if any,
//! the operating system has, nor on what that one was built with.
//!
//! One worker thread reads and decodes. Decoded pictures wait in a short queue; decoded sound goes to the audio device (`audio`), and what the device has
//! played is the clock the pictures follow ([`Clock`]). A video with no sound follows the wall clock instead. The interface calls [`Player::poll_frame`]
//! every frame to get the picture that is due.

mod audio;
mod decode;
mod hw;
pub mod stream;

pub use stream::{AudioOption, MediaRead, Opener, Rendition, StreamSource, SubtitleOption};

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use audio::Ring;

pub use cryptiom_constants::frontend::video::SPEEDS;

/// How big the picture is made, at most: lower is lighter on a slow computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quality {
    /// As big as the video is, up to 1080p.
    Auto,
    P1080,
    P720,
    P480,
    P360,
    P240,
}

impl Quality {
    pub const ALL: [Quality; 6] = [Quality::Auto, Quality::P1080, Quality::P720, Quality::P480, Quality::P360, Quality::P240];

    pub fn label(self) -> &'static str {
        match self {
            Quality::Auto => "Auto",
            Quality::P1080 => "1080p",
            Quality::P720 => "720p",
            Quality::P480 => "480p",
            Quality::P360 => "360p",
            Quality::P240 => "240p",
        }
    }

    /// The tallest picture, in pixels.
    pub fn max_height(self) -> u32 {
        match self {
            Quality::Auto | Quality::P1080 => 1080,
            Quality::P720 => 720,
            Quality::P480 => 480,
            Quality::P360 => 360,
            Quality::P240 => 240,
        }
    }
}

/// An audio or subtitle track of the file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Track {
    /// The stream's number in the file (what is passed to `select_audio` and `select_subtitle`).
    pub index: usize,
    /// A name for the person: its title, else its language, else "Track n".
    pub label: String,
    pub codec: String,
    /// Whether this player can show it (text subtitles can; picture subtitles, like those of a DVD, cannot).
    pub supported: bool,
}

/// One line of captions and when it shows.
#[derive(Clone, Debug, PartialEq)]
pub struct Cue {
    pub start: f64,
    pub end: f64,
    pub text: String,
}

/// What a sound file says about itself (empty where it says nothing).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tags {
    pub title: String,
    pub artist: String,
    pub album: String,
    /// The year, as written (the first four characters of the date).
    pub year: String,
    /// The track number, as written (`3` or `3/12`).
    pub track: String,
}

/// What a video is, once it has been opened.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Info {
    pub audio_tracks: Vec<Track>,
    pub subtitle_tracks: Vec<Track>,
    /// What decodes the picture: `software`, or `graphics card (Vulkan)`.
    pub decoder: String,
    pub width: u32,
    pub height: u32,
    /// Seconds; 0 when the file does not say.
    pub duration: f64,
    pub has_audio: bool,
    pub video_codec: String,
    pub audio_codec: String,
    pub fps: f64,
    /// What the file says about itself (a song's title and artist).
    pub tags: Tags,
    /// The file carries a picture to show with its sound (a song's cover): see [`Player::cover`].
    pub cover: bool,
    /// For a video from the network: the sizes of the picture it offers (tallest first), as the person reads them. Empty for a file.
    pub renditions: Vec<String>,
}

/// One picture, ready to draw.
#[derive(Clone, Debug, PartialEq)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    /// Tightly packed RGBA, `width * height * 4` bytes.
    pub rgba: Vec<u8>,
    /// When it is due, in seconds from the start.
    pub pts: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Being opened.
    Opening,
    Playing,
    Paused,
    /// Played to its end.
    Ended,
    /// Could not be opened or played; see [`Player::error`].
    Failed,
}

impl State {
    fn code(self) -> u8 {
        match self {
            State::Opening => 0,
            State::Playing => 1,
            State::Paused => 2,
            State::Ended => 3,
            State::Failed => 4,
        }
    }

    fn from_code(code: u8) -> Self {
        match code {
            1 => State::Playing,
            2 => State::Paused,
            3 => State::Ended,
            4 => State::Failed,
            _ => State::Opening,
        }
    }
}

/// What the worker is told to do.
pub(crate) enum Command {
    /// Jump to this many seconds.
    Seek(f64),
    /// Play at this speed (the sound keeps its pitch); the worker picks up again from where it is.
    Speed(f64),
    /// Play the sound of this stream of the file.
    SelectAudio(usize),
    /// Play this rendition of a video from the network, from where it is.
    Rendition(usize),
    /// Play on this sound device (`None` is the system's default).
    Output(Option<String>, Option<u16>),
    Stop,
}

/// Where the video is, in media seconds. Driven by the sound the device has played, or by the wall clock when there is none or while it is not playing.
#[derive(Clone, Debug)]
pub(crate) struct Clock {
    base_media: f64,
    base_consumed: u64,
    base_instant: Instant,
    speed: f64,
    running: bool,
    audio_driven: bool,
}

impl Clock {
    pub(crate) fn new(now: Instant) -> Self {
        Self { base_media: 0.0, base_consumed: 0, base_instant: now, speed: 1.0, running: false, audio_driven: false }
    }

    /// The position now, given how many sound frames the device has played, at what rate, and the time.
    pub(crate) fn position(&self, consumed: u64, rate: u32, now: Instant) -> f64 {
        if !self.running {
            self.base_media
        } else if self.audio_driven {
            self.base_media + consumed.saturating_sub(self.base_consumed) as f64 / f64::from(rate.max(1)) * self.speed
        } else {
            self.base_media + now.saturating_duration_since(self.base_instant).as_secs_f64() * self.speed
        }
    }

    /// Starts counting again from `media` (the position now when none is given).
    pub(crate) fn rebase(&mut self, consumed: u64, rate: u32, now: Instant, media: Option<f64>) {
        let here = self.position(consumed, rate, now);
        self.base_media = media.unwrap_or(here).max(0.0);
        self.base_consumed = consumed;
        self.base_instant = now;
    }

    pub(crate) fn set_running(&mut self, consumed: u64, rate: u32, now: Instant, running: bool) {
        self.rebase(consumed, rate, now, None);
        self.running = running;
    }

    pub(crate) fn set_speed(&mut self, consumed: u64, rate: u32, now: Instant, speed: f64) {
        self.rebase(consumed, rate, now, None);
        self.speed = speed.clamp(0.25, 4.0);
    }

    pub(crate) fn set_audio_driven(&mut self, driven: bool) {
        self.audio_driven = driven;
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the player and its worker share.
pub(crate) struct Shared {
    pub info: Mutex<Option<Info>>,
    pub error: Mutex<Option<String>>,
    pub clock: Mutex<Clock>,
    pub frames: Mutex<VecDeque<Frame>>,
    pub ring: Arc<Ring>,
    state: AtomicU8,
    pub quality_code: AtomicU8,
    pub looping: AtomicBool,
    /// The worker has read the whole file and decoded all of it.
    pub eof: AtomicBool,
    /// Counts seeks, so a picture is shown at once after one even when it is a little ahead of the clock.
    pub seek_serial: AtomicU64,
    shown_serial: AtomicU64,
    /// Whether the person wants it playing (the state shows it once the file is open).
    wants_play: AtomicBool,
    pub speed: AtomicU32,
    /// The worker is waiting for data the picture or sound needs.
    pub buffering: AtomicBool,
    /// The tallest picture to make, in pixels.
    pub max_height: AtomicU32,
    /// The audio stream being played.
    pub audio_stream: AtomicUsize,
    /// The subtitle stream chosen, if one is; its lines (read from the whole file by a helper thread, so they are there at once), and how that is going.
    pub subtitle_stream: Mutex<Option<usize>>,
    pub cues: Mutex<Vec<Cue>>,
    pub cues_loading: AtomicBool,
    /// The whole file, shared with the thread that reads the subtitles.
    pub data: Mutex<Option<Arc<[u8]>>>,
    /// The sound device chosen (`None` is the system's default), and what the one in use is called (empty when there is none).
    pub output: Mutex<Option<String>>,
    /// How many channels to ask the device for (`None`: as many as it reports).
    pub channels_wanted: Mutex<Option<u16>>,
    pub output_name: Mutex<String>,
    /// The picture on a sound file.
    pub cover: Mutex<Option<Frame>>,
    /// A network source waits for data (set by its readers).
    pub net_stalled: Arc<AtomicBool>,
    /// The rendition being played, for a video from the network.
    pub rendition: AtomicUsize,
    /// The network source being played: its caption tracks are read through it.
    pub source: Mutex<Option<StreamSource>>,
}

impl Shared {
    fn new() -> Self {
        Self {
            info: Mutex::new(None),
            error: Mutex::new(None),
            clock: Mutex::new(Clock::new(Instant::now())),
            frames: Mutex::new(VecDeque::new()),
            ring: Arc::new(Ring::new()),
            state: AtomicU8::new(State::Opening.code()),
            quality_code: AtomicU8::new(0),
            looping: AtomicBool::new(false),
            eof: AtomicBool::new(false),
            seek_serial: AtomicU64::new(0),
            shown_serial: AtomicU64::new(0),
            wants_play: AtomicBool::new(true),
            speed: AtomicU32::new(1.0f32.to_bits()),
            buffering: AtomicBool::new(false),
            max_height: AtomicU32::new(Quality::Auto.max_height()),
            audio_stream: AtomicUsize::new(usize::MAX),
            subtitle_stream: Mutex::new(None),
            cues: Mutex::new(Vec::new()),
            cues_loading: AtomicBool::new(false),
            data: Mutex::new(None),
            output: Mutex::new(None),
            channels_wanted: Mutex::new(None),
            output_name: Mutex::new(String::new()),
            cover: Mutex::new(None),
            net_stalled: Arc::new(AtomicBool::new(false)),
            rendition: AtomicUsize::new(0),
            source: Mutex::new(None),
        }
    }

    pub(crate) fn position(&self) -> f64 {
        lock(&self.clock).position(self.ring.consumed(), self.ring.rate(), Instant::now())
    }

    pub(crate) fn set_state(&self, state: State) {
        self.state.store(state.code(), Ordering::Relaxed);
    }

    pub(crate) fn fail(&self, why: String) {
        tracing::warn!(error = %why, "video could not be played");
        *lock(&self.error) = Some(why);
        self.set_state(State::Failed);
    }
}

/// A video being played. Dropping it stops it and frees what it holds.
pub struct Player {
    shared: Arc<Shared>,
    commands: Sender<Command>,
}

impl Player {
    /// Starts playing `bytes` (a whole video or sound file) on the sound device `output` (`None` is the system's default) with `channels` channels (`None`: as many as it reports; 6 and 8 give 5.1 and 7.1, and the sound is made for that layout). It never fails here: a file that
    /// cannot be read shows as [`State::Failed`] with the reason, and a computer with no sound plays the picture without it.
    pub fn open(bytes: Vec<u8>, output: Option<String>, channels: Option<u16>) -> Self {
        Self::start(decode::Origin::Bytes(bytes), output, channels)
    }

    /// Starts playing a video from the network as it arrives (see [`StreamSource`]), with the same care as [`Player::open`].
    pub fn open_stream(source: StreamSource, output: Option<String>, channels: Option<u16>) -> Self {
        Self::start(decode::Origin::Stream(source), output, channels)
    }

    fn start(origin: decode::Origin, output: Option<String>, channels: Option<u16>) -> Self {
        let shared = Arc::new(Shared::new());
        *lock(&shared.output) = output;
        *lock(&shared.channels_wanted) = channels;
        if let decode::Origin::Stream(source) = &origin {
            shared.rendition.store(source.start_rendition, Ordering::Relaxed);
            *lock(&shared.source) = Some(source.clone());
        }
        let (commands, receiver) = channel();
        let worker = shared.clone();
        // The file (up to 128 MiB) is moved to the worker, which makes the shared copy: copying it is not the window thread's job.
        std::thread::Builder::new()
            .name("video".into())
            .spawn(move || {
                let origin = match origin {
                    decode::Origin::Bytes(bytes) => {
                        let bytes: Arc<[u8]> = Arc::from(bytes);
                        *lock(&worker.data) = Some(bytes.clone());
                        decode::Origin::Memory(bytes)
                    }
                    other => other,
                };
                decode::run(&worker, &receiver, origin);
            })
            .map_err(|e| shared.fail(format!("could not start the video worker: {e}")))
            .ok();
        Self { shared, commands }
    }

    /// Moves the sound to another device (`None` is the system's default), asking it for `channels` channels (6 for 5.1, 8 for 7.1; `None` for as many as it
    /// reports); it carries on from where it is.
    pub fn set_output(&self, device: Option<String>, channels: Option<u16>) {
        let _ = self.commands.send(Command::Output(device, channels));
    }

    /// What the sound device in use is called; empty when there is none (no sound system, or the video has no sound).
    pub fn output_name(&self) -> String {
        lock(&self.shared.output_name).clone()
    }

    /// The picture on a sound file (a song's cover), if it has one.
    pub fn cover(&self) -> Option<Frame> {
        lock(&self.shared.cover).clone()
    }

    pub fn info(&self) -> Option<Info> {
        lock(&self.shared.info).clone()
    }

    pub fn error(&self) -> Option<String> {
        lock(&self.shared.error).clone()
    }

    pub fn state(&self) -> State {
        let state = State::from_code(self.shared.state.load(Ordering::Relaxed));
        match state {
            State::Opening | State::Failed => state,
            _ if self.has_ended() => State::Ended,
            _ if self.shared.wants_play.load(Ordering::Relaxed) => State::Playing,
            _ => State::Paused,
        }
    }

    /// Whether it has played to the end: the worker has decoded everything, no picture is waiting, and the clock has reached the end.
    fn has_ended(&self) -> bool {
        let duration = self.duration();
        self.shared.eof.load(Ordering::Relaxed) && lock(&self.shared.frames).is_empty() && (duration <= 0.0 || self.position() >= duration - 0.05)
    }

    /// Seconds from the start.
    pub fn position(&self) -> f64 {
        let position = self.shared.position();
        let duration = self.duration();
        if duration > 0.0 { position.min(duration) } else { position }
    }

    /// Seconds in all; 0 when the file does not say.
    pub fn duration(&self) -> f64 {
        lock(&self.shared.info).as_ref().map_or(0.0, |i| i.duration)
    }

    pub fn is_buffering(&self) -> bool {
        (self.shared.buffering.load(Ordering::Relaxed) || self.shared.net_stalled.load(Ordering::Relaxed)) && self.shared.wants_play.load(Ordering::Relaxed)
    }

    pub fn play(&self) {
        // From the end, play goes back to the start.
        if self.state() == State::Ended {
            self.seek(0.0);
        }
        self.shared.wants_play.store(true, Ordering::Relaxed);
        self.apply_running();
    }

    pub fn pause(&self) {
        self.shared.wants_play.store(false, Ordering::Relaxed);
        self.apply_running();
    }

    pub fn toggle(&self) {
        if self.shared.wants_play.load(Ordering::Relaxed) && self.state() != State::Ended { self.pause() } else { self.play() }
    }

    fn apply_running(&self) {
        let running = self.shared.wants_play.load(Ordering::Relaxed);
        lock(&self.shared.clock).set_running(self.shared.ring.consumed(), self.shared.ring.rate(), Instant::now(), running);
        self.shared.ring.set_paused(!running);
    }

    /// Jumps to `seconds` (kept within the video).
    pub fn seek(&self, seconds: f64) {
        let duration = self.duration();
        let target = if duration > 0.0 { seconds.clamp(0.0, duration) } else { seconds.max(0.0) };
        self.shared.seek_serial.fetch_add(1, Ordering::Relaxed);
        self.shared.eof.store(false, Ordering::Relaxed);
        lock(&self.shared.frames).clear();
        self.shared.ring.clear();
        lock(&self.shared.clock).rebase(self.shared.ring.consumed(), self.shared.ring.rate(), Instant::now(), Some(target));
        let _ = self.commands.send(Command::Seek(target));
    }

    /// Jumps `seconds` forward (or back, when negative).
    pub fn seek_by(&self, seconds: f64) {
        self.seek(self.position() + seconds);
    }

    pub fn set_volume(&self, volume: f32) {
        self.shared.ring.set_volume(volume);
    }

    pub fn volume(&self) -> f32 {
        self.shared.ring.volume()
    }

    pub fn set_muted(&self, muted: bool) {
        self.shared.ring.set_muted(muted);
    }

    pub fn muted(&self) -> bool {
        self.shared.ring.muted()
    }

    pub fn set_looping(&self, looping: bool) {
        self.shared.looping.store(looping, Ordering::Relaxed);
    }

    pub fn looping(&self) -> bool {
        self.shared.looping.load(Ordering::Relaxed)
    }

    /// Plays at `speed` (0.25 to 2 and a little beyond); the sound keeps its pitch.
    pub fn set_speed(&self, speed: f32) {
        let speed = speed.clamp(0.25, 4.0);
        self.shared.speed.store(speed.to_bits(), Ordering::Relaxed);
        lock(&self.shared.clock).set_speed(self.shared.ring.consumed(), self.shared.ring.rate(), Instant::now(), f64::from(speed));
        // What is already queued was made for the old speed: start over from here.
        self.shared.seek_serial.fetch_add(1, Ordering::Relaxed);
        lock(&self.shared.frames).clear();
        self.shared.ring.clear();
        let _ = self.commands.send(Command::Speed(f64::from(speed)));
    }

    pub fn speed(&self) -> f32 {
        f32::from_bits(self.shared.speed.load(Ordering::Relaxed))
    }

    /// Makes the picture no taller than `quality` says (lighter on a slow computer); takes effect from the next picture.
    pub fn set_quality(&self, quality: Quality) {
        self.shared.max_height.store(quality.max_height(), Ordering::Relaxed);
        self.shared.quality_code.store(Quality::ALL.iter().position(|q| *q == quality).unwrap_or(0) as u8, Ordering::Relaxed);
    }

    pub fn quality(&self) -> Quality {
        Quality::ALL.get(usize::from(self.shared.quality_code.load(Ordering::Relaxed))).copied().unwrap_or(Quality::Auto)
    }

    /// Plays the sound of another audio track of the file (`index` is a [`Track::index`]).
    pub fn select_audio(&self, index: usize) {
        if self.shared.audio_stream.load(Ordering::Relaxed) == index {
            return;
        }
        // What is queued is of the old track: start over from here.
        self.shared.seek_serial.fetch_add(1, Ordering::Relaxed);
        lock(&self.shared.frames).clear();
        self.shared.ring.clear();
        let _ = self.commands.send(Command::SelectAudio(index));
    }

    pub fn audio_track(&self) -> usize {
        self.shared.audio_stream.load(Ordering::Relaxed)
    }

    /// Shows the captions of a subtitle track (`index` is a [`Track::index`]), or none. The lines are read from the file in the background.
    pub fn select_subtitle(&self, index: Option<usize>) {
        *lock(&self.shared.subtitle_stream) = index;
        lock(&self.shared.cues).clear();
        let Some(index) = index else { return };
        // A track of a network source is read through its own loader; one of a file, from the file.
        let loader = lock(&self.shared.source).as_ref().and_then(|s| s.subtitles.get(index).map(|t| t.load.clone()));
        let data = lock(&self.shared.data).clone();
        if loader.is_none() && data.is_none() {
            return;
        }
        let shared = self.shared.clone();
        shared.cues_loading.store(true, Ordering::Relaxed);
        std::thread::Builder::new()
            .name("video captions".into())
            .spawn(move || {
                let cues = match (loader, data) {
                    (Some(load), _) => load(),
                    (None, Some(data)) => decode::load_cues(data, index),
                    (None, None) => Err("no captions to read".to_owned()),
                };
                // Only if it is still the track that is wanted.
                if *lock(&shared.subtitle_stream) == Some(index) {
                    match cues {
                        Ok(cues) => *lock(&shared.cues) = cues,
                        Err(e) => tracing::warn!(error = %e, "the captions could not be read"),
                    }
                }
                shared.cues_loading.store(false, Ordering::Relaxed);
            })
            .map_err(|e| tracing::warn!(error = %e, "the captions thread could not start"))
            .ok();
    }

    /// Plays another rendition of a video from the network (`index` into [`Info::renditions`]) from where it is.
    pub fn select_rendition(&self, index: usize) {
        if self.shared.rendition.load(Ordering::Relaxed) == index {
            return;
        }
        self.shared.rendition.store(index, Ordering::Relaxed);
        self.shared.seek_serial.fetch_add(1, Ordering::Relaxed);
        lock(&self.shared.frames).clear();
        self.shared.ring.clear();
        let _ = self.commands.send(Command::Rendition(index));
    }

    /// The rendition being played (an index into [`Info::renditions`]).
    pub fn rendition(&self) -> usize {
        self.shared.rendition.load(Ordering::Relaxed)
    }

    pub fn subtitle_track(&self) -> Option<usize> {
        *lock(&self.shared.subtitle_stream)
    }

    pub fn captions_loading(&self) -> bool {
        self.shared.cues_loading.load(Ordering::Relaxed)
    }

    /// The caption to show now, if the chosen track has one at this time.
    pub fn caption(&self) -> Option<String> {
        let now = self.position();
        let cues = lock(&self.shared.cues);
        let end = cues.partition_point(|c| c.start <= now);
        // Lines may overlap; the newest one that has not ended.
        cues.get(..end)?.iter().rev().take(8).find(|c| c.end > now).map(|c| c.text.clone())
    }

    /// The picture that is due now, if it is a new one since the last call. Call it every frame.
    pub fn poll_frame(&self) -> Option<Frame> {
        let now = self.shared.position();
        let serial = self.shared.seek_serial.load(Ordering::Relaxed);
        let first_after_seek = self.shared.shown_serial.load(Ordering::Relaxed) != serial;
        let mut frames = lock(&self.shared.frames);
        let mut due: Option<Frame> = None;
        // The newest picture whose time has come; the ones before it are late and dropped. After a seek (or while paused) the first picture is shown
        // even if it is a little ahead, so the screen shows where the video went.
        while let Some(next) = frames.front() {
            if next.pts <= now + 0.001 || (first_after_seek && due.is_none()) {
                due = frames.pop_front();
            } else {
                break;
            }
        }
        drop(frames);
        if due.is_some() {
            self.shared.shown_serial.store(serial, Ordering::Relaxed);
        }
        due
    }
}

impl Drop for Player {
    fn drop(&mut self) {
        // The worker stops at its next look (it also stops when this channel closes), and the sound with it.
        self.shared.ring.set_paused(true);
        let _ = self.commands.send(Command::Stop);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn clock() -> (Clock, Instant) {
        let now = Instant::now();
        (Clock::new(now), now)
    }

    #[test]
    fn a_clock_that_is_not_running_stands_still() {
        let (c, now) = clock();
        assert_eq!(c.position(1000, 48_000, now + Duration::from_secs(5)), 0.0);
    }

    #[test]
    fn without_sound_the_wall_clock_runs_it_at_the_speed() {
        let (mut c, now) = clock();
        c.set_running(0, 48_000, now, true);
        assert!((c.position(0, 48_000, now + Duration::from_secs(2)) - 2.0).abs() < 1e-9);
        c.set_speed(0, 48_000, now + Duration::from_secs(2), 2.0);
        assert!((c.position(0, 48_000, now + Duration::from_secs(3)) - 4.0).abs() < 1e-9, "one more second at double speed");
    }

    #[test]
    fn with_sound_what_the_device_has_played_is_the_time() {
        let (mut c, now) = clock();
        c.set_audio_driven(true);
        c.set_running(0, 48_000, now, true);
        // Wall time means nothing; 96 000 frames at 48 kHz is two seconds.
        assert!((c.position(96_000, 48_000, now) - 2.0).abs() < 1e-9);
        // Pausing keeps the place, and playing again carries on from it, however many frames the device has counted meanwhile.
        c.set_running(96_000, 48_000, now, false);
        assert!((c.position(500_000, 48_000, now) - 2.0).abs() < 1e-9);
        c.set_running(500_000, 48_000, now, true);
        assert!((c.position(548_000, 48_000, now) - 3.0).abs() < 1e-9, "a second of sound after playing again");
    }

    #[test]
    fn a_seek_puts_the_clock_where_it_was_sent() {
        let (mut c, now) = clock();
        c.set_audio_driven(true);
        c.set_running(0, 48_000, now, true);
        c.rebase(48_000, 48_000, now, Some(30.0));
        assert!((c.position(96_000, 48_000, now) - 31.0).abs() < 1e-9, "a second of sound after the jump");
        assert_eq!(c.position(0, 48_000, now), 30.0, "never before the jump");
    }

    #[test]
    fn a_state_survives_the_trip_through_its_code() {
        for s in [State::Opening, State::Playing, State::Paused, State::Ended, State::Failed] {
            assert_eq!(State::from_code(s.code()), s);
        }
    }
}

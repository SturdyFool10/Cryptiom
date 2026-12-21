//! Sound: where it plays and how loud each person in a call is.
//!
//! Three outputs (the interface, voice chat, and videos and music) can each be a different device, and so can a microphone. Anyone in a call can also be given a
//! volume of their own and an output of their own, from their right-click menu in the call: that is what lets one person be turned down, muted for this
//! computer only, or sent to a virtual audio cable, without touching anyone else. The page and the card live here, and so do the lists of devices that the
//! players' own output buttons use.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use frontend_audio::{ChannelMeter, Levels};
use client_model::audio::{Bus, MicChannels, Speakers, Tier, VoiceFormat, megabytes_per_hour, parse_percent, percent_text};
use sturdy::interaction::{PopoverOptions, PopoverSide};
use sturdy::widgets::{SliderConfig, SliderInput, SliderStyle};

use super::layout::root_float;
use super::typography::OptionKind;
use super::*;

use constants::frontend::ui::view::soundpanel::RESCAN;
use constants::frontend::ui::view::soundpanel::CHIME;

/// What a direction is called: 0 ahead, 90 to the right, 180 behind, -90 to the left.
fn direction_words(azimuth: i16) -> &'static str {
    match azimuth {
        -180..=-158 | 158..=180 => "Behind",
        -157..=-113 => "Behind on the left",
        -112..=-68 => "To the left",
        -67..=-23 => "Ahead on the left",
        -22..=22 => "Ahead",
        23..=67 => "Ahead on the right",
        68..=112 => "To the right",
        _ => "Behind on the right",
    }
}

/// The card that sets a voice channel's bitrate, open where its menu was.
pub(super) struct ChannelCard {
    pub(super) guild: String,
    pub(super) channel: String,
    pub(super) at: Vec2,
    /// The bitrate being chosen (0 is the default); nothing is sent until it is applied.
    pub(super) draft: u32,
    /// Lossless voice (FLAC for Musicians) is allowed in the channel.
    pub(super) lossless: bool,
}

/// The microphone being listened to for the voice test: a thread of its own opens it (the stream stays on the thread that made it) and measures every channel
/// every 20 ms. With voice isolation on, what is measured is the voice after the filters (the same filters the call uses, on the engine's pool). Nothing is
/// played, recorded or sent.
pub(super) struct MicTest {
    stop: Arc<AtomicBool>,
    /// The latest level of each channel (root-mean-square, 0 to 1).
    levels: Levels,
    error: Arc<Mutex<Option<String>>>,
    /// The filters in use, and how many channels they were made for, when isolation is on.
    isolator: Arc<Mutex<Option<(Arc<frontend_isolation::Isolator>, usize)>>>,
    /// How different the microphone's first two channels are (see `frontend_client::media::stereo_width`), as `f32` bits while it is delivering sound at both; `u32::MAX` until then.
    width: Arc<AtomicU32>,
    /// When the test started: a microphone that has delivered nothing some seconds after is not working, which the page says.
    started: Instant,
}

impl MicTest {
    fn start(device: Option<String>, mode: MicChannels, isolation: client_model::isolation::Isolation) -> Self {
        let (stop, levels, error) = (Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(None)));
        let isolator: Arc<Mutex<Option<(Arc<frontend_isolation::Isolator>, usize)>>> = Arc::new(Mutex::new(None));
        let width = Arc::new(AtomicU32::new(u32::MAX));
        let (s, l, e, slot, w) = (stop.clone(), levels.clone(), error.clone(), isolator.clone(), width.clone());
        let cfg = isolation.clamped();
        let spawned = std::thread::Builder::new().name("mic-test".into()).spawn(move || {
            // Ask for as many inputs as the choice of channels needs, so a second input of an interface shows too (as the call opens it).
            let wanted: u32 = match mode {
                MicChannels::Auto | MicChannels::Mix | MicChannels::Stereo => 2,
                MicChannels::Only(k) => u32::from(k) + 1,
            };
            let mut opened = Err(String::new());
            for channels in [wanted, 1, 0] {
                opened = sturdy::audio::Capture::start(device.as_deref(), 48_000, channels).map_err(|e| e.to_string());
                if opened.is_ok() {
                    break;
                }
            }
            match opened {
                Ok(mut capture) => {
                    let channels = (capture.channels() as usize).max(1);
                    let mut raw_meter = ChannelMeter::new(capture.sample_rate().max(1), channels, l.clone());
                    // With the filters on: the channels reduced to one or two, as the call does it, and through the filters; what comes back is measured.
                    let two = mode == MicChannels::Stereo && channels >= 2;
                    let out_channels = if two { 2 } else { 1 };
                    let iso = cfg.active().then(|| Arc::new(frontend_isolation::Isolator::start(out_channels, cfg)));
                    if let Some(iso) = &iso {
                        *slot.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some((iso.clone(), out_channels));
                    }
                    let mut iso_meter = ChannelMeter::new(48_000, out_channels, l.clone());
                    let mut buffer = vec![0.0f32; channels * 4800];
                    let mut pcm: Vec<i16> = Vec::new();
                    while !s.load(Ordering::Relaxed) {
                        loop {
                            let frames = capture.read(&mut buffer);
                            if frames == 0 {
                                break;
                            }
                            let data = buffer.get(..frames * channels).unwrap_or(&[]);
                            if channels >= 2 {
                                // How different the first two channels are: nothing but a microphone that gives a left and a right makes them differ.
                                let (mut difference, mut total) = (0f64, 0f64);
                                for f in data.chunks(channels) {
                                    let (a, b) = (f64::from(f.first().copied().unwrap_or(0.0)), f64::from(f.get(1).copied().unwrap_or(0.0)));
                                    difference += (a - b).abs();
                                    total += a.abs() + b.abs();
                                }
                                // Only while there is sound to compare (a silent room has no width).
                                if total / frames as f64 > 0.004 {
                                    let now = (difference / total).min(1.0) as f32;
                                    let old = f32::from_bits(w.load(Ordering::Relaxed));
                                    let smoothed = if old.is_nan() || w.load(Ordering::Relaxed) == u32::MAX { now } else { old * 0.97 + now * 0.03 };
                                    w.store(smoothed.to_bits(), Ordering::Relaxed);
                                }
                            }
                            match &iso {
                                None => raw_meter.push(data),
                                Some(iso) => {
                                    pcm.clear();
                                    for f in data.chunks(channels) {
                                        let value = |v: f32| (v.clamp(-1.0, 1.0) * 32767.0) as i16;
                                        match mode {
                                            MicChannels::Auto | MicChannels::Mix => pcm.push(value(f.iter().sum::<f32>() / channels as f32)),
                                            MicChannels::Stereo => {
                                                let left = f.first().copied().unwrap_or(0.0);
                                                pcm.push(value(left));
                                                if two {
                                                    pcm.push(value(f.get(1).copied().unwrap_or(left)));
                                                }
                                            }
                                            MicChannels::Only(k) => pcm.push(value(f.get(usize::from(k)).copied().unwrap_or(0.0))),
                                        }
                                    }
                                    iso.feed(&pcm);
                                }
                            }
                        }
                        // The filtered voice comes back from the engine's pool in blocks of 10 ms: its levels are what is shown.
                        if let Some(iso) = &iso {
                            while let Some(block) = iso.take(client_model::isolation::HOP_SAMPLES * out_channels) {
                                let floats: Vec<f32> = block.iter().map(|v| f32::from(*v) / 32768.0).collect();
                                iso_meter.push(&floats);
                            }
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
                Err(why) => *e.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(why),
            }
        });
        if let Err(why) = spawned {
            *error.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(why.to_string());
        }
        Self { stop, levels, error, isolator, width, started: Instant::now() }
    }

    /// Whether the microphone has had time to deliver sound and has not: it did not open (the sound system is stuck waiting for it) or opened and sends nothing.
    fn silent_device(&self) -> bool {
        self.started.elapsed() > Duration::from_secs(3) && self.failed().is_none() && self.levels.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_empty()
    }

    /// How different the two channels are while there is sound in them: 0 is the same on both (one microphone on two channels), up to 1 nothing in common. `None` before
    /// any sound has been heard at both, and for a microphone with one channel.
    fn width(&self) -> Option<f32> {
        match self.width.load(Ordering::Relaxed) {
            u32::MAX => None,
            bits => Some(f32::from_bits(bits)),
        }
    }

    /// Each channel's level in decibels below full scale (-100 for silence).
    fn levels_db(&self) -> Vec<f32> {
        self.levels.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter().map(|rms| client_model::audio::level_db(*rms)).collect()
    }

    fn failed(&self) -> Option<String> {
        self.error.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    /// Whether the levels are those of the voice after isolation.
    fn isolated(&self) -> bool {
        self.isolator.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_some()
    }

    /// Something to tell the person about the filters (DeepFilterNet could not be started, say).
    fn note(&self) -> Option<String> {
        self.isolator.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref().and_then(|(iso, _)| iso.note())
    }
}

impl Drop for MicTest {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// The card of one person in a call, open where their menu was.
pub(super) struct VoiceCard {
    pub(super) account: String,
    pub(super) at: Vec2,
    /// What the percent box held when it was last looked at, so typing can be told from the box being filled in.
    pub(super) shown: String,
}

impl ClientView {
    /// Starts reading the devices again when it has been a few seconds (never more often: asking a sound server is not free). It runs off the window thread;
    /// `jobs_tick` picks the answer up, and until then the list is the one from last time.
    pub(super) fn scan_sound(&mut self) {
        if self.sound.scan.is_none() && self.sound.scanned.is_none_or(|at| at.elapsed() > RESCAN) {
            // The devices in use have their channel counts read as well.
            let mut wanted: Vec<String> = [&self.sound.settings.interface, &self.sound.settings.voice, &self.sound.settings.media, &self.sound.settings.microphone].into_iter().flatten().cloned().collect();
            wanted.extend(self.sound.settings.people.values().filter_map(|p| p.output.clone()));
            self.sound.scan = Some(exec::job(move || frontend_audio::devices(&wanted)));
        }
    }

    /// The devices to choose from for an output (or a microphone), the system's default first. A device chosen before that is not there now is kept in the
    /// list, marked, so the choice is not lost when it is unplugged for a while.
    pub(super) fn sound_choices(&self, output: bool, current: Option<&str>) -> Vec<(Option<String>, String)> {
        let list = if output { &self.sound.devices.outputs } else { &self.sound.devices.inputs };
        let default_name = list.iter().find(|d| d.is_default).map(|d| d.name.clone());
        let mut out = vec![(None, match default_name {
            Some(name) => format!("System default ({name})"),
            None => "System default".to_owned(),
        })];
        out.extend(list.iter().map(|d| (Some(d.id.clone()), d.name.clone())));
        if let Some(now) = current
            && !list.iter().any(|d| d.id == now)
        {
            out.push((Some(now.to_owned()), format!("{} (not connected)", now.split_once(':').map_or(now, |(_, rest)| rest))));
        }
        out
    }

    /// Saves the sound settings and tells a call in progress.
    pub(super) fn sound_changed(&self) {
        self.save_settings();
        self.cmd(Command::SetAudio { audio: self.sound.settings.clone() });
    }

    /// Chooses the device for one of the outputs. For the media output, a video or song that is playing moves to it.
    pub(super) fn set_output(&mut self, bus: Bus, device: Option<String>) {
        if self.sound.settings.output(bus) == device.as_deref() {
            return;
        }
        self.sound.settings.set_output(bus, device.clone());
        self.sound_changed();
        if bus == Bus::Media {
            self.media_players_follow();
        }
    }

    /// A video or song that is playing moves to the media output and layout in the settings.
    pub(super) fn media_players_follow(&self) {
        let (device, channels) = (self.sound.settings.media.clone(), self.sound.settings.media_speakers.channels());
        if let Some(v) = &self.media.video {
            v.player.set_output(device.clone(), channels);
        }
        if let Some(m) = &self.media.music {
            m.player.set_output(device, channels);
        }
    }

    /// Plays a short tone on a device, to hear where it goes. The device is opened, held for the length of the tone and let go off the window thread; if it
    /// cannot be opened the answer comes back as a notice.
    fn test_sound(&mut self, device: Option<&str>) {
        if self.sound.chime_job.is_some() {
            return;
        }
        let device = device.map(str::to_owned);
        self.sound.chime_job = Some(exec::job(move || {
            let output = frontend_audio::chime(device.as_deref()).map_err(|e| format!("Could not play a test sound: {e}"))?;
            std::thread::sleep(CHIME);
            drop(output);
            Ok(())
        }));
    }

    /// Looks, once a frame, at everything that was started off the window thread, and takes what has finished. Never waits for any of it.
    pub(super) fn jobs_tick(&mut self, ui: &mut Ui<'_>) {
        // The test listens only while the sound page is on screen.
        if !std::mem::take(&mut self.sound.mic_test_seen) {
            self.sound.mic_test = None;
        }
        // The camera test runs only while the camera page is on screen.
        if !std::mem::take(&mut self.camera.test_seen) {
            // Leaving the page ends the test, and the wish to go on with it when the window is back.
            self.camera.test_paused = false;
            if self.camera.testing {
                self.camera.testing = false;
                self.cmd(Command::TestCamera { on: false });
            }
        }
        let mut busy = false;
        if let Some(job) = &self.sound.scan {
            match job.poll() {
                Some(found) => {
                    self.sound.devices = found;
                    self.sound.scanned = Some(Instant::now());
                    self.sound.scan = None;
                }
                None => busy = true,
            }
        }
        if let Some(job) = &self.sound.chime_job {
            match job.poll() {
                Some(done) => {
                    if let Err(e) = done {
                        self.say(e);
                    }
                    self.sound.chime_job = None;
                }
                None => busy = true,
            }
        }
        let mut waiting = Vec::new();
        for job in std::mem::take(&mut self.notice_jobs) {
            match job.poll() {
                Some(Some(words)) => self.say(words),
                Some(None) => {}
                None => waiting.push(job),
            }
        }
        busy |= !waiting.is_empty();
        self.notice_jobs = waiting;
        if let Some(job) = &self.pages.themes_job {
            match job.poll() {
                Some(done) => {
                    self.pages.themes_job = None;
                    if let Some(themes) = done.themes {
                        self.appearance.themes = themes;
                    }
                    if let Some(words) = done.notice {
                        self.say(words);
                    }
                    if done.saved_from_editor {
                        self.pages.theme_editor = None;
                        self.clear("theme.edit.name");
                        self.save_settings();
                    }
                }
                None => busy = true,
            }
        }
        for file in &mut self.composer.outgoing_files {
            busy |= file.settle();
        }
        busy |= !self.media.pending_reads.is_empty();
        // Frames are drawn when something changes; a job finishing is a change nobody tells the window about, so it looks again soon.
        if busy {
            ui.engine().request_redraw_after(Duration::from_millis(50));
        }
    }

    /// Settings, Sound.
    pub(super) fn sound_page(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Sound", &text(t, 26, false));
        self.scan_sound();
        let system = self.sound.devices.system.clone();
        if self.sound.scanned.is_none() {
            ui.text("Looking for sound devices...", &text(t, 13, true));
        } else if system.is_empty() {
            ui.text("No sound system was found on this computer, so there is no sound. Everything else works as usual; if a sound server is started, it is picked up here within a few seconds.", &text(t, 13, true));
        } else {
            ui.text(&format!("Using {system}."), &text(t, 13, true));
        }
        if self.sound.scan.is_none() && button(ui, t, "sound.refresh", "Look for devices again", false) {
            // The list is made again at once (not waiting for it to get old): a pair of headphones was plugged in.
            self.sound.scanned = None;
            self.scan_sound();
        }
        self.group(ui, t, ("sound.outputs", "Where sound plays"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.sound_outputs(ui, t));
        self.group(ui, t, ("sound.microphone", "Microphone"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.sound_microphone(ui, t));
        self.group(ui, t, ("sound.test", "Voice test and noise gate"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.sound_test(ui, t));
        self.group(ui, t, ("sound.isolation", "Voice isolation"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| this.sound_isolation(ui, t));
        self.group(ui, t, ("sound.quality", "Voice quality"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| this.sound_quality(ui, t));
        self.group(ui, t, ("sound.people", "People in calls"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| this.sound_people(ui, t));
    }

    fn sound_outputs(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Each of these can be a different device: the interface on your speakers, the call in your headset, a video on a monitor.", &text(t, 13, true));
        for bus in Bus::ALL {
            let current = self.sound.settings.output(bus).map(str::to_owned);
            let choices = self.sound_choices(true, current.as_deref());
            let labels: Vec<String> = choices.iter().map(|(_, name)| name.clone()).collect();
            let selected = choices.iter().position(|(id, _)| *id == current).unwrap_or(0);
            self.describe(bus.hint());
            if let Some(i) = self.choice_by(ui, t, &format!("sound.out.{}", bus.label()), bus.label(), &labels, selected)
                && let Some((id, _)) = choices.get(i)
            {
                self.set_output(bus, id.clone());
            }
            // How many speakers the voice and media outputs have: from the device, or chosen (a receiver that reports two channels but has seven speakers).
            if bus != Bus::Interface {
                let now = self.sound.settings.speakers(bus);
                let labels: Vec<String> = Speakers::ALL.iter().map(|s| s.label().to_owned()).collect();
                let selected = Speakers::ALL.iter().position(|s| *s == now).unwrap_or(0);
                // What the sound system says the device is: Automatic uses that. (It also offers many more channels than that, as a sound server mixes for any device; those are
                // for a layout chosen by hand.)
                let native = self.device_native_channels(true, current.as_deref());
                let detected = if native == 0 { "The device did not say how many speakers it has.".to_owned() } else { format!("Detected: {native} channel{}, {}. Automatic uses that.", if native == 1 { "" } else { "s" }, Speakers::from_channels(native).label()) };
                self.describe(&format!("{} {detected}", now.hint()));
                if let Some(i) = self.choice_by(ui, t, &format!("sound.layout.{}", bus.label()), &format!("{} speakers", bus.label()), &labels, selected)
                    && let Some(chosen) = Speakers::ALL.get(i).copied()
                    && chosen != now
                {
                    match bus {
                        Bus::Voice => self.sound.settings.voice_speakers = chosen,
                        _ => self.sound.settings.media_speakers = chosen,
                    }
                    self.sound_changed();
                    if bus == Bus::Media {
                        self.media_players_follow();
                    }
                }
            }
            if button(ui, t, &format!("sound.test.{}", bus.label()), &format!("Test {}", bus.label().to_lowercase()), false) {
                self.test_sound(current.as_deref());
            }
        }
        let on = self.sound.settings.spatial_voice;
        if self.option_row(ui, t, "sound.spatial", ("Place people around me (3D voice)", Some("Each person in a call is heard from a different direction, spread over the half circle in front of you, each in a slice of their own (a stereo voice plays from the left and right of its slice), unless you place them from their right-click menu. With surround speakers they are panned between the nearest speakers; with Headphones (3D) they are rendered for your ears, so you hear where they are.")), on, OptionKind::Checkbox) {
            self.sound.settings.spatial_voice = !on;
            self.sound_changed();
        }
    }

    /// How many channels the device itself has, as the sound system reports it (the default device when none is chosen); 0 when it does not say.
    fn device_native_channels(&self, output: bool, id: Option<&str>) -> u16 {
        let list = if output { &self.sound.devices.outputs } else { &self.sound.devices.inputs };
        list.iter().find(|d| match id { Some(id) => d.id == id, None => d.is_default }).map_or(0, |d| d.native_channels)
    }

    /// How many channels a device offers (the default one when none is chosen); 2 when it does not say.
    fn device_channels(&self, output: bool, id: Option<&str>) -> u16 {
        let list = if output { &self.sound.devices.outputs } else { &self.sound.devices.inputs };
        let found = list.iter().find(|d| match id { Some(id) => d.id == id, None => d.is_default });
        // 0 is "not asked" (only devices in use are): two is the safe guess.
        match found.map_or(2, |d| d.max_channels) {
            0 => 2,
            n => n,
        }
    }

    fn sound_microphone(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let current = self.sound.settings.microphone.clone();
        let choices = self.sound_choices(false, current.as_deref());
        let labels: Vec<String> = choices.iter().map(|(_, name)| name.clone()).collect();
        let selected = choices.iter().position(|(id, _)| *id == current).unwrap_or(0);
        self.describe("What you are heard through in a call. A call in progress switches at once.");
        if let Some(i) = self.choice_by(ui, t, "sound.in", "Microphone", &labels, selected)
            && let Some((id, _)) = choices.get(i)
        {
            self.sound.settings.microphone = id.clone();
            self.sound_changed();
        }
        // Which of its channels are heard. A dual-channel microphone with one input in use is "Channel 1 only"; an audio interface with many inputs, any one of them.
        let channels = self.device_channels(false, current.as_deref());
        let mut modes = vec![MicChannels::Auto, MicChannels::Mix];
        if channels >= 2 {
            modes.push(MicChannels::Stereo);
        }
        modes.extend((0..channels.min(32)).filter_map(|n| u8::try_from(n).ok()).map(MicChannels::Only));
        if !modes.contains(&self.sound.settings.microphone_channels) {
            modes.push(self.sound.settings.microphone_channels);
        }
        let labels: Vec<String> = modes.iter().map(|m| m.label()).collect();
        let selected = modes.iter().position(|m| *m == self.sound.settings.microphone_channels).unwrap_or(0);
        self.describe(&format!("This microphone has {channels} channel{}. Automatic sends both sides of a two-channel microphone when the voice format is for music (lossless or Opus for music) and mixes them into one for voice. Mixing them is right for most voices; choose one channel when the others are empty, or Stereo to send both sides whatever the format (everyone in the call hears them as left and right).", if channels == 1 { "" } else { "s" }));
        if let Some(i) = self.choice_by(ui, t, "sound.in.channels", "Channels used", &labels, selected)
            && let Some(mode) = modes.get(i).copied()
            && mode != self.sound.settings.microphone_channels
        {
            self.sound.settings.microphone_channels = mode;
            self.sound_changed();
        }
        // A second input, for a soundboard or a music program that plays into a virtual cable: it is mixed into what the call hears from you.
        if self.option_row(ui, t, "sound.sb.on", ("Soundboard input", Some("A second input mixed into what you send, for a soundboard or music program that plays to a virtual audio cable. Mute stops both it and the microphone.")), self.sound.settings.soundboard, OptionKind::Checkbox) {
            self.sound.settings.soundboard = !self.sound.settings.soundboard;
            self.sound_changed();
        }
        if self.sound.settings.soundboard {
            let current = self.sound.settings.soundboard_device.clone();
            let choices = self.sound_choices(false, current.as_deref());
            let labels: Vec<String> = choices.iter().map(|(_, name)| name.clone()).collect();
            let selected = choices.iter().position(|(id, _)| *id == current).unwrap_or(0);
            if let Some(i) = self.choice_by(ui, t, "sound.sb", "Soundboard device", &labels, selected)
                && let Some((id, _)) = choices.get(i)
            {
                self.sound.settings.soundboard_device = id.clone();
                self.sound_changed();
            }
        }
    }

    /// The noise gate and a way to see it work: every input channel of the microphone as a bar of its level in decibels, with a line where the gate opens. The gate
    /// is open while any channel is above the line, and stays open for the hold time after. Nothing is played back.
    fn sound_test(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        use client_model::audio::{DEFAULT_GATE_DB, GATE_RANGE_DB, MAX_GATE_HOLD_MS};
        use client_model::humantime::{DurationUnit, format_duration, parse_duration};
        self.sound.mic_test_seen = true;
        ui.text("Your microphone is sent only while a channel of it is louder than the line, and for the hold time after. Press Test and speak: each input of your microphone gets a bar showing how loud it is. Nothing is played, recorded or sent.", &text(t, 13, true));
        let on = !self.sound.settings.gate_off;
        if self.option_row(ui, t, "sound.gate.on", ("Noise gate", Some("With the gate on, your microphone is muted until any of its channels is louder than the line, so keyboard noise, fans and a quiet room are not sent. Off sends everything your microphone hears.")), on, OptionKind::Checkbox) {
            self.sound.settings.gate_off = on;
            self.sound_changed();
        }
        let hidden = !self.sound.settings.reveal_speaking;
        if self.option_row(ui, t, "sound.hide.speaking", ("Hide when you are speaking", Some("On, your voice is sent at a constant rate and the quiet between words is sent as silence, so the servers that carry a call cannot tell from the packets when you speak. It uses the bandwidth of a call that never goes quiet. Off sends only what you say.")), hidden, OptionKind::Checkbox) {
            self.sound.settings.reveal_speaking = hidden;
            self.sound_changed();
        }
        let gate = self.sound.settings.gate();
        if let Some(db) = gate {
            let picked = self.slider_setting(ui, t, "sound.gate.db", "Gate level", None, (f64::from(GATE_RANGE_DB.0), f64::from(GATE_RANGE_DB.1)), 1.0, f64::from(db), &|v| format!("{} dB", v as i32));
            let picked = picked.round() as i16;
            if picked != db {
                self.sound.settings.gate_db = picked;
                self.sound_changed();
            }
            // How long it stays open after you go quiet, written as a person would: 300ms, 0.3 s, 200 milliseconds, 1 second.
            let id = "sound.gate.hold";
            if self.sound.gate_hold_seen.is_none() {
                let shown = format_duration(self.sound.settings.gate_hold());
                self.set_field(id, &shown);
                self.sound.gate_hold_seen = Some(shown);
            }
            ui.text("Hold open for", &text(t, 14, false));
            self.field(ui, t, id, "300 ms, 0.3 s, 200 milliseconds, 1 second", false);
            let typed = self.value(id);
            let parsed = parse_duration(&typed, DurationUnit::Milliseconds);
            if self.sound.gate_hold_seen.as_deref() != Some(typed.as_str()) {
                self.sound.gate_hold_seen = Some(typed.clone());
                if let Ok(d) = &parsed {
                    let ms = u32::try_from(d.as_millis()).unwrap_or(u32::MAX).min(MAX_GATE_HOLD_MS);
                    if self.sound.settings.gate_hold_ms != Some(ms) {
                        self.sound.settings.gate_hold_ms = Some(ms);
                        self.sound_changed();
                    }
                }
            }
            match parsed {
                Ok(d) if d.as_millis() > u128::from(MAX_GATE_HOLD_MS) => ui.text(&format!("That is more than the longest hold, so it is {}.", format_duration(std::time::Duration::from_millis(u64::from(MAX_GATE_HOLD_MS)))), &text(t, 12, true)),
                Ok(d) => ui.text(&format!("After you go quiet, the gate stays open for {}.", format_duration(d)), &text(t, 12, true)),
                Err(why) => ui.text(&why.to_string(), &TextStyle { color: c(t.danger), font_size: 12, ..TextStyle::default() }),
            }
        }
        let testing = self.sound.mic_test.is_some();
        if button(ui, t, "sound.test.button", if testing { "Stop testing" } else { "Test my microphone" }, !testing) {
            self.sound.mic_test = if testing { None } else { Some(MicTest::start(self.sound.settings.microphone.clone(), self.sound.settings.mic_mode(), self.sound.settings.isolation)) };
        }
        let levels = self.sound.mic_test.as_ref().map(MicTest::levels_db).unwrap_or_default();
        if let Some(why) = self.sound.mic_test.as_ref().and_then(MicTest::failed) {
            ui.text(&format!("The microphone could not be opened: {why}"), &TextStyle { color: c(t.danger), font_size: 13, ..TextStyle::default() });
        }
        // Not a quiet room: nothing at all arrived. Silence still arrives (as a very low level); no level at all means the device or the sound system is not delivering.
        if self.sound.mic_test.as_ref().is_some_and(MicTest::silent_device) {
            ui.text("No sound is arriving from this microphone at all (not even silence). It may be in use by another program, or the device or the sound system may be stuck: unplugging it and plugging it in again, or restarting the sound system (PipeWire), usually clears it. If other programs cannot hear it either, the problem is outside this app.", &TextStyle { color: c(t.danger), font_size: 13, ..TextStyle::default() });
            ui.engine().request_redraw_after(Duration::from_millis(250));
        }
        // Two channels are not two sides: a microphone that is one capsule (or a USB microphone set to a pattern that is not stereo) gives the same sound on both, and
        // the call then has nothing to send as left and right.
        if let Some(width) = self.sound.mic_test.as_ref().and_then(MicTest::width) {
            if width < 0.03 {
                ui.text("Both channels carry the same sound: this microphone is giving no left and right, so a call cannot send stereo from it. A USB microphone with a pattern switch must be set to stereo; one with a single capsule is mono however many channels it reports.", &TextStyle { color: c(t.danger), font_size: 13, ..TextStyle::default() });
            } else {
                ui.text(&format!("The two channels differ ({:.0}%): this microphone gives a left and a right.", width * 100.0), &text(t, 12, true));
            }
        }
        // The gate as the call would have it: open while any channel is above the line, and held open for the hold time after the last moment one was.
        let now = Instant::now();
        let crossing = gate.is_some_and(|g| levels.iter().any(|db| *db >= f32::from(g)));
        if crossing {
            self.sound.gate_open_until = Some(now + self.sound.settings.gate_hold());
        } else if !testing {
            self.sound.gate_open_until = None;
        }
        let holding = !crossing && self.sound.gate_open_until.is_some_and(|until| until > now);
        if testing {
            let (words, color) = match gate {
                None => ("Gate off: everything is sent", t.text_muted),
                Some(_) if crossing => ("Gate open: you are being sent", t.success),
                Some(_) if holding => ("Gate held open: still being sent", t.success),
                Some(_) => ("Gate closed: nothing is being sent", t.text_muted),
            };
            ui.text(words, &TextStyle { color: c(color), font_size: 13, ..TextStyle::default() });
        }
        if let Some(test) = self.sound.mic_test.as_ref().filter(|t| t.isolated()) {
            ui.text(&format!("These bars are your voice after voice isolation (about {} ms of delay), as the call would send it.", self.sound.settings.isolation.delay_ms()), &text(t, 12, true));
            if let Some(why) = test.note() {
                ui.text(&why, &TextStyle { color: c(t.danger), font_size: 12, ..TextStyle::default() });
            }
        }
        // One bar for each input channel (one empty bar before the test has a level to show): -90 dB at the left, 0 at the right.
        let bars = levels.len().clamp(1, 16);
        let at = |level: f32| ((level + 90.0) / 90.0).clamp(0.0, 1.0);
        let width = ui.element_bounds("sound.meter.0").map_or(420.0, |(_, size)| size.x);
        let (height, line) = if bars > 1 { (16.0, 22.0) } else { (24.0, 32.0) };
        for n in 0..bars {
            let db = levels.get(n).copied().unwrap_or(-100.0);
            let open = gate.is_some_and(|g| db >= f32::from(g));
            let id = format!("sound.meter.{n}");
            let _row = ui.element(&ElementDesc::new().id(format!("{id}.row")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            if bars > 1 {
                let _name = ui.element(&ElementDesc::new().id(format!("{id}.name")).width(Sizing::Fixed(64.0)).height(Sizing::Fit));
                ui.text(&format!("Input {}", n + 1), &text(t, 12, true));
            }
            let _bar = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fixed(height)).direction(Direction::LeftToRight).background(c(t.surface)).corner_radius(CornerRadius::all(6.0)).border(Border::all(c(t.divider), 1)));
            {
                let _fill = ui.element(&ElementDesc::new().id(format!("{id}.fill")).width(Sizing::Percent(at(db))).height(Sizing::Grow).background(c(if open || gate.is_none() { t.success } else { t.text_muted })).corner_radius(CornerRadius::all(6.0)));
            }
            if let Some(g) = gate {
                let mut f = Floating::new(FloatTarget::Element(id.clone()));
                f.element_attach_point = AttachPoint::LeftTop;
                f.parent_attach_point = AttachPoint::LeftTop;
                f.offset = Vec2::new(at(f32::from(g)) * width - 1.0, (height - line) / 2.0);
                f.z_index = UiLayer::Sticky.z(5);
                f.capture_pointer = false;
                let _line = ui.element(&ElementDesc::new().id(format!("{id}.gate")).width(Sizing::Fixed(2.0)).height(Sizing::Fixed(line)).background(c(t.text)).floating(Some(f)));
            }
        }
        match gate {
            Some(g) => {
                // Under the line, the words about it: as far along as the line, kept inside the bar.
                let left = (at(f32::from(g)) * width - 12.0).clamp(0.0, (width - 300.0).max(0.0));
                let _row = ui.element(&ElementDesc::new().id("sound.meter.note".into()).width(Sizing::Grow).height(Sizing::Fit).padding(Padding { left: left as u16, ..Padding::default() }));
                ui.text("Your mic is muted until you cross this line", &text(t, 12, true));
            }
            None => ui.text("The gate is off: everything your microphone hears is sent.", &text(t, 12, true)),
        }
        if let MicChannels::Only(k) = self.sound.settings.microphone_channels {
            ui.text(&format!("Only input {} is sent, so only it opens the gate.", u16::from(k) + 1), &text(t, 12, true));
        }
        let loudest = levels.iter().copied().fold(-100.0f32, f32::max);
        ui.text(&if testing { if loudest <= -99.0 { "Level: silence".to_owned() } else { format!("Level: {loudest:.0} dB") } } else { format!("Gate line: {} dB (the default is {DEFAULT_GATE_DB} dB)", gate.map_or_else(|| "off".to_owned(), |g| g.to_string())) }, &text(t, 12, true));
        if testing {
            ui.engine().request_redraw_after(Duration::from_millis(40));
        }
    }

    /// Voice isolation: taking the background out of the main microphone, with every knob of each of the two filters. The filters run on the engine's worker pool,
    /// never on the window's thread, and only on the main microphone: the soundboard input is left as it is.
    fn sound_isolation(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        use client_model::isolation::{DeepFilter, Isolation, MaskReduce, RnNoise};
        let mut iso: Isolation = self.sound.settings.isolation;
        ui.text("Takes the noise out of your microphone before it is sent: keyboards, fans, a room, other voices. It works on the main microphone only (not the soundboard input), runs in the background and not on the window, and costs some processor time and a little delay. Two filters, which can be used alone or together (RNNoise first, then DeepFilterNet).", &text(t, 13, true));
        if self.option_row(ui, t, "isolation.on", ("Isolate my voice", Some("Turn the filters below on or off for the main microphone. Takes effect at once, in a call too.")), iso.enabled, OptionKind::Checkbox) {
            iso.enabled = !iso.enabled;
        }
        if iso.active() {
            ui.text(&format!("Adds about {} ms of delay before your voice leaves this computer.", iso.delay_ms()), &text(t, 12, true));
        }

        // ---- RNNoise ----
        ui.text("RNNoise", &text(t, 16, false));
        ui.text("A small, fast network from Xiph.Org: good against steady noise, light on the processor, about 10 ms of delay.", &text(t, 12, true));
        if self.option_row(ui, t, "isolation.rn.on", ("Use RNNoise", Some("Filter the main microphone with RNNoise.")), iso.rnnoise.on, OptionKind::Checkbox) {
            iso.rnnoise.on = !iso.rnnoise.on;
        }
        if iso.rnnoise.on {
            let k = iso.rnnoise;
            let strength = self.slider_setting(ui, t, "isolation.rn.strength", "Strength", Some("How much of the filtered sound is used instead of the original. 100% is all of it; less lets some of the room through, which sounds more natural."), (0.0, 100.0), 1.0, f64::from(k.strength), &|v| format!("{}%", v as i32));
            let gate = self.slider_setting(ui, t, "isolation.rn.gate", "Speech gate", Some("RNNoise estimates how likely each 10 ms is speech. Below this likelihood the sound is turned down by the amount below. 0 turns the gate off."), (0.0, 100.0), 1.0, f64::from(k.speech_gate), &|v| if v < 0.5 { "off".to_owned() } else { format!("{}%", v as i32) });
            let floor = self.slider_setting(ui, t, "isolation.rn.floor", "Gate depth", Some("How far the speech gate turns down what it takes for not speech."), (0.0, 80.0), 1.0, f64::from(k.gate_floor_db), &|v| format!("{} dB", v as i32));
            let makeup = self.slider_setting(ui, t, "isolation.rn.makeup", "Make-up gain", Some("A gain after filtering: the filter leaves a voice a little quieter."), (-12.0, 12.0), 1.0, f64::from(k.makeup_db), &|v| format!("{:+} dB", v as i32));
            iso.rnnoise = RnNoise { strength: strength.round() as u8, speech_gate: gate.round() as u8, gate_floor_db: floor.round() as u8, makeup_db: makeup.round() as i8, ..k };
            if button(ui, t, "isolation.rn.reset", "Reset RNNoise", false) {
                iso.rnnoise = RnNoise { on: true, ..RnNoise::default() };
            }
        }

        // ---- DeepFilterNet ----
        ui.text("DeepFilterNet", &text(t, 16, false));
        ui.text("DeepFilterNet3, a larger network: much better at telling a voice from noise, including voices and music in the background. Uses more processor time and adds about 30 ms of delay. Its model is made ready in the background when first used, and your voice goes through unchanged until it is.", &text(t, 12, true));
        if self.option_row(ui, t, "isolation.df.on", ("Use DeepFilterNet", Some("Filter the main microphone with DeepFilterNet3.")), iso.deep.on, OptionKind::Checkbox) {
            iso.deep.on = !iso.deep.on;
        }
        if iso.deep.on {
            let k = iso.deep;
            let limit = self.slider_setting(ui, t, "isolation.df.limit", "Most it may turn noise down", Some("A limit on how much noise is removed, in decibels. 100 is no limit; a lower number keeps some of the room, which sounds more natural and hides the work of the filter."), (0.0, 100.0), 1.0, f64::from(k.atten_lim_db), &|v| if v >= 99.5 { "no limit".to_owned() } else { format!("{} dB", v as i32) });
            if self.option_row(ui, t, "isolation.df.post", ("Post-filter", Some("Takes away more of what is left of the noise in quiet parts, at a small cost to the voice.")), k.post_filter, OptionKind::Checkbox) {
                iso.deep.post_filter = !k.post_filter;
            }
            let beta = if k.post_filter { self.slider_setting(ui, t, "isolation.df.beta", "Post-filter strength", Some("How strong the post-filter is. 0.020 is the usual."), (1.0, 300.0), 1.0, f64::from(k.post_filter_beta), &|v| format!("{:.3}", v / 1000.0)) } else { f64::from(k.post_filter_beta) };
            let low = self.slider_setting(ui, t, "isolation.df.min", "Noise-only threshold", Some("Below this level of speech against noise (decibels) a frame is treated as noise only and is turned down fully."), (-30.0, 0.0), 1.0, f64::from(k.min_db_thresh), &|v| format!("{} dB", v as i32));
            let erb = self.slider_setting(ui, t, "isolation.df.erb", "Envelope stage ceiling", Some("Above this level the stage that shapes the spectrum's envelope is skipped: the frame is clean enough."), (0.0, 60.0), 1.0, f64::from(k.max_db_erb_thresh), &|v| format!("{} dB", v as i32));
            let df = self.slider_setting(ui, t, "isolation.df.df", "Deep filtering ceiling", Some("Above this level the fine deep filtering stage is skipped: the frame is clean enough."), (0.0, 60.0), 1.0, f64::from(k.max_db_df_thresh), &|v| format!("{} dB", v as i32));
            iso.deep = DeepFilter { atten_lim_db: limit.round() as u8, post_filter_beta: beta.round() as u16, min_db_thresh: low.round() as i8, max_db_erb_thresh: erb.round() as i8, max_db_df_thresh: df.round() as i8, ..iso.deep };
            let labels: Vec<String> = MaskReduce::ALL.iter().map(|m| m.label().to_owned()).collect();
            let selected = MaskReduce::ALL.iter().position(|m| *m == iso.deep.reduce_mask).unwrap_or(0);
            self.describe("For a microphone with two channels: whether each is filtered on its own or they share one mask. Changing it makes the model ready again, which takes a moment.");
            if let Some(i) = self.choice_by(ui, t, "isolation.df.mask", "Channels", &labels, selected)
                && let Some(m) = MaskReduce::ALL.get(i).copied()
            {
                iso.deep.reduce_mask = m;
            }
            if button(ui, t, "isolation.df.reset", "Reset DeepFilterNet", false) {
                iso.deep = DeepFilter::default();
            }
        }
        // The licences of the two filters, which have to go with the program.
        if button(ui, t, "isolation.licences", if self.sound.show_isolation_notice { "Hide the licences" } else { "Licences of RNNoise and DeepFilterNet" }, false) {
            self.sound.show_isolation_notice = !self.sound.show_isolation_notice;
        }
        if self.sound.show_isolation_notice {
            ui.text(frontend_isolation::NOTICE, &text(t, 11, true));
        }
        let iso = iso.clamped();
        if iso != self.sound.settings.isolation {
            self.sound.settings.isolation = iso;
            self.sound_changed();
        }
    }

    /// The format your voice is sent in and its bitrate, with what each bitrate is worth in that format.
    fn sound_quality(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("How your voice is sent to everyone in a call. It changes only what you send, and applies at once, in a call too. Everyone's app decodes Opus, so nobody has to be told.", &text(t, 13, true));
        let now = self.sound.settings.voice_format;
        let labels: Vec<String> = VoiceFormat::ALL.iter().map(|f| f.label().to_owned()).collect();
        let selected = VoiceFormat::ALL.iter().position(|f| *f == now).unwrap_or(0);
        self.describe(now.hint());
        if let Some(i) = self.choice_by(ui, t, "sound.format", "Format", &labels, selected)
            && let Some(chosen) = VoiceFormat::ALL.get(i).copied()
            && chosen != now
        {
            // Each format has a bitrate of its own that suits it: the new one starts there.
            self.sound.settings.voice_format = chosen;
            self.sound.settings.voice_kbps = 0;
            self.sound_changed();
        }
        let format = self.sound.settings.voice_format;
        if format.is_lossless() {
            ui.text("Lossless has no bitrate: every sample is sent as it is, about 0.3 to 1.5 megabits a second for each person sending. It is used in the voice channels whose managers have allowed it (their right-click menu, Voice quality); in any other you send Opus for music at that channel's bitrate. Everyone can hear it whatever format they send in.", &text(t, 13, true));
            return;
        }
        let spec = format.spec();
        ui.text("The bitrate is not yours to choose: each voice channel has its own, which everyone in its call sends at. Someone who manages the channel sets it from the channel's right-click menu, Voice quality.", &text(t, 13, true));
        ui.text("What a bitrate is worth in this format:", &text(t, 13, true));
        for (name, band, words) in [("Low", spec.low, spec.words[0]), ("Medium", spec.medium, spec.words[1]), ("Good", spec.good, spec.words[2])] {
            ui.text(&format!("{name}, {} to {} kbit/s: {words}", band.0, band.1), &text(t, 13, true));
        }
        ui.text("A stereo microphone wants more than a mono one for the same clarity, about half as much again.", &text(t, 13, true));
    }

    /// The card that sets a voice channel's bitrate: a slider with what each bitrate is worth in your format, and Apply, which sends it to the channel (it
    /// changes the call for everyone in it).
    pub(super) fn channel_card(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(card) = &self.sound.channel_card else { return };
        let (guild, channel, at, draft, lossless) = (card.guild.clone(), card.channel.clone(), card.at, card.draft, card.lossless);
        if pressed_away(ui, "channelcard") {
            self.sound.channel_card = None;
            return;
        }
        let name = self.snapshot.guild(&guild).and_then(|g| g.layout.iter().find(|l| l.id == channel)).map(|l| l.name.clone()).unwrap_or_default();
        // The bands are for the format you send in; lossless has no bitrate, so Opus for music, which is what it falls back to, stands in.
        let format = if self.sound.settings.voice_format.is_lossless() { VoiceFormat::OpusMusic } else { self.sound.settings.voice_format };
        let spec = format.spec();
        let width = 360.0;
        {
            let mut anchor = root_float(at, UiLayer::Popover.z(99));
            anchor.capture_pointer = false;
            let _point = ui.element(&ElementDesc::new().id("channelcard.anchor".into()).width(Sizing::Fixed(1.0)).height(Sizing::Fixed(1.0)).floating(Some(anchor)));
        }
        let size = Vec2::new(width, ui.element_bounds("channelcard").map_or(320.0, |(_, size)| size.y));
        let floating = ui.place_popover("channelcard.anchor", size, PopoverOptions { side: PopoverSide::Right, gap: 14.0, ..PopoverOptions::default() }).floating(UiLayer::Popover.z(100));
        let _card = ui.element(&ElementDesc::new().id("channelcard".into()).width(Sizing::Fixed(width)).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(14)).child_gap(10).background(c(t.raised)).corner_radius(CornerRadius::all(10.0)).border(Border::all(c(t.divider), 1)).floating(Some(floating)));
        ui.text(&format!("Voice quality of {name}"), &text(t, 18, false));
        ui.text("Everyone in the call sends at this bitrate. The bands are for the format you send in (Settings, Sound); everyone can use their own format.", &text(t, 12, true));
        let shown = if draft == 0 { spec.default } else { draft.clamp(spec.min, spec.max) };
        // The name and the number on one line, the slider across the card under them (the settings page's slider row is wider than this card).
        let asked = {
            {
                let _line = ui.element(&ElementDesc::new().id("channelcard.kbps.line".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                {
                    let _name = ui.element(&ElementDesc::new().id("channelcard.kbps.name".into()).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
                    ui.text("Bitrate", &text(t, 14, false));
                }
                ui.text(&format!("{shown} kbit/s a channel"), &text(t, 13, true));
            }
            let style = SliderStyle { track: c(t.divider), fill: c(t.accent), thumb: c(t.text), thumb_hovered: c(t.text), thumb_dragging: c(t.accent), ..SliderStyle::default() };
            let config = SliderConfig { min: f64::from(spec.min), max: f64::from(spec.max), step: Some(1.0), ..SliderConfig::default() };
            let state = self.sliders.entry("channelcard.kbps".to_owned()).or_default();
            ui.slider(&ElementDesc::new().id("channelcard.kbps".into()).width(Sizing::Grow).height(Sizing::Fixed(24.0)), &config, &style, state, f64::from(shown), &SliderInput::default(), true).value
        };
        let asked = asked.round() as u32;
        let mut now = draft;
        if asked != shown {
            now = asked;
        }
        let kbps = if now == 0 { spec.default } else { now.clamp(spec.min, spec.max) };
        ui.text(&format!("{}: {kbps} kbit/s, about {:.0} MB of data an hour for each person talking in mono, twice that in stereo (the rate is for each channel).", format.tier(kbps).label(), megabytes_per_hour(kbps)), &text(t, 14, false));
        {
            let _row = ui.element(&ElementDesc::new().id("channelcard.presets".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6));
            for (label, tier) in [("Low", Tier::Low), ("Medium", Tier::Medium), ("Good", Tier::Good)] {
                let preset = format.preset(tier);
                if button(ui, t, &format!("channelcard.preset.{label}"), &format!("{label} {preset}"), format.tier(kbps) == tier) {
                    now = preset;
                }
            }
        }
        for (label, band, words) in [("Low", spec.low, spec.words[0]), ("Medium", spec.medium, spec.words[1]), ("Good", spec.good, spec.words[2])] {
            ui.text(&format!("{label}, {} to {} kbit/s: {words}", band.0, band.1), &text(t, 12, true));
        }
        let mut allowed = lossless;
        if self.option_row(ui, t, "channelcard.lossless", ("Allow FLAC for Musicians", Some("Lossless voice: nothing is thrown away, with about 5 ms of delay, for musicians playing together. It uses five to fifteen times the data of a voice call for each person sending and each listening, whatever the bitrate above, so it is off unless a channel is for music. Where it is not allowed, people who chose it send Opus for music at the bitrate above.")), lossless, OptionKind::Checkbox) {
            allowed = !lossless;
        }
        let (apply, default, cancel) = {
            let _row = ui.element(&ElementDesc::new().id("channelcard.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6));
            (button(ui, t, "channelcard.apply", "Apply", true), button(ui, t, "channelcard.default", "Default", false), button(ui, t, "channelcard.cancel", "Cancel", false))
        };
        if default {
            now = 0;
        }
        if let Some(card) = self.sound.channel_card.as_mut() {
            card.draft = now;
            card.lossless = allowed;
        }
        if apply {
            self.cmd(Command::SetVoiceBitrate { guild, channel, kbps: now, lossless: allowed });
            self.sound.channel_card = None;
        } else if cancel {
            self.sound.channel_card = None;
        }
    }

    /// The volume and output set for people, with a way to take each back to the default.
    fn sound_people(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Set from a person's right-click menu while you are in a call with them. It only changes what you hear.", &text(t, 13, true));
        let people: Vec<(String, client_model::audio::Person)> = self.sound.settings.people.iter().map(|(a, p)| (a.clone(), p.clone())).collect();
        if people.is_empty() {
            ui.text("Nobody has a volume or output of their own yet.", &text(t, 13, true));
        }
        for (account, person) in people {
            let name = self.find_member(&account).map(|m| m.name.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| short(&account));
            let how = if person.silenced { "silenced".to_owned() } else { format!("{}%", percent_text(person.percent())) };
            let output = person.output.as_deref().map(|o| format!(", sent to {}", o.split_once(':').map_or(o, |(_, rest)| rest))).unwrap_or_default();
            {
                let _row = ui.element(&ElementDesc::new().id(format!("sound.person.{account}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                {
                    let _text = ui.element(&ElementDesc::new().id(format!("sound.person.{account}.text")).width(Sizing::Grow).height(Sizing::Fit));
                    ui.text(&format!("{name}: {how}{output}"), &text(t, 14, false));
                }
                if button(ui, t, &format!("sound.person.{account}.reset"), "Reset", false) {
                    self.sound.settings.people.remove(&account);
                    self.sound_changed();
                }
            }
        }
    }

    /// The card of a person in a call: a volume from nothing to twice the original on a slider, any volume above nothing typed in the box (which wins over the
    /// slider, so it can go past 200%), a way to silence them for this computer, and the output they go to.
    pub(super) fn voice_card(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(card) = &self.sound.voice_card else { return };
        let (account, at) = (card.account.clone(), card.at);
        // The click that opened it is outside it too: the card is new on that frame.
        if pressed_away(ui, "voicecard") {
            self.sound.voice_card = None;
            return;
        }
        self.scan_sound();
        let name = self.find_member(&account).map(|m| m.name.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| short(&account));
        let width = 330.0;
        {
            let mut anchor = root_float(at, UiLayer::Popover.z(99));
            anchor.capture_pointer = false;
            let _point = ui.element(&ElementDesc::new().id("voicecard.anchor".into()).width(Sizing::Fixed(1.0)).height(Sizing::Fixed(1.0)).floating(Some(anchor)));
        }
        let size = Vec2::new(width, ui.element_bounds("voicecard").map_or(300.0, |(_, size)| size.y));
        let floating = ui.place_popover("voicecard.anchor", size, PopoverOptions { side: PopoverSide::Right, gap: 14.0, ..PopoverOptions::default() }).floating(UiLayer::Popover.z(100));
        let _card = ui.element(&ElementDesc::new().id("voicecard".into()).width(Sizing::Fixed(width)).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(14)).child_gap(10).background(c(t.raised)).corner_radius(CornerRadius::all(10.0)).border(Border::all(c(t.divider), 1)).floating(Some(floating)));
        ui.text(&name, &text(t, 18, false));
        ui.text("What you hear of them. Only you are affected.", &text(t, 12, true));

        let original = self.sound.settings.person(&account);
        let mut person = original.clone();

        // The box first: what was typed is the volume, whatever the slider says.
        let box_id = "voicecard.percent";
        let typed = self.value(box_id);
        let shown = self.sound.voice_card.as_ref().map(|c| c.shown.clone()).unwrap_or_default();
        if typed != shown && self.inputs.fields.get(box_id).is_some_and(|f| f.focused()) && let Some(v) = parse_percent(&typed) {
            person.set_percent(v);
            person.silenced = false;
        }

        // The slider, from nothing to 200%.
        let slider_value = if person.silenced { 0.0 } else { f64::from(person.percent()).min(200.0) };
        {
            let _row = ui.element(&ElementDesc::new().id("voicecard.volume".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            let style = SliderStyle { track: c(t.divider), fill: c(t.accent), thumb: c(t.text), thumb_hovered: c(t.text), thumb_dragging: c(t.accent), ..SliderStyle::default() };
            let config = SliderConfig { min: 0.0, max: 200.0, step: Some(1.0), ..SliderConfig::default() };
            let state = self.sliders.entry("voicecard.slider".to_owned()).or_default();
            let result = ui.slider(&ElementDesc::new().id("voicecard.slider".into()).width(Sizing::Grow).height(Sizing::Fixed(24.0)), &config, &style, state, slider_value, &SliderInput::default(), true);
            if result.changed && (result.value - slider_value).abs() > 0.01 {
                if result.value <= 0.0 {
                    person.silenced = true;
                } else {
                    person.silenced = false;
                    person.set_percent(result.value as f32);
                }
            }
        }
        // The box shows the volume (unless it is being typed in), with what it means beside it.
        let wanted = percent_text(person.percent());
        let typing = self.inputs.fields.get(box_id).is_some_and(|f| f.focused());
        if !typing && self.value(box_id) != wanted {
            self.inputs.fields.entry(box_id.to_owned()).or_default().set_text(&wanted);
        }
        {
            let _row = ui.element(&ElementDesc::new().id("voicecard.boxrow".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            {
                let _field = ui.element(&ElementDesc::new().id("voicecard.boxwidth".into()).width(Sizing::Fixed(110.0)).height(Sizing::Fit));
                self.field(ui, t, box_id, "100", false);
            }
            ui.text("% of their normal volume. Any number above 0.", &text(t, 12, true));
        }
        if let Some(card) = self.sound.voice_card.as_mut() {
            card.shown = self.inputs.fields.get(box_id).map(|f| f.text()).unwrap_or_default();
        }

        let silenced = person.silenced;
        if self.option_row(ui, t, "voicecard.silence", ("Silence them for me", Some("They are muted on this computer only. Their volume is kept for when you turn them back on.")), silenced, OptionKind::Checkbox) {
            person.silenced = !silenced;
        }

        // Where around you they are heard from, when voices are placed around you.
        if self.sound.settings.spatial_voice {
            let automatic = person.azimuth.is_none();
            if self.option_row(ui, t, "voicecard.auto", ("Place them automatically", Some("Each person has a slice of the half circle in front of you, shared equally with everyone else in the call.")), automatic, OptionKind::Checkbox) {
                person.azimuth = if automatic { Some(0) } else { None };
            }
            if let Some(az) = person.azimuth {
                let style = SliderStyle { track: c(t.divider), fill: c(t.accent), thumb: c(t.text), thumb_hovered: c(t.text), thumb_dragging: c(t.accent), ..SliderStyle::default() };
                let config = SliderConfig { min: -180.0, max: 180.0, step: Some(1.0), ..SliderConfig::default() };
                let state = self.sliders.entry("voicecard.azimuth".to_owned()).or_default();
                let result = ui.slider(&ElementDesc::new().id("voicecard.azimuth".into()).width(Sizing::Grow).height(Sizing::Fixed(24.0)), &config, &style, state, f64::from(az), &SliderInput::default(), true);
                if result.changed && (result.value - f64::from(az)).abs() > 0.01 {
                    person.azimuth = Some(result.value as i16);
                }
                ui.text(&format!("{}: {} degrees", direction_words(person.azimuth.unwrap_or(0)), person.azimuth.unwrap_or(0)), &text(t, 12, true));
            }
        }

        ui.text("Send them to", &text(t, 13, true));
        let choices = self.sound_choices(true, person.output.as_deref());
        for (i, (id, label)) in choices.iter().enumerate() {
            let name = if id.is_none() { format!("The voice output ({})", self.sound.settings.voice.as_deref().map_or("system default", |v| v.split_once(':').map_or(v, |(_, rest)| rest))) } else { label.clone() };
            if self.option_row(ui, t, &format!("voicecard.out.{i}"), (&name, None), person.output == *id, OptionKind::Radio) {
                person.output = id.clone();
            }
        }

        if button(ui, t, "voicecard.reset", "Back to the defaults", false) {
            person = client_model::audio::Person::default();
            self.inputs.fields.entry(box_id.to_owned()).or_default().set_text("100");
        }

        if person != original {
            self.sound.settings.set_person(&account, person);
            self.sound_changed();
        }
    }
}

/// A press landed outside the card with this id: not on it or anything in it (the pointer may be over a tooltip or a dropdown of its own, drawn above it), and not
/// the press that opened it.
fn pressed_away(ui: &Ui<'_>, id: &str) -> bool {
    if !ui.clicked_outside(id) || ui.hovered(id) || ui.is_new(id) {
        return false;
    }
    let at = ui.pointer_position();
    !ui.element_bounds(id).is_some_and(|(pos, size)| at.x >= pos.x - 2.0 && at.x <= pos.x + size.x + 2.0 && at.y >= pos.y - 2.0 && at.y <= pos.y + size.y + 2.0)
}

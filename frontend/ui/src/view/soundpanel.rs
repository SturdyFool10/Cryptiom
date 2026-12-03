//! Sound: where it plays and how loud each person in a call is.
//!
//! Three outputs (the interface, voice chat, and videos and music) can each be a different device, and so can a microphone. Anyone in a call can also be given a
//! volume of their own and an output of their own, from their right-click menu in the call: that is what lets one person be turned down, muted for this
//! computer only, or sent to a virtual audio cable, without touching anyone else. The page and the card live here, and so do the lists of devices that the
//! players' own output buttons use.

use std::time::{Duration, Instant};

use cryptiom_client_model::audio::{Bus, MicChannels, Speakers, Tier, VoiceFormat, megabytes_per_hour, parse_percent, percent_text};
use sturdy::interaction::{PopoverOptions, PopoverSide};
use sturdy::widgets::{SliderConfig, SliderInput, SliderStyle};

use super::layout::root_float;
use super::typography::OptionKind;
use super::*;

/// How old the list of devices may get before opening a page or card that shows it reads it again. Reading it opens devices, which on Linux makes every plugin behind a
/// device's name speak up in the console when it is not there, so it is not done in the background: the Refresh button reads it again at once.
const RESCAN: Duration = Duration::from_secs(300);
/// How long a test chime plays.
const CHIME: Duration = Duration::from_millis(900);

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
        if self.sound_scan.is_none() && self.sound_scanned.is_none_or(|at| at.elapsed() > RESCAN) {
            // The devices in use have their channel counts read as well.
            let mut wanted: Vec<String> = [&self.audio.interface, &self.audio.voice, &self.audio.media, &self.audio.microphone].into_iter().flatten().cloned().collect();
            wanted.extend(self.audio.people.values().filter_map(|p| p.output.clone()));
            self.sound_scan = Some(exec::job(move || cryptiom_audio::devices(&wanted)));
        }
    }

    /// The devices to choose from for an output (or a microphone), the system's default first. A device chosen before that is not there now is kept in the
    /// list, marked, so the choice is not lost when it is unplugged for a while.
    pub(super) fn sound_choices(&self, output: bool, current: Option<&str>) -> Vec<(Option<String>, String)> {
        let list = if output { &self.sound_devices.outputs } else { &self.sound_devices.inputs };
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
        self.cmd(Command::SetAudio { audio: self.audio.clone() });
    }

    /// Chooses the device for one of the outputs. For the media output, a video or song that is playing moves to it.
    pub(super) fn set_output(&mut self, bus: Bus, device: Option<String>) {
        if self.audio.output(bus) == device.as_deref() {
            return;
        }
        self.audio.set_output(bus, device.clone());
        self.sound_changed();
        if bus == Bus::Media {
            self.media_players_follow();
        }
    }

    /// A video or song that is playing moves to the media output and layout in the settings.
    pub(super) fn media_players_follow(&self) {
        let (device, channels) = (self.audio.media.clone(), self.audio.media_speakers.channels());
        if let Some(v) = &self.video {
            v.player.set_output(device.clone(), channels);
        }
        if let Some(m) = &self.music {
            m.player.set_output(device, channels);
        }
    }

    /// Plays a short tone on a device, to hear where it goes. The device is opened, held for the length of the tone and let go off the window thread; if it
    /// cannot be opened the answer comes back as a notice.
    fn test_sound(&mut self, device: Option<&str>) {
        if self.chime_job.is_some() {
            return;
        }
        let device = device.map(str::to_owned);
        self.chime_job = Some(exec::job(move || {
            let output = cryptiom_audio::Output::chime(device.as_deref()).map_err(|e| format!("Could not play a test sound: {e}"))?;
            std::thread::sleep(CHIME);
            drop(output);
            Ok(())
        }));
    }

    /// Looks, once a frame, at everything that was started off the window thread, and takes what has finished. Never waits for any of it.
    pub(super) fn jobs_tick(&mut self, ui: &mut Ui<'_>) {
        let mut busy = false;
        if let Some(job) = &self.sound_scan {
            match job.poll() {
                Some(found) => {
                    self.sound_devices = found;
                    self.sound_scanned = Some(Instant::now());
                    self.sound_scan = None;
                }
                None => busy = true,
            }
        }
        if let Some(job) = &self.chime_job {
            match job.poll() {
                Some(done) => {
                    if let Err(e) = done {
                        self.notice = Some(e);
                    }
                    self.chime_job = None;
                }
                None => busy = true,
            }
        }
        let mut waiting = Vec::new();
        for job in std::mem::take(&mut self.notice_jobs) {
            match job.poll() {
                Some(Some(words)) => self.notice = Some(words),
                Some(None) => {}
                None => waiting.push(job),
            }
        }
        busy |= !waiting.is_empty();
        self.notice_jobs = waiting;
        if let Some(job) = &self.themes_job {
            match job.poll() {
                Some(done) => {
                    self.themes_job = None;
                    if let Some(themes) = done.themes {
                        self.themes = themes;
                    }
                    if let Some(words) = done.notice {
                        self.notice = Some(words);
                    }
                    if done.saved_from_editor {
                        self.theme_editor = None;
                        self.clear("theme.edit.name");
                        self.save_settings();
                    }
                }
                None => busy = true,
            }
        }
        for file in &mut self.outgoing_files {
            busy |= file.settle();
        }
        busy |= !self.pending_reads.is_empty();
        // Frames are drawn when something changes; a job finishing is a change nobody tells the window about, so it looks again soon.
        if busy {
            ui.engine().request_redraw_after(Duration::from_millis(50));
        }
    }

    /// Settings, Sound.
    pub(super) fn sound_page(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Sound", &text(t, 26, false));
        self.scan_sound();
        let system = self.sound_devices.system.clone();
        if self.sound_scanned.is_none() {
            ui.text("Looking for sound devices...", &text(t, 13, true));
        } else if system.is_empty() {
            ui.text("No sound system was found on this computer, so there is no sound. Everything else works as usual; if a sound server is started, it is picked up here within a few seconds.", &text(t, 13, true));
        } else {
            ui.text(&format!("Using {system}."), &text(t, 13, true));
        }
        if self.sound_scan.is_none() && button(ui, t, "sound.refresh", "Look for devices again", false) {
            // The list is made again at once (not waiting for it to get old): a pair of headphones was plugged in.
            self.sound_scanned = None;
            self.scan_sound();
        }
        self.group(ui, t, ("sound.outputs", "Where sound plays"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.sound_outputs(ui, t));
        self.group(ui, t, ("sound.microphone", "Microphone"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.sound_microphone(ui, t));
        self.group(ui, t, ("sound.quality", "Voice quality"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| this.sound_quality(ui, t));
        self.group(ui, t, ("sound.people", "People in calls"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| this.sound_people(ui, t));
    }

    fn sound_outputs(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Each of these can be a different device: the interface on your speakers, the call in your headset, a video on a monitor.", &text(t, 13, true));
        for bus in Bus::ALL {
            let current = self.audio.output(bus).map(str::to_owned);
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
                let channels = self.device_channels(true, current.as_deref());
                let now = self.audio.speakers(bus);
                let labels: Vec<String> = Speakers::ALL.iter().map(|s| s.label().to_owned()).collect();
                let selected = Speakers::ALL.iter().position(|s| *s == now).unwrap_or(0);
                self.describe(&format!("{} This device offers up to {} channel{}; a layout with more than it offers is not used.", now.hint(), channels, if channels == 1 { "" } else { "s" }));
                if let Some(i) = self.choice_by(ui, t, &format!("sound.layout.{}", bus.label()), &format!("{} speakers", bus.label()), &labels, selected)
                    && let Some(chosen) = Speakers::ALL.get(i).copied()
                    && chosen != now
                {
                    match bus {
                        Bus::Voice => self.audio.voice_speakers = chosen,
                        _ => self.audio.media_speakers = chosen,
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
        let on = self.audio.spatial_voice;
        if self.option_row(ui, t, "sound.spatial", ("Place people around me (3D voice)", Some("Each person in a call is heard from a different direction, spread along the front unless you place them from their right-click menu. With surround speakers they are panned between the nearest speakers; with Headphones (3D) they are rendered for your ears, so you hear where they are.")), on, OptionKind::Checkbox) {
            self.audio.spatial_voice = !on;
            self.sound_changed();
        }
    }

    /// How many channels a device offers (the default one when none is chosen); 2 when it does not say.
    fn device_channels(&self, output: bool, id: Option<&str>) -> u16 {
        let list = if output { &self.sound_devices.outputs } else { &self.sound_devices.inputs };
        let found = list.iter().find(|d| match id { Some(id) => d.id == id, None => d.is_default });
        // 0 is "not asked" (only devices in use are): two is the safe guess.
        match found.map_or(2, |d| d.max_channels) {
            0 => 2,
            n => n,
        }
    }

    fn sound_microphone(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let current = self.audio.microphone.clone();
        let choices = self.sound_choices(false, current.as_deref());
        let labels: Vec<String> = choices.iter().map(|(_, name)| name.clone()).collect();
        let selected = choices.iter().position(|(id, _)| *id == current).unwrap_or(0);
        self.describe("What you are heard through in a call. A call in progress switches at once.");
        if let Some(i) = self.choice_by(ui, t, "sound.in", "Microphone", &labels, selected)
            && let Some((id, _)) = choices.get(i)
        {
            self.audio.microphone = id.clone();
            self.sound_changed();
        }
        // Which of its channels are heard. A dual-channel microphone with one input in use is "Channel 1 only"; an audio interface with many inputs, any one of them.
        let channels = self.device_channels(false, current.as_deref());
        let mut modes = vec![MicChannels::Mix];
        if channels >= 2 {
            modes.push(MicChannels::Stereo);
        }
        modes.extend((0..channels.min(32)).filter_map(|n| u8::try_from(n).ok()).map(MicChannels::Only));
        if !modes.contains(&self.audio.microphone_channels) {
            modes.push(self.audio.microphone_channels);
        }
        let labels: Vec<String> = modes.iter().map(|m| m.label()).collect();
        let selected = modes.iter().position(|m| *m == self.audio.microphone_channels).unwrap_or(0);
        self.describe(&format!("This microphone has {channels} channel{}. Mixing them is right for most; choose one channel when the others are empty, or Stereo to send both sides (everyone in the call hears them as left and right).", if channels == 1 { "" } else { "s" }));
        if let Some(i) = self.choice_by(ui, t, "sound.in.channels", "Channels used", &labels, selected)
            && let Some(mode) = modes.get(i).copied()
            && mode != self.audio.microphone_channels
        {
            self.audio.microphone_channels = mode;
            self.sound_changed();
        }
    }

    /// The format your voice is sent in and its bitrate, with what each bitrate is worth in that format.
    fn sound_quality(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("How your voice is sent to everyone in a call. It changes only what you send, and applies at once, in a call too. Everyone's app decodes Opus, so nobody has to be told.", &text(t, 13, true));
        let now = self.audio.voice_format;
        let labels: Vec<String> = VoiceFormat::ALL.iter().map(|f| f.label().to_owned()).collect();
        let selected = VoiceFormat::ALL.iter().position(|f| *f == now).unwrap_or(0);
        self.describe(now.hint());
        if let Some(i) = self.choice_by(ui, t, "sound.format", "Format", &labels, selected)
            && let Some(chosen) = VoiceFormat::ALL.get(i).copied()
            && chosen != now
        {
            // Each format has a bitrate of its own that suits it: the new one starts there.
            self.audio.voice_format = chosen;
            self.audio.voice_kbps = 0;
            self.sound_changed();
        }
        let format = self.audio.voice_format;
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
        let Some(card) = &self.channel_card else { return };
        let (guild, channel, at, draft, lossless) = (card.guild.clone(), card.channel.clone(), card.at, card.draft, card.lossless);
        if pressed_away(ui, "channelcard") {
            self.channel_card = None;
            return;
        }
        let name = self.snapshot.guild(&guild).and_then(|g| g.layout.iter().find(|l| l.id == channel)).map(|l| l.name.clone()).unwrap_or_default();
        // The bands are for the format you send in; lossless has no bitrate, so Opus for music, which is what it falls back to, stands in.
        let format = if self.audio.voice_format.is_lossless() { VoiceFormat::OpusMusic } else { self.audio.voice_format };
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
                ui.text(&format!("{shown} kbit/s"), &text(t, 13, true));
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
        ui.text(&format!("{}: {kbps} kbit/s, about {:.0} MB of data an hour for each person talking.", format.tier(kbps).label(), megabytes_per_hour(kbps)), &text(t, 14, false));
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
        if let Some(card) = self.channel_card.as_mut() {
            card.draft = now;
            card.lossless = allowed;
        }
        if apply {
            self.cmd(Command::SetVoiceBitrate { guild, channel, kbps: now, lossless: allowed });
            self.channel_card = None;
        } else if cancel {
            self.channel_card = None;
        }
    }

    /// The volume and output set for people, with a way to take each back to the default.
    fn sound_people(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Set from a person's right-click menu while you are in a call with them. It only changes what you hear.", &text(t, 13, true));
        let people: Vec<(String, cryptiom_client_model::audio::Person)> = self.audio.people.iter().map(|(a, p)| (a.clone(), p.clone())).collect();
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
                    self.audio.people.remove(&account);
                    self.sound_changed();
                }
            }
        }
    }

    /// The card of a person in a call: a volume from nothing to twice the original on a slider, any volume above nothing typed in the box (which wins over the
    /// slider, so it can go past 200%), a way to silence them for this computer, and the output they go to.
    pub(super) fn voice_card(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(card) = &self.voice_card else { return };
        let (account, at) = (card.account.clone(), card.at);
        // The click that opened it is outside it too: the card is new on that frame.
        if pressed_away(ui, "voicecard") {
            self.voice_card = None;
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

        let original = self.audio.person(&account);
        let mut person = original.clone();

        // The box first: what was typed is the volume, whatever the slider says.
        let box_id = "voicecard.percent";
        let typed = self.value(box_id);
        let shown = self.voice_card.as_ref().map(|c| c.shown.clone()).unwrap_or_default();
        if typed != shown && self.fields.get(box_id).is_some_and(|f| f.focused()) && let Some(v) = parse_percent(&typed) {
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
        let typing = self.fields.get(box_id).is_some_and(|f| f.focused());
        if !typing && self.value(box_id) != wanted {
            self.fields.entry(box_id.to_owned()).or_default().set_text(&wanted);
        }
        {
            let _row = ui.element(&ElementDesc::new().id("voicecard.boxrow".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            {
                let _field = ui.element(&ElementDesc::new().id("voicecard.boxwidth".into()).width(Sizing::Fixed(110.0)).height(Sizing::Fit));
                self.field(ui, t, box_id, "100", false);
            }
            ui.text("% of their normal volume. Any number above 0.", &text(t, 12, true));
        }
        if let Some(card) = self.voice_card.as_mut() {
            card.shown = self.fields.get(box_id).map(|f| f.text()).unwrap_or_default();
        }

        let silenced = person.silenced;
        if self.option_row(ui, t, "voicecard.silence", ("Silence them for me", Some("They are muted on this computer only. Their volume is kept for when you turn them back on.")), silenced, OptionKind::Checkbox) {
            person.silenced = !silenced;
        }

        // Where around you they are heard from, when voices are placed around you.
        if self.audio.spatial_voice {
            let automatic = person.azimuth.is_none();
            if self.option_row(ui, t, "voicecard.auto", ("Place them automatically", Some("Spread along the front with everyone else in the call.")), automatic, OptionKind::Checkbox) {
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
            let name = if id.is_none() { format!("The voice output ({})", self.audio.voice.as_deref().map_or("system default", |v| v.split_once(':').map_or(v, |(_, rest)| rest))) } else { label.clone() };
            if self.option_row(ui, t, &format!("voicecard.out.{i}"), (&name, None), person.output == *id, OptionKind::Radio) {
                person.output = id.clone();
            }
        }

        if button(ui, t, "voicecard.reset", "Back to the defaults", false) {
            person = cryptiom_client_model::audio::Person::default();
            self.fields.entry(box_id.to_owned()).or_default().set_text("100");
        }

        if person != original {
            self.audio.set_person(&account, person);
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

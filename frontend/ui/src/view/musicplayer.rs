//! The music player: for sound files (MP3, Ogg, FLAC, WAV, M4A and the like), which FFmpeg decodes the same way as the sound of a video.
//!
//! It opens as a card over the window with the cover picture the file carries, its title, artist and album, a seek bar, previous, play and next, repeat (off, all,
//! one), a volume, the speed, the sound output, and the list of the other sounds sent with the same message. Minimized, it is a bar at the bottom of the window
//! that plays on while the app is used. When a song ends the next one in the list is fetched and played. Nothing plays until the Play button of a sound is
//! pressed, and opening a video pauses the song.

use std::time::{Duration, Instant};

use client_model::audio::Bus;
use frontend_video::{Player, SPEEDS, State};
use sturdy::widgets::{SliderConfig, SliderInput, SliderStyle};

use super::previews::clock_text;
use super::videoplayer::{VideoTexture, upload};
use super::*;

use constants::frontend::ui::view::musicplayer::BAR_W;
use constants::frontend::ui::view::musicplayer::BAR_H;
use constants::frontend::ui::view::musicplayer::CARD_W;
use constants::frontend::ui::view::musicplayer::COVER;
use constants::frontend::ui::view::musicplayer::RESTART_AFTER;

/// One sound of a message.
#[derive(Clone)]
pub(super) struct Track {
    pub(super) id: String,
    pub(super) name: String,
    /// The address of a song from a music site (it is fetched through the app when played); `None` for a sound sent in a message.
    pub(super) url: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Repeat {
    Off,
    /// The list again from the top when it ends.
    All,
    One,
}

/// A song being fetched, and the list it is in.
#[derive(Clone)]
pub(super) struct MusicWait {
    pub(super) guild: String,
    pub(super) queue: Vec<Track>,
    pub(super) index: usize,
}

/// A song being played.
pub(super) struct MusicView {
    pub(super) player: Player,
    guild: String,
    queue: Vec<Track>,
    index: usize,
    cover: Option<VideoTexture>,
    cover_checked: bool,
    expanded: bool,
    repeat: Repeat,
    /// While the seek bar is dragged: where it would go.
    scrubbing: Option<f64>,
    choosing_output: bool,
    /// The next song is picked at random from the list.
    shuffle: bool,
    /// When playing stops by itself (the sleep timer), and the minutes it was set to.
    sleep: Option<(Instant, u32)>,
}

/// What a song is called when the file does not say: the file's name without its extension.
fn stem(name: &str) -> String {
    name.rsplit_once('.').map_or(name, |(stem, _)| stem).to_owned()
}

impl ClientView {
    /// Starts a song from a list of the sounds of a message: fetched first if it is not here yet.
    pub(super) fn play_audio(&mut self, guild: &str, queue: Vec<Track>, index: usize) {
        let Some(track) = queue.get(index).cloned() else { return };
        self.media.music_wait = Some(MusicWait { guild: guild.to_owned(), queue, index });
        match track.url {
            // A song from a music site is fetched through the app; a sound of a message from the server.
            Some(url) => self.cmd(Command::WebAudio { url }),
            None => self.cmd(Command::FetchFile { guild: guild.to_owned(), file_id: track.id }),
        }
    }

    /// Starts a song from a music site (its page address): the whole song as it arrives, or the short preview a site such as Spotify gives.
    pub(super) fn play_web_audio(&mut self, url: &str, name: &str) {
        let track = Track { id: String::new(), name: name.to_owned(), url: Some(url.to_owned()) };
        self.play_audio("", vec![track], 0);
    }

    /// What the app found out about the song that was asked for. A preview's bytes came first (`FileReady`), so there is nothing to do for one; a song to be read as it
    /// plays is started here. An album or playlist replaces the list with its songs.
    pub(super) fn web_audio_ready(&mut self, id: Option<String>, queue: Vec<(String, String)>) {
        let Some(id) = id else {
            // The app has said why (a notification).
            self.media.music_wait = None;
            return;
        };
        if !id.starts_with("webs.") {
            return;
        }
        let (Some(wait), Some(source)) = (self.media.music_wait.take(), frontend_video::stream::take(&id)) else { return };
        let wait = if queue.is_empty() { wait } else { MusicWait { guild: wait.guild, queue: queue.into_iter().map(|(url, name)| Track { id: String::new(), name, url: Some(url) }).collect(), index: 0 } };
        let player = Player::open_stream(source, self.sound.settings.media.clone(), self.sound.settings.media_speakers.channels());
        self.show_music(player, wait);
    }

    /// The bytes of the song that was asked for have arrived.
    pub(super) fn open_music(&mut self, bytes: Vec<u8>) {
        let Some(wait) = self.media.music_wait.take() else { return };
        let player = Player::open(bytes, self.sound.settings.media.clone(), self.sound.settings.media_speakers.channels());
        self.show_music(player, wait);
    }

    /// Puts a song on screen, keeping what was set for the one before it (volume, repeat, shuffle, the sleep timer).
    fn show_music(&mut self, player: Player, wait: MusicWait) {
        let (mut expanded, mut repeat, mut volume, mut muted, mut shuffle, mut sleep) = (true, Repeat::Off, 1.0, false, false, None);
        if let Some(old) = self.media.music.take() {
            (expanded, repeat, volume, muted, shuffle, sleep) = (old.expanded, old.repeat, old.player.volume(), old.player.muted(), old.shuffle, old.sleep);
            if let Some(texture) = old.cover {
                self.media.video_unload.push(texture.asset);
            }
        }
        // A video in the corner and a song at once is not what anyone wants.
        if let Some(v) = self.media.video.as_ref().filter(|v| v.mini) {
            v.player.pause();
        }
        player.set_volume(volume);
        player.set_muted(muted);
        player.set_looping(repeat == Repeat::One);
        self.media.music = Some(MusicView { player, guild: wait.guild, queue: wait.queue, index: wait.index, cover: None, cover_checked: false, expanded, repeat, scrubbing: None, choosing_output: false, shuffle, sleep });
    }

    /// Stops the song and gives its cover back.
    fn drop_music(&mut self) {
        self.media.music_wait = None;
        if let Some(m) = self.media.music.take()
            && let Some(texture) = m.cover
        {
            self.media.video_unload.push(texture.asset);
        }
    }

    /// One round icon button; true when clicked.
    fn music_button(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, icon: Icon, size: f32, active: bool) -> bool {
        let hot = ui.hovered(id);
        {
            let _button = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(size)).height(Sizing::Fixed(size)).background(c(if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(size / 2.0)).align(ChildAlignment::center()).cursor(HAND));
            self.icons.draw(ui, &format!("{id}.icon"), icon, if active { t.accent } else { t.text }, size * 0.55);
        }
        ui.clicked(id)
    }

    /// The cover, or a note where there is none, `side` pixels square.
    fn music_cover(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, cover: Option<&VideoTexture>, side: f32) {
        let _frame = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(side)).height(Sizing::Fixed(side)).background(c(t.surface)).corner_radius(CornerRadius::all((side / 14.0).max(4.0))).align(ChildAlignment::center()).clip(Clip { follow_corners: true, ..Clip::vertical() }));
        match cover {
            Some(texture) => {
                let k = (side / texture.width.max(1) as f32).min(side / texture.height.max(1) as f32);
                ui.image(&ElementDesc::new().id(format!("{id}.picture")).width(Sizing::Fixed((texture.width as f32 * k).max(1.0))).height(Sizing::Fixed((texture.height as f32 * k).max(1.0))), texture.handle);
            }
            None => {
                self.icons.draw(ui, &format!("{id}.note"), Icon::Music, t.text_muted, side * 0.45);
            }
        }
    }

    /// What is wanted of the player this frame, and the player itself: the bar at the bottom of the window, or the card.
    pub(super) fn music_player(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let window = ui.viewport_size();
        // Waiting for the file.
        if let Some(wait) = self.media.music_wait.clone() {
            let name = wait.queue.get(wait.index).map(|t| t.name.clone()).unwrap_or_default();
            let mut at = Floating::new(FloatTarget::Root);
            at.element_attach_point = AttachPoint::CenterBottom;
            at.parent_attach_point = AttachPoint::CenterBottom;
            at.offset = Vec2::new(0.0, -16.0);
            at.z_index = UiLayer::Dropdown.z(60);
            let mut cancel = false;
            {
                let _bar = ui.element(&ElementDesc::new().id("music.wait".into()).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::all(12)).child_gap(14).background(c(t.raised)).border(Border::all(c(t.divider), 1)).corner_radius(CornerRadius::all(10.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).floating(Some(at)));
                ui.text(&format!("Getting {name}..."), &text(t, 14, false));
                cancel = button(ui, t, "music.wait.cancel", "Cancel", false) || cancel;
            }
            if cancel {
                self.media.music_wait = None;
            }
        }
        let Some(mut m) = self.media.music.take() else { return };
        let state = m.player.state();
        if !m.cover_checked && m.player.info().is_some() {
            m.cover_checked = true;
            if let Some(frame) = m.player.cover() {
                upload(ui, &mut m.cover, &frame);
            }
        }
        let info = m.player.info().unwrap_or_default();
        let fallback = m.queue.get(m.index).map(|t| if t.url.is_some() { t.name.clone() } else { stem(&t.name) }).unwrap_or_default();
        let title = if info.tags.title.is_empty() { fallback } else { info.tags.title.clone() };
        let by = [info.tags.artist.clone(), info.tags.album.clone(), info.tags.year.clone()].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join("  -  ");
        let (position, duration) = (m.player.position(), m.player.duration());
        // The sleep timer is up: the song stops.
        if m.sleep.is_some_and(|(at, _)| Instant::now() >= at) {
            m.player.pause();
            m.sleep = None;
        }

        // When a song ends: the next one, or the list again, or nothing.
        let mut go: Option<usize> = None;
        if state == State::Ended && m.repeat != Repeat::One && self.media.music_wait.is_none() {
            go = self.next_in_list(&m);
        }
        let (mut close, mut collapse, mut expand) = (false, false, false);
        if self.inputs.escape && m.expanded {
            collapse = true;
        }

        if m.expanded {
            let mut at = Floating::new(FloatTarget::Root);
            at.element_attach_point = AttachPoint::LeftTop;
            at.parent_attach_point = AttachPoint::LeftTop;
            at.z_index = UiLayer::Modal.z(40);
            let _scrim = ui.element(&ElementDesc::new().id("music.scrim".into()).width(Sizing::Fixed(window.x)).height(Sizing::Fixed(window.y)).direction(Direction::TopToBottom).background(Vec4::new(0.0, 0.0, 0.0, 0.55)).align(ChildAlignment::center()).floating(Some(at)));
            {
                let _card = ui.element(&ElementDesc::new().id("music.card".into()).width(Sizing::Fixed(CARD_W)).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(20)).child_gap(12).background(c(t.raised)).border(Border::all(c(t.divider), 1)).corner_radius(CornerRadius::all(14.0)).align(ChildAlignment::new(AlignX::Center, AlignY::Top)));
                self.music_cover(ui, t, "music.cover", m.cover.as_ref(), COVER);
                {
                    let _titles = ui.element(&ElementDesc::new().id("music.titles".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(2).align(ChildAlignment::new(AlignX::Center, AlignY::Top)));
                    ui.text(&title, &text(t, 20, false));
                    if !by.is_empty() {
                        ui.text(&by, &text(t, 13, true));
                    }
                    if state == State::Failed {
                        ui.text(&m.player.error().unwrap_or_else(|| "This sound could not be played.".into()), &TextStyle { color: c(t.danger), font_size: 13, ..TextStyle::default() });
                    }
                }
                self.music_seek(ui, t, &mut m, position, duration);
                self.music_controls(ui, t, &mut m, state, position, &mut go);
                self.music_volume(ui, t, &m);
                self.music_output(ui, t, &mut m);
                if m.queue.len() > 1 {
                    ui.text(if m.queue.iter().any(|t| t.url.is_some()) { "In this list" } else { "In this message" }, &text(t, 12, true));
                    for (i, track) in m.queue.clone().iter().enumerate() {
                        let id = format!("music.queue.{i}");
                        let (here, hot) = (i == m.index, ui.hovered(&id));
                        {
                            let _row = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fixed(30.0)).padding(Padding::symmetric(10, 0)).background(c(if here { t.selected } else if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).clip(Clip::horizontal()).cursor(HAND));
                            ui.text(&format!("{}. {}", i + 1, if track.url.is_some() { track.name.clone() } else { stem(&track.name) }), &text(t, 14, false));
                        }
                        if ui.clicked(&id) && !here {
                            go = Some(i);
                        }
                    }
                }
                {
                    let _row = ui.element(&ElementDesc::new().id("music.footer".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Right, AlignY::Center)));
                    // The sleep timer: off, then 15, 30 and 60 minutes; the song stops by itself when it is up.
                    let sleep_label = match m.sleep {
                        Some((at, _)) => format!("Sleep in {} min", at.saturating_duration_since(Instant::now()).as_secs().div_ceil(60)),
                        None => "Sleep timer".to_owned(),
                    };
                    if button(ui, t, "music.sleep", &sleep_label, m.sleep.is_some()) {
                        let next = match m.sleep.map(|(_, minutes)| minutes) {
                            None => Some(15),
                            Some(15) => Some(30),
                            Some(30) => Some(60),
                            Some(_) => None,
                        };
                        m.sleep = next.map(|minutes| (Instant::now() + Duration::from_secs(u64::from(minutes) * 60), minutes));
                    }
                    if button(ui, t, "music.minimize", "Minimize", false) {
                        collapse = true;
                    }
                    if button(ui, t, "music.close", "Close", false) {
                        close = true;
                    }
                }
            }
            if ui.clicked("music.scrim") && !ui.hovered("music.card") {
                collapse = true;
            }
        } else {
            let mut at = Floating::new(FloatTarget::Root);
            at.element_attach_point = AttachPoint::CenterBottom;
            at.parent_attach_point = AttachPoint::CenterBottom;
            at.offset = Vec2::new(0.0, -16.0);
            at.z_index = UiLayer::Dropdown.z(50);
            let _bar = ui.element(&ElementDesc::new().id("music.bar".into()).width(Sizing::Fixed(BAR_W)).height(Sizing::Fixed(BAR_H)).direction(Direction::LeftToRight).padding(Padding::all(10)).child_gap(10).background(c(t.raised)).border(Border::all(c(t.divider), 1)).corner_radius(CornerRadius::all(12.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).clip(Clip { follow_corners: true, ..Clip::vertical() }).floating(Some(at)));
            self.music_cover(ui, t, "music.bar.cover", m.cover.as_ref(), 54.0);
            {
                let _texts = ui.element(&ElementDesc::new().id("music.bar.texts".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(2).clip(Clip::horizontal()));
                ui.text(&title, &text(t, 14, false));
                ui.text(&if by.is_empty() { format!("{} / {}", clock_text(position as u32), clock_text(duration as u32)) } else { by.clone() }, &text(t, 12, true));
                let fraction = if duration > 0.0 { (position / duration).clamp(0.0, 1.0) as f32 } else { 0.0 };
                let _track = ui.element(&ElementDesc::new().id("music.bar.track".into()).width(Sizing::Grow).height(Sizing::Fixed(3.0)).background(c(t.divider)));
                drop(ui.element(&ElementDesc::new().id("music.bar.fill".into()).width(Sizing::Percent(fraction)).height(Sizing::Grow).background(c(t.accent))));
            }
            let playing = state == State::Playing;
            if self.music_button(ui, t, "music.bar.prev", Icon::PlayerSkipBack, 32.0, false) {
                self.previous_song(&mut m, position, &mut go);
            }
            if self.music_button(ui, t, "music.bar.play", if playing { Icon::PlayerPause } else { Icon::PlayerPlay }, 40.0, false) {
                if state == State::Ended {
                    m.player.seek(0.0);
                }
                m.player.toggle();
            }
            if self.music_button(ui, t, "music.bar.next", Icon::PlayerSkipForward, 32.0, false) {
                go = self.next_in_list(&m).or_else(|| (m.queue.len() > 1).then_some(0));
            }
            if self.music_button(ui, t, "music.bar.expand", Icon::ArrowsMaximize, 30.0, false) {
                expand = true;
            }
            if self.music_button(ui, t, "music.bar.close", Icon::X, 30.0, false) {
                close = true;
            }
        }

        if collapse {
            m.expanded = false;
        }
        if expand {
            m.expanded = true;
        }
        if state == State::Playing || state == State::Opening || m.player.is_buffering() {
            ui.engine().request_redraw_after(Duration::from_millis(100));
        }
        if close {
            self.media.music = Some(m);
            self.drop_music();
            return;
        }
        match go {
            // The same song again: from the start, no fetch.
            Some(i) if i == m.index => {
                m.player.seek(0.0);
                m.player.play();
                self.media.music = Some(m);
            }
            Some(i) => {
                let (guild, queue) = (m.guild.clone(), m.queue.clone());
                self.media.music = Some(m);
                self.play_audio(&guild, queue, i);
            }
            None => self.media.music = Some(m),
        }
    }

    /// The song after this one: a random other one when shuffling, else the next, else (repeating the list) the first.
    fn next_in_list(&self, m: &MusicView) -> Option<usize> {
        let count = m.queue.len();
        if m.shuffle && count > 1 {
            let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos() as usize);
            // Never the same one again: a step of 1 to count-1 from here.
            return Some((m.index + 1 + seed % (count - 1)) % count);
        }
        if m.index + 1 < count {
            Some(m.index + 1)
        } else if m.repeat == Repeat::All && count > 0 {
            Some(0)
        } else {
            None
        }
    }

    /// Goes to the start of the song, or, near the start, to the one before.
    fn previous_song(&mut self, m: &mut MusicView, position: f64, go: &mut Option<usize>) {
        if position > RESTART_AFTER || m.index == 0 {
            m.player.seek(0.0);
        } else {
            *go = Some(m.index - 1);
        }
    }

    /// The seek bar with the time passed and the length on either side.
    fn music_seek(&mut self, ui: &mut Ui<'_>, t: &Theme, m: &mut MusicView, position: f64, duration: f64) {
        let _row = ui.element(&ElementDesc::new().id("music.seekrow".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        let shown = m.scrubbing.unwrap_or(position);
        ui.text(&clock_text(shown as u32), &text(t, 12, true));
        let style = SliderStyle { track: c(t.divider), fill: c(t.accent), thumb: c(t.text), thumb_hovered: c(t.text), thumb_dragging: c(t.accent), ..SliderStyle::default() };
        let config = SliderConfig { min: 0.0, max: duration.max(1.0), step: None, ..SliderConfig::default() };
        let state = self.sliders.entry("music.seek".to_owned()).or_default();
        let result = ui.slider(&ElementDesc::new().id("music.seek".into()).width(Sizing::Grow).height(Sizing::Fixed(24.0)), &config, &style, state, shown.min(duration.max(1.0)), &SliderInput::default(), duration > 0.0);
        if result.dragging {
            m.scrubbing = Some(result.value);
        }
        if result.committed {
            m.player.seek(result.value);
            m.scrubbing = None;
        }
        ui.text(&clock_text(duration as u32), &text(t, 12, true));
    }

    /// Repeat, previous, play and pause, next, and the speed.
    fn music_controls(&mut self, ui: &mut Ui<'_>, t: &Theme, m: &mut MusicView, state: State, position: f64, go: &mut Option<usize>) {
        let _row = ui.element(&ElementDesc::new().id("music.controls".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::center()));
        let repeat_icon = if m.repeat == Repeat::One { Icon::RepeatOnce } else { Icon::Repeat };
        if self.music_button(ui, t, "music.repeat", repeat_icon, 40.0, m.repeat != Repeat::Off) {
            m.repeat = match m.repeat {
                Repeat::Off => Repeat::All,
                Repeat::All => Repeat::One,
                Repeat::One => Repeat::Off,
            };
            m.player.set_looping(m.repeat == Repeat::One);
        }
        if self.music_button(ui, t, "music.prev", Icon::PlayerSkipBack, 44.0, false) {
            self.previous_song(m, position, go);
        }
        let playing = state == State::Playing;
        {
            let hot = ui.hovered("music.play");
            {
                let _button = ui.element(&ElementDesc::new().id("music.play".into()).width(Sizing::Fixed(56.0)).height(Sizing::Fixed(56.0)).background(c(if hot { t.success } else { t.accent })).corner_radius(CornerRadius::all(28.0)).align(ChildAlignment::center()).cursor(HAND));
                self.icons.draw(ui, "music.play.icon", if playing { Icon::PlayerPause } else { Icon::PlayerPlay }, t.accent_text, 28.0);
            }
            if ui.clicked("music.play") {
                if state == State::Ended {
                    m.player.seek(0.0);
                }
                m.player.toggle();
            }
        }
        if self.music_button(ui, t, "music.next", Icon::PlayerSkipForward, 44.0, false) {
            *go = self.next_in_list(m).or_else(|| (m.queue.len() > 1).then_some(0));
        }
        if self.music_button(ui, t, "music.shuffle", Icon::ArrowsShuffle, 40.0, m.shuffle) {
            m.shuffle = !m.shuffle;
        }
        let speed = m.player.speed();
        let label = if (speed - 1.0).abs() < 0.001 { "1x".to_owned() } else { format!("{speed}x") };
        {
            let hot = ui.hovered("music.speed");
            {
                let _button = ui.element(&ElementDesc::new().id("music.speed".into()).width(Sizing::Fixed(40.0)).height(Sizing::Fixed(40.0)).background(c(if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(20.0)).align(ChildAlignment::center()).cursor(HAND));
                ui.text(&label, &text(t, 13, false));
            }
            if ui.clicked("music.speed") {
                let at = SPEEDS.iter().position(|s| (*s - speed).abs() < 0.001).unwrap_or(0);
                m.player.set_speed(SPEEDS.get((at + 1) % SPEEDS.len()).copied().unwrap_or(1.0));
            }
        }
    }

    fn music_volume(&mut self, ui: &mut Ui<'_>, t: &Theme, m: &MusicView) {
        let _row = ui.element(&ElementDesc::new().id("music.volumerow".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        let muted = m.player.muted();
        if self.music_button(ui, t, "music.mute", if muted { Icon::VolumeOff } else { Icon::Volume }, 34.0, muted) {
            m.player.set_muted(!muted);
        }
        let style = SliderStyle { track: c(t.divider), fill: c(t.accent), thumb: c(t.text), thumb_hovered: c(t.text), thumb_dragging: c(t.accent), ..SliderStyle::default() };
        let config = SliderConfig { min: 0.0, max: 1.0, step: None, ..SliderConfig::default() };
        let state = self.sliders.entry("music.volume".to_owned()).or_default();
        let shown = if muted { 0.0 } else { f64::from(m.player.volume()) };
        let result = ui.slider(&ElementDesc::new().id("music.volume".into()).width(Sizing::Grow).height(Sizing::Fixed(24.0)), &config, &style, state, shown, &SliderInput::default(), true);
        if result.changed && (result.value - shown).abs() > 0.001 {
            m.player.set_volume(result.value as f32);
            m.player.set_muted(result.value <= 0.0);
        }
        ui.text(&format!("{}%", (shown * 100.0).round() as i32), &text(t, 12, true));
    }

    /// Where the sound goes: the device in use, and a list to move it to another.
    fn music_output(&mut self, ui: &mut Ui<'_>, t: &Theme, m: &mut MusicView) {
        let playing_on = m.player.output_name();
        {
            let _row = ui.element(&ElementDesc::new().id("music.outputrow".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            {
                let _label = ui.element(&ElementDesc::new().id("music.outputlabel".into()).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
                ui.text(&if playing_on.is_empty() { "No sound device".to_owned() } else { format!("Playing on {playing_on}") }, &text(t, 13, true));
            }
            if button(ui, t, "music.output", if m.choosing_output { "Done" } else { "Change" }, false) {
                m.choosing_output = !m.choosing_output;
                self.scan_sound();
            }
        }
        if m.choosing_output {
            self.scan_sound();
            let current = self.sound.settings.media.clone();
            for (i, (id, label)) in self.sound_choices(true, current.as_deref()).into_iter().enumerate() {
                if self.option_row(ui, t, &format!("music.output.{i}"), (&label, None), current == id, super::typography::OptionKind::Radio) && current != id {
                    m.player.set_output(id.clone(), self.sound.settings.media_speakers.channels());
                    // The song is out of `self.media.music` while it is drawn, so it was told above; this saves the choice and moves a video if one plays.
                    self.set_output(Bus::Media, id);
                }
            }
        }
    }
}

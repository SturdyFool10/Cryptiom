//! The video player: a video that is a message's attachment, or a file a link names, plays over the whole window, YouTube-style. Picture and sound are decoded
//! by FFmpeg (the `cryptiom-video` crate, which brings its own FFmpeg); this draws the picture and the controls.
//!
//! Controls: click the picture (or Space, K) to play and pause; the bar at the bottom seeks (click or drag, with the time under the pointer); the speaker mutes
//! and a slider sets the volume; speed from 0.25x to 2x; repeat; fullscreen (F, or a double click); the arrows and J and L seek 10 seconds, as does a click on the outer third of the picture, left or right; Up and Down change
//! the volume; M mutes; C toggles captions; 0 to 9 jump to a tenth of the way through; Escape leaves fullscreen, then closes. The controls fade after a moment while it
//! plays. The gear has speed, quality (how big the picture is made, lighter on a slow computer), captions (the file's text subtitle tracks) and the audio track. The
//! mini player keeps the video going in a corner of the window while the app is used.

use std::time::{Duration, Instant};

use cryptiom_video::{Player, SPEEDS, State};
use sturdy::MouseButton;
use sturdy::assets::{Asset, TextureColorSpace, TextureKind, TexturePixelFormat};
use sturdy::widgets::{SliderConfig, SliderInput, SliderStyle};

use super::previews::clock_text;
use super::*;

use cryptiom_constants::frontend::ui::view::videoplayer::CONTROLS_STAY;
use cryptiom_constants::frontend::ui::view::videoplayer::DOUBLE_CLICK;
use cryptiom_constants::frontend::ui::view::videoplayer::SKIP_SECONDS;
use cryptiom_constants::frontend::ui::view::videoplayer::SKIP_SHOWN;
use cryptiom_constants::frontend::ui::view::videoplayer::LOAD_LIMIT;

/// The picture the player draws: one texture the decoder's pictures are written into.
pub(super) struct VideoTexture {
    pub(super) asset: Asset,
    pub(super) handle: RendererTextureHandle,
    pub(super) width: u32,
    pub(super) height: u32,
}

/// The pages of the gear's menu.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Menu {
    Main,
    Speed,
    Quality,
    Captions,
    Audio,
    Output,
}

/// A video being played.
pub(super) struct VideoView {
    pub(super) player: Player,
    pub(super) name: String,
    pub(super) texture: Option<VideoTexture>,
    pub(super) last_motion: Instant,
    pub(super) last_pointer: Vec2,
    /// The page of the gear's menu that is open.
    pub(super) menu: Option<Menu>,
    /// In a corner of the window while the app is used, instead of over the whole of it.
    pub(super) mini: bool,
    /// The caption track last turned on, so the CC button can turn it on again.
    pub(super) last_captions: Option<usize>,
    /// While the seek bar is being dragged: where it will go, and whether it was playing.
    pub(super) scrubbing: Option<(f64, bool)>,
    /// The big play or pause mark that shows for a moment after a toggle: when, and what it is now.
    pub(super) flash: Option<(Instant, bool)>,
    pub(super) last_click: Option<Instant>,
    /// The last seek by a tap on a side of the picture: when, which side (true is the right), and how many seconds it has added up to.
    pub(super) skip: Option<(Instant, bool, u32)>,
    pub(super) fullscreen: bool,
    /// Opened small, in the corner, while there is nothing to show yet: it goes to the full player on its own once the first picture is here (or it fails).
    pub(super) auto_expand: bool,
    /// Paused by the layout (it was clipped away entirely), not by the person: it carries on when it is back.
    pub(super) auto_paused: bool,
}

/// A video being fetched: an attachment (its file id) or a file a link names (no id; the answer carries it).
#[derive(Clone)]
pub(super) struct VideoWait {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) web: bool,
}

fn speed_label(speed: f32) -> String {
    if (speed - 1.0).abs() < 0.001 { "Normal".to_owned() } else { format!("{speed}x") }
}

fn set_fullscreen(ui: &mut Ui<'_>, on: bool) {
    let mut engine = ui.engine();
    let id = engine.diagnostics().primary_window().map(|w| w.window_id);
    if let Some(id) = id {
        engine.set_window_mode(sturdy::render::SurfaceHandle::from_window_id(id), if on { sturdy::WindowMode::BorderlessFullscreen } else { sturdy::WindowMode::Windowed });
    }
}

/// Writes a decoded picture into the player's texture, making it (again) when there is none or the size changed.
pub(super) fn upload(ui: &mut Ui<'_>, texture: &mut Option<VideoTexture>, frame: &cryptiom_video::Frame) {
    upload_rgba(ui, texture, &frame.rgba, frame.width, frame.height);
}

/// Writes RGBA pixels into a texture, making it (again) when there is none or the size changed.
pub(super) fn upload_rgba(ui: &mut Ui<'_>, texture: &mut Option<VideoTexture>, rgba: &[u8], width: u32, height: u32) {
    let mut engine = ui.engine();
    let mut assets = engine.assets();
    if let Some(t) = texture.as_ref().filter(|t| t.width == width && t.height == height) {
        if let Err(e) = assets.update_texture(t.asset, rgba) {
            tracing::warn!(error = %e, "a picture of the video could not be shown");
        }
        return;
    }
    if let Some(old) = texture.take() {
        let _ = assets.unload(old.asset);
    }
    match assets.create_texture(rgba, width, height, TexturePixelFormat::Rgba8, TextureColorSpace::Srgb, TextureKind::ColorAlpha, "video", false, false) {
        Ok(asset) => match assets.texture_handle(asset) {
            Ok(handle) => *texture = Some(VideoTexture { asset, handle, width, height }),
            Err(e) => tracing::warn!(error = %e, "the video's picture has no texture"),
        },
        Err(e) => tracing::warn!(error = %e, "the video's picture could not be made"),
    }
}

impl ClientView {
    /// Starts playing a video whose bytes have arrived.
    pub(super) fn open_video(&mut self, bytes: Vec<u8>, name: &str) {
        let player = Player::open(bytes, self.audio.media.clone(), self.audio.media_speakers.channels());
        self.show_video(player, name);
    }

    /// Starts playing a video from the network as it arrives.
    pub(super) fn open_stream(&mut self, source: cryptiom_video::StreamSource, name: &str) {
        let player = Player::open_stream(source, self.audio.media.clone(), self.audio.media_speakers.channels());
        self.show_video(player, name);
    }

    /// Puts a player on screen: the one before it goes, and a song stops.
    fn show_video(&mut self, player: Player, name: &str) {
        self.video_wait = None;
        // One at a time: what was playing gives its texture back at the next frame.
        if let Some(old) = self.video.take()
            && let Some(texture) = old.texture
        {
            self.video_unload.push(texture.asset);
        }
        // Two sounds at once is not what anyone wants from pressing play: the song waits.
        if let Some(m) = &self.music {
            m.player.pause();
        }
        let now = Instant::now();
        self.video = Some(VideoView { player, name: name.to_owned(), texture: None, last_motion: now, last_pointer: Vec2::ZERO, menu: None, mini: true, last_captions: None, scrubbing: None, flash: None, last_click: None, skip: None, fullscreen: false, auto_expand: true, auto_paused: false });
    }

    /// Plays an attachment: fetched first if it is not here yet.
    pub(super) fn play_attachment(&mut self, guild: &str, file_id: &str, name: &str) {
        self.video_wait = Some(VideoWait { id: file_id.to_owned(), name: name.to_owned(), web: false });
        self.cmd(Command::FetchFile { guild: guild.to_owned(), file_id: file_id.to_owned() });
    }

    /// Plays a video file a link names: fetched from the website first (which learns this computer's address, as with any embed).
    pub(super) fn play_web_video(&mut self, url: &str, name: &str) {
        self.video_wait = Some(VideoWait { id: String::new(), name: name.to_owned(), web: true });
        self.video_loading = Some((url.to_owned(), Instant::now()));
        self.cmd(Command::WebVideo { url: url.to_owned() });
    }

    /// One icon button of the player, 40 px, round when hovered; true when clicked.
    fn video_button(&mut self, ui: &mut Ui<'_>, id: &str, icon: Icon, active: bool, t: &Theme) -> bool {
        let hot = ui.hovered(id);
        {
            let _button = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(40.0)).height(Sizing::Fixed(40.0)).background(Vec4::new(1.0, 1.0, 1.0, if hot { 0.18 } else { 0.0 })).corner_radius(CornerRadius::all(20.0)).align(ChildAlignment::center()).cursor(HAND));
            self.icons.draw(ui, &format!("{id}.icon"), icon, if active { t.accent } else { [1.0, 1.0, 1.0, 1.0] }, 22.0);
        }
        ui.clicked(id)
    }

    /// The player, drawn over the window (`z` is where it sits among the modals). Closes itself on Escape or its close button.
    pub(super) fn video_player(&mut self, ui: &mut Ui<'_>, t: &Theme, z: i16) {
        let window = ui.viewport_size();
        let Some(mut v) = self.video.take() else { return };
        let now = Instant::now();
        let state = v.player.state();
        let duration = v.player.duration();
        let playing = state == State::Playing;

        // A new picture, if one is due.
        if let Some(frame) = v.player.poll_frame() {
            upload(ui, &mut v.texture, &frame);
        }

        // The pointer and the keyboard.
        let pointer = ui.pointer_position();
        if (pointer - v.last_pointer).length() > 0.5 {
            v.last_pointer = pointer;
            v.last_motion = now;
        }
        let (down, pressed, released, keys) = {
            let engine = ui.engine();
            let input = engine.input();
            let key = |k: Key| input.key_just_pressed(k);
            let digit = [Key::Digit0, Key::Digit1, Key::Digit2, Key::Digit3, Key::Digit4, Key::Digit5, Key::Digit6, Key::Digit7, Key::Digit8, Key::Digit9].iter().position(|k| key(*k));
            (
                input.mouse_down(MouseButton::Left),
                input.mouse_just_pressed(MouseButton::Left),
                input.mouse_just_released(MouseButton::Left),
                (key(Key::Space) || key(Key::K), key(Key::Left), key(Key::Right), key(Key::J), key(Key::L), key(Key::Up), key(Key::Down), key(Key::M), key(Key::F), digit, key(Key::Home), key(Key::End), key(Key::C)),
            )
        };
        let (toggle, left, right, j, l, up, down_key, mute, full, digit, home, end, captions_key) = keys;
        let mut toggled = false;
        let mut want_mini = false;
        if captions_key {
            toggle_captions(&v.player, &mut v.last_captions);
        }
        if toggle {
            v.player.toggle();
            toggled = true;
        }
        if left {
            v.player.seek_by(-SKIP_SECONDS);
        }
        if right {
            v.player.seek_by(SKIP_SECONDS);
        }
        if j {
            v.player.seek_by(-10.0);
        }
        if l {
            v.player.seek_by(10.0);
        }
        if home {
            v.player.seek(0.0);
        }
        if end && duration > 0.0 {
            v.player.seek(duration - 0.1);
        }
        if let Some(d) = digit
            && duration > 0.0
        {
            v.player.seek(duration * d as f64 / 10.0);
        }
        if up {
            v.player.set_volume(v.player.volume() + 0.05);
            v.player.set_muted(false);
        }
        if down_key {
            v.player.set_volume(v.player.volume() - 0.05);
        }
        if mute {
            v.player.set_muted(!v.player.muted());
        }
        if left || right || j || l || up || down_key || toggle || mute || full || captions_key || digit.is_some() || home || end {
            v.last_motion = now;
        }
        let mut want_fullscreen = full;
        let mut close = false;
        if self.escape {
            if v.fullscreen {
                set_fullscreen(ui, false);
                v.fullscreen = false;
            } else {
                close = true;
            }
        }

        // The seek bar: a press on it starts a drag; where the pointer is, is where it will go; letting go seeks.
        if let Some((rect_pos, rect_size)) = ui.element_bounds("video.scrub") {
            let inside = pointer.x >= rect_pos.x && pointer.x <= rect_pos.x + rect_size.x && pointer.y >= rect_pos.y - 6.0 && pointer.y <= rect_pos.y + rect_size.y + 6.0;
            let fraction = ((pointer.x - rect_pos.x) / rect_size.x.max(1.0)).clamp(0.0, 1.0) as f64;
            if pressed && inside && duration > 0.0 {
                v.scrubbing = Some((fraction * duration, playing));
                v.player.pause();
            }
            if let Some((_, was_playing)) = v.scrubbing {
                if down {
                    v.scrubbing = Some((fraction * duration, was_playing));
                }
                if released {
                    if let Some((target, _)) = v.scrubbing.take() {
                        v.player.seek(target);
                    }
                    if was_playing {
                        v.player.play();
                    }
                }
            }
        }

        let over_controls = ui.hovered("video.bar") || ui.hovered("video.top") || v.menu.is_some();
        let visible = !playing || v.scrubbing.is_some() || over_controls || now.duration_since(v.last_motion) < CONTROLS_STAY;
        let shown_position = v.scrubbing.map_or_else(|| v.player.position(), |(target, _)| target);

        // The dark area, which takes the pointer and is what a click on the picture lands on.
        let mut at = Floating::new(FloatTarget::Root);
        at.element_attach_point = AttachPoint::LeftTop;
        at.parent_attach_point = AttachPoint::LeftTop;
        at.z_index = z;
        {
            let _scrim = ui.element(&ElementDesc::new().id("video".into()).width(Sizing::Fixed(window.x)).height(Sizing::Fixed(window.y)).background(Vec4::new(0.0, 0.0, 0.0, 1.0)).cursor(HAND).floating(Some(at)));
            // The picture, as large as fits, in the middle.
            if let Some(texture) = &v.texture {
                let k = (window.x / texture.width.max(1) as f32).min(window.y / texture.height.max(1) as f32);
                let size = Vec2::new(texture.width as f32 * k, texture.height as f32 * k);
                let mut place = Floating::new(FloatTarget::Parent);
                place.element_attach_point = AttachPoint::CenterCenter;
                place.parent_attach_point = AttachPoint::CenterCenter;
                place.capture_pointer = false;
                place.z_index = 1;
                ui.image(&ElementDesc::new().id("video.picture".into()).width(Sizing::Fixed(size.x.max(1.0))).height(Sizing::Fixed(size.y.max(1.0))).floating(Some(place)), texture.handle);
            }
            // What it is doing, in the middle: opening, buffering, failed, or the mark of a play or pause just now.
            let mut middle = Floating::new(FloatTarget::Parent);
            middle.element_attach_point = AttachPoint::CenterCenter;
            middle.parent_attach_point = AttachPoint::CenterCenter;
            middle.capture_pointer = false;
            middle.z_index = 2;
            let message = match state {
                State::Failed => Some(v.player.error().unwrap_or_else(|| "This video could not be played.".to_owned())),
                State::Opening => Some("Opening...".to_owned()),
                _ if v.player.is_buffering() => Some("Loading...".to_owned()),
                _ => None,
            };
            if let Some(message) = message {
                let _m = ui.element(&ElementDesc::new().id("video.message".into()).width(Sizing::Fixed(420.0)).height(Sizing::Fit).padding(Padding::all(12)).background(Vec4::new(0.0, 0.0, 0.0, 0.7)).corner_radius(CornerRadius::all(8.0)).align(ChildAlignment::center()).floating(Some(middle)));
                ui.text(&message, &TextStyle { color: Vec4::ONE, font_size: 15, ..TextStyle::default() });
            } else if let Some((at, now_playing)) = v.flash.filter(|(at, _)| now.duration_since(*at) < Duration::from_millis(450)) {
                let fade = 1.0 - now.duration_since(at).as_secs_f32() / 0.45;
                let _m = ui.element(&ElementDesc::new().id("video.flash".into()).width(Sizing::Fixed(76.0)).height(Sizing::Fixed(76.0)).background(Vec4::new(0.0, 0.0, 0.0, 0.6 * fade)).corner_radius(CornerRadius::all(38.0)).align(ChildAlignment::center()).floating(Some(middle)));
                self.icons.draw(ui, "video.flash.icon", if now_playing { Icon::PlayerPlay } else { Icon::PlayerPause }, [1.0, 1.0, 1.0, fade], 36.0);
            }
            // The captions, above the controls.
            if v.player.subtitle_track().is_some()
                && let Some(words) = v.player.caption()
            {
                let mut cap = Floating::new(FloatTarget::Parent);
                cap.element_attach_point = AttachPoint::CenterBottom;
                cap.parent_attach_point = AttachPoint::CenterBottom;
                cap.offset = Vec2::new(0.0, if visible { -112.0 } else { -36.0 });
                cap.capture_pointer = false;
                cap.z_index = 2;
                let style = TextStyle { color: Vec4::ONE, font_size: 22, ..TextStyle::default() };
                let width = ui.measure_text(&style, &words).x.ceil().min(window.x * 0.8) + 24.0;
                let _cap = ui.element(&ElementDesc::new().id("video.caption".into()).width(Sizing::Fixed(width)).height(Sizing::Fit).padding(Padding::symmetric(12, 6)).background(Vec4::new(0.0, 0.0, 0.0, 0.72)).corner_radius(CornerRadius::all(6.0)).floating(Some(cap)));
                ui.text(&words, &style);
            }
            if visible {
                // The top: its name, and the way out.
                let mut top = Floating::new(FloatTarget::Parent);
                top.element_attach_point = AttachPoint::LeftTop;
                top.parent_attach_point = AttachPoint::LeftTop;
                top.z_index = 3;
                {
                    let _top = ui.element(&ElementDesc::new().id("video.top".into()).width(Sizing::Grow).height(Sizing::Fixed(56.0)).direction(Direction::LeftToRight).padding(Padding::symmetric(16, 8)).child_gap(8).background(Vec4::new(0.0, 0.0, 0.0, 0.5)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).floating(Some(top)));
                    {
                        let _name = ui.element(&ElementDesc::new().id("video.name".into()).width(Sizing::Grow).height(Sizing::Fit));
                        ui.text(&v.name, &TextStyle { color: Vec4::ONE, font_size: 16, wrap: sturdy::ui::TextWrap::None, ..TextStyle::default() });
                    }
                    close |= self.video_button(ui, "video.close", Icon::X, false, t);
                }
                // The bottom: the seek bar, and the buttons.
                let mut bottom = Floating::new(FloatTarget::Parent);
                bottom.element_attach_point = AttachPoint::LeftBottom;
                bottom.parent_attach_point = AttachPoint::LeftBottom;
                bottom.z_index = 3;
                {
                    let _bar = ui.element(&ElementDesc::new().id("video.bar".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding { left: 16, right: 16, top: 6, bottom: 8 }).child_gap(2).background(Vec4::new(0.0, 0.0, 0.0, 0.62)).floating(Some(bottom)));
                    self.video_seek_bar(ui, t, &v, shown_position, duration);
                    {
                        let _row = ui.element(&ElementDesc::new().id("video.row".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(4).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                        if self.video_button(ui, "video.play", if playing { Icon::PlayerPause } else { Icon::PlayerPlay }, false, t) {
                            v.player.toggle();
                            toggled = true;
                        }
                        if self.video_button(ui, "video.mute", if v.player.muted() || v.player.volume() <= 0.001 { Icon::VolumeOff } else { Icon::Volume }, false, t) {
                            v.player.set_muted(!v.player.muted());
                        }
                        {
                            let style = SliderStyle { track: Vec4::new(1.0, 1.0, 1.0, 0.3), fill: c(t.accent), thumb: Vec4::ONE, thumb_hovered: Vec4::ONE, thumb_dragging: c(t.accent), ..SliderStyle::default() };
                            let config = SliderConfig { min: 0.0, max: 1.0, step: Some(0.01), ..SliderConfig::default() };
                            let shown = if v.player.muted() { 0.0 } else { f64::from(v.player.volume()) };
                            let state = self.sliders.entry("video.volume".to_owned()).or_default();
                            let result = ui.slider(&ElementDesc::new().id("video.volume".into()).width(Sizing::Fixed(84.0)).height(Sizing::Fixed(24.0)), &config, &style, state, shown, &SliderInput::default(), true);
                            if (result.value - shown).abs() > 0.0005 {
                                v.player.set_volume(result.value as f32);
                                v.player.set_muted(false);
                            }
                        }
                        ui.text(&format!("  {} / {}", clock_text(shown_position as u32), if duration > 0.0 { clock_text(duration as u32) } else { "--:--".to_owned() }), &TextStyle { color: Vec4::ONE, font_size: 13, ..TextStyle::default() });
                        {
                            let _gap = ui.element(&ElementDesc::new().id("video.gap".into()).width(Sizing::Grow).height(Sizing::Fixed(1.0)));
                        }
                        if self.video_button(ui, "video.loop", Icon::Repeat, v.player.looping(), t) {
                            v.player.set_looping(!v.player.looping());
                        }
                        // Captions on or off, when the file has text subtitles.
                        let can_caption = v.player.info().is_some_and(|i| i.subtitle_tracks.iter().any(|t| t.supported));
                        if can_caption && self.video_button(ui, "video.cc", Icon::BadgeCc, v.player.subtitle_track().is_some(), t) {
                            toggle_captions(&v.player, &mut v.last_captions);
                        }
                        // The gear: speed, quality, captions, audio track.
                        if self.video_button(ui, "video.gear", Icon::Settings, v.menu.is_some(), t) {
                            v.menu = if v.menu.is_some() { None } else { Some(Menu::Main) };
                        }
                        if self.video_button(ui, "video.mini", Icon::PictureInPicture, false, t) {
                            want_mini = true;
                        }
                        if self.video_button(ui, "video.fullscreen", if v.fullscreen { Icon::ArrowsMinimize } else { Icon::ArrowsMaximize }, false, t) {
                            want_fullscreen = true;
                        }
                    }
                }
                if v.menu.is_some() {
                    if ui.clicked_outside("video.menu") && !ui.hovered("video.gear") {
                        v.menu = None;
                    }
                    self.video_menu(ui, &mut v);
                }
            }
            // A click on the picture plays or pauses it; two in a row on the middle go fullscreen. Two in a row on the left or right third (a double tap, on a touch
            // screen) go back or forward 10 seconds, and more taps on the same side while its mark shows add 10 more each.
            let side = ui.element_bounds("video").map(|(at, size)| (v.last_pointer.x - at.x) / size.x.max(1.0)).filter(|x| !(1.0 / 3.0..=2.0 / 3.0).contains(x)).map(|x| x > 0.5);
            if ui.clicked("video") && !over_controls {
                let double = v.last_click.is_some_and(|at| now.duration_since(at) < DOUBLE_CLICK);
                let chain = side.is_some_and(|forward| v.skip.is_some_and(|(at, was, _)| was == forward && now.duration_since(at) < SKIP_SHOWN));
                if let Some(forward) = side.filter(|_| double || chain) {
                    // The first tap of the pair played or paused it: that is undone.
                    if !chain {
                        v.player.toggle();
                    }
                    v.player.seek_by(if forward { SKIP_SECONDS } else { -SKIP_SECONDS });
                    let before = v.skip.filter(|(at, was, _)| *was == forward && now.duration_since(*at) < SKIP_SHOWN).map_or(0, |(_, _, total)| total);
                    v.skip = Some((now, forward, before + SKIP_SECONDS as u32));
                    v.last_click = None;
                    v.last_motion = now;
                } else if double {
                    want_fullscreen = true;
                    v.last_click = None;
                } else {
                    v.player.toggle();
                    toggled = true;
                    v.last_click = Some(now);
                }
            }
            // The mark of a seek by tap: the third it went to lights up, with the seconds added up.
            if let Some((at, forward, total)) = v.skip.filter(|(at, ..)| now.duration_since(*at) < SKIP_SHOWN)
                && let Some((_, size)) = ui.element_bounds("video")
            {
                let fade = 1.0 - now.duration_since(at).as_secs_f32() / SKIP_SHOWN.as_secs_f32();
                let mut place = Floating::new(FloatTarget::Parent);
                let corner = if forward { AttachPoint::RightCenter } else { AttachPoint::LeftCenter };
                place.element_attach_point = corner;
                place.parent_attach_point = corner;
                place.capture_pointer = false;
                place.z_index = 2;
                let (width, height) = ((size.x / 3.0).max(80.0), size.y.max(80.0));
                let _mark = ui.element(&ElementDesc::new().id("video.skip".into()).width(Sizing::Fixed(width)).height(Sizing::Fixed(height)).direction(Direction::TopToBottom).child_gap(6).background(Vec4::new(1.0, 1.0, 1.0, 0.14 * fade)).corner_radius(CornerRadius::all((width / 2.0).min(height / 2.0))).align(ChildAlignment::center()).floating(Some(place)));
                self.icons.draw(ui, "video.skip.icon", if forward { Icon::ChevronRight } else { Icon::ChevronLeft }, [1.0, 1.0, 1.0, fade], 34.0);
                ui.text(&format!("{total} seconds"), &TextStyle { color: Vec4::new(1.0, 1.0, 1.0, fade), font_size: 14, ..TextStyle::default() });
            }
        }
        if toggled {
            v.flash = Some((now, v.player.state() == State::Playing || v.player.state() == State::Opening));
        }
        if want_fullscreen {
            v.fullscreen = !v.fullscreen;
            set_fullscreen(ui, v.fullscreen);
        }
        // To a corner of the window: out of fullscreen, and the app is usable again.
        if want_mini {
            if v.fullscreen {
                v.fullscreen = false;
                set_fullscreen(ui, false);
            }
            v.mini = true;
            v.menu = None;
        }
        // The app draws only when something changes: while it plays (or loads) the next frame is asked for, and a shown control fades on time.
        if playing || state == State::Opening || v.player.is_buffering() {
            ui.engine().request_redraw_after(Duration::from_millis(16));
        } else if visible && (v.flash.is_some() || v.skip.is_some_and(|(at, ..)| now.duration_since(at) < SKIP_SHOWN)) {
            ui.engine().request_redraw_after(Duration::from_millis(33));
        }
        if close {
            if v.fullscreen {
                set_fullscreen(ui, false);
            }
            if let Some(texture) = v.texture.take() {
                let mut engine = ui.engine();
                let _ = engine.assets().unload(texture.asset);
            }
            return;
        }
        self.video = Some(v);
    }

    /// The seek bar: a thin track that thickens under the pointer, its played part, a round handle, and the time under the pointer.
    fn video_seek_bar(&mut self, ui: &mut Ui<'_>, t: &Theme, v: &VideoView, position: f64, duration: f64) {
        let hot = ui.hovered("video.scrub") || v.scrubbing.is_some();
        let fraction = if duration > 0.0 { (position / duration).clamp(0.0, 1.0) as f32 } else { 0.0 };
        let _scrub = ui.element(&ElementDesc::new().id("video.scrub".into()).width(Sizing::Grow).height(Sizing::Fixed(18.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
        {
            let _track = ui.element(&ElementDesc::new().id("video.track".into()).width(Sizing::Grow).height(Sizing::Fixed(if hot { 6.0 } else { 3.0 })).background(Vec4::new(1.0, 1.0, 1.0, 0.3)).corner_radius(CornerRadius::all(3.0)));
            let _fill = ui.element(&ElementDesc::new().id("video.fill".into()).width(Sizing::Percent(fraction)).height(Sizing::Grow).background(c(t.accent)).corner_radius(CornerRadius::all(3.0)));
            if hot {
                let mut handle = Floating::new(FloatTarget::Parent);
                handle.element_attach_point = AttachPoint::CenterCenter;
                handle.parent_attach_point = AttachPoint::RightCenter;
                handle.capture_pointer = false;
                handle.z_index = 1;
                drop(ui.element(&ElementDesc::new().id("video.handle".into()).width(Sizing::Fixed(14.0)).height(Sizing::Fixed(14.0)).background(c(t.accent)).corner_radius(CornerRadius::all(7.0)).floating(Some(handle))));
            }
        }
        // The time under the pointer, above it.
        if hot && duration > 0.0 {
            let (target, left) = match (ui.element_bounds("video.scrub"), v.scrubbing) {
                (Some((pos, size)), None) => ((((ui.pointer_position().x - pos.x) / size.x.max(1.0)).clamp(0.0, 1.0) as f64 * duration), pos.x + size.x * ((ui.pointer_position().x - pos.x) / size.x.max(1.0)).clamp(0.0, 1.0)),
                (Some((pos, size)), Some((target, _))) => (target, pos.x + size.x * (target / duration) as f32),
                _ => return,
            };
            let mut tip = Floating::new(FloatTarget::Parent);
            tip.element_attach_point = AttachPoint::CenterBottom;
            tip.parent_attach_point = AttachPoint::LeftTop;
            tip.offset = Vec2::new(left - ui.element_bounds("video.scrub").map_or(0.0, |(p, _)| p.x), -6.0);
            tip.capture_pointer = false;
            tip.z_index = 2;
            let _tip = ui.element(&ElementDesc::new().id("video.tip".into()).width(Sizing::Fit).height(Sizing::Fit).padding(Padding::symmetric(8, 3)).background(Vec4::new(0.0, 0.0, 0.0, 0.85)).corner_radius(CornerRadius::all(4.0)).floating(Some(tip)));
            ui.text(&clock_text(target as u32), &TextStyle { color: Vec4::ONE, font_size: 12, ..TextStyle::default() });
        }
    }

    /// Gets rid of the video: its texture is given back and the player stops.
    pub(super) fn drop_video(&mut self, ui: &mut Ui<'_>) {
        self.video_loading = None;
        if let Some(mut v) = self.video.take() {
            if v.fullscreen {
                set_fullscreen(ui, false);
            }
            if let Some(texture) = v.texture.take() {
                let mut engine = ui.engine();
                let _ = engine.assets().unload(texture.asset);
            }
        }
    }

    /// One row of the gear's menu: a name, what it is now (or a check), and a mark that it opens a page.
    fn menu_row(&mut self, ui: &mut Ui<'_>, id: &str, label: &str, value: &str, checked: bool, opens: bool) -> bool {
        let hot = ui.hovered(id);
        {
            let _row = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(34.0)).direction(Direction::LeftToRight).child_gap(8).padding(Padding::symmetric(10, 0)).background(Vec4::new(1.0, 1.0, 1.0, if hot { 0.12 } else { 0.0 })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
            if checked {
                self.icons.draw(ui, &format!("{id}.check"), Icon::Check, [1.0, 1.0, 1.0, 1.0], 16.0);
            } else {
                let _pad = ui.element(&ElementDesc::new().id(format!("{id}.pad")).width(Sizing::Fixed(16.0)).height(Sizing::Fixed(16.0)));
            }
            {
                let _name = ui.element(&ElementDesc::new().id(format!("{id}.name")).width(Sizing::Grow).height(Sizing::Fit));
                ui.text(label, &TextStyle { color: Vec4::ONE, font_size: 14, wrap: sturdy::ui::TextWrap::None, ..TextStyle::default() });
            }
            if !value.is_empty() {
                ui.text(value, &TextStyle { color: Vec4::new(1.0, 1.0, 1.0, 0.65), font_size: 13, wrap: sturdy::ui::TextWrap::None, ..TextStyle::default() });
            }
            if opens {
                self.icons.draw(ui, &format!("{id}.more"), Icon::ChevronRight, [1.0, 1.0, 1.0, 0.65], 16.0);
            }
        }
        ui.clicked(id)
    }

    /// The gear's menu, above its button: a main page, and a page each for speed, quality, captions and the audio track.
    fn video_menu(&mut self, ui: &mut Ui<'_>, v: &mut VideoView) {
        let Some(page) = v.menu else { return };
        let info = v.player.info().unwrap_or_default();
        let mut card = Floating::new(FloatTarget::Element("video.gear".into()));
        card.element_attach_point = AttachPoint::RightBottom;
        card.parent_attach_point = AttachPoint::RightTop;
        card.offset = Vec2::new(0.0, -10.0);
        card.z_index = 4;
        let _card = ui.element(&ElementDesc::new().id("video.menu".into()).width(Sizing::Fixed(290.0)).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(6)).child_gap(2).background(Vec4::new(0.08, 0.08, 0.1, 0.96)).corner_radius(CornerRadius::all(10.0)).floating(Some(card)));
        let speed = v.player.speed();
        let captions = v.player.subtitle_track().and_then(|i| info.subtitle_tracks.iter().find(|t| t.index == i)).map(|t| t.label.clone());
        let audio = info.audio_tracks.iter().find(|t| t.index == v.player.audio_track()).map(|t| t.label.clone());
        if page != Menu::Main {
            let title = match page {
                Menu::Speed => "Playback speed",
                Menu::Quality => "Quality",
                Menu::Captions => "Subtitles",
                Menu::Audio => "Audio track",
                Menu::Output => "Sound output",
                Menu::Main => "",
            };
            let hot = ui.hovered("video.menu.back");
            {
                let _back = ui.element(&ElementDesc::new().id("video.menu.back".into()).width(Sizing::Grow).height(Sizing::Fixed(36.0)).direction(Direction::LeftToRight).child_gap(8).padding(Padding::symmetric(8, 0)).background(Vec4::new(1.0, 1.0, 1.0, if hot { 0.12 } else { 0.0 })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
                self.icons.draw(ui, "video.menu.back.icon", Icon::ChevronLeft, [1.0, 1.0, 1.0, 1.0], 18.0);
                ui.text(title, &TextStyle { color: Vec4::ONE, font_size: 14, ..TextStyle::default() });
            }
            if ui.clicked("video.menu.back") {
                v.menu = Some(Menu::Main);
                return;
            }
        }
        match page {
            Menu::Main => {
                if self.menu_row(ui, "video.menu.speed", "Playback speed", &speed_label(speed), false, true) {
                    v.menu = Some(Menu::Speed);
                }
                // Only when the video offers other sizes (a video from the network does; a file is one size).
                if info.renditions.len() > 1 && self.menu_row(ui, "video.menu.quality", "Quality", info.renditions.get(v.player.rendition()).map_or("", String::as_str), false, true) {
                    v.menu = Some(Menu::Quality);
                }
                if !info.subtitle_tracks.is_empty() && self.menu_row(ui, "video.menu.captions", "Subtitles", captions.as_deref().unwrap_or("Off"), false, true) {
                    v.menu = Some(Menu::Captions);
                }
                if info.audio_tracks.len() > 1 && self.menu_row(ui, "video.menu.audio", "Audio track", audio.as_deref().unwrap_or(""), false, true) {
                    v.menu = Some(Menu::Audio);
                }
                let playing_on = v.player.output_name();
                if self.menu_row(ui, "video.menu.output", "Sound output", if playing_on.is_empty() { "No sound device" } else { &playing_on }, false, true) {
                    self.scan_sound();
                    v.menu = Some(Menu::Output);
                }
                if !info.decoder.is_empty() {
                    ui.text(&format!("  Decoded by: {}  ·  {}x{}", info.decoder, info.width, info.height), &TextStyle { color: Vec4::new(1.0, 1.0, 1.0, 0.5), font_size: 12, ..TextStyle::default() });
                }
            }
            Menu::Speed => {
                for (i, option) in SPEEDS.iter().copied().enumerate() {
                    if self.menu_row(ui, &format!("video.menu.speed.{i}"), &speed_label(option), "", (option - speed).abs() < 0.001, false) {
                        v.player.set_speed(option);
                        v.menu = None;
                    }
                }
            }
            Menu::Quality => {
                for (i, label) in info.renditions.iter().enumerate() {
                    if self.menu_row(ui, &format!("video.menu.quality.{i}"), label, "", v.player.rendition() == i, false) {
                        v.player.select_rendition(i);
                        v.menu = None;
                    }
                }
            }
            Menu::Captions => {
                if self.menu_row(ui, "video.menu.captions.off", "Off", "", v.player.subtitle_track().is_none(), false) {
                    v.player.select_subtitle(None);
                    v.menu = None;
                }
                for track in &info.subtitle_tracks {
                    let label = if track.supported { track.label.clone() } else { format!("{} (pictures, not supported)", track.label) };
                    if self.menu_row(ui, &format!("video.menu.captions.{}", track.index), &label, "", v.player.subtitle_track() == Some(track.index), false) && track.supported {
                        v.player.select_subtitle(Some(track.index));
                        v.last_captions = Some(track.index);
                        v.menu = None;
                    }
                }
                if v.player.captions_loading() {
                    ui.text("  Reading the captions...", &TextStyle { color: Vec4::new(1.0, 1.0, 1.0, 0.6), font_size: 12, ..TextStyle::default() });
                }
            }
            Menu::Output => {
                self.scan_sound();
                let current = self.audio.media.clone();
                for (i, (id, label)) in self.sound_choices(true, current.as_deref()).into_iter().enumerate() {
                    if self.menu_row(ui, &format!("video.menu.output.{i}"), &label, "", current == id, false) {
                        if current != id {
                            // The player is out of `self.video` while it is drawn, so it is told here; the setting is saved and any other player follows.
                            v.player.set_output(id.clone(), self.audio.media_speakers.channels());
                            self.set_output(cryptiom_client_model::audio::Bus::Media, id);
                        }
                        v.menu = None;
                    }
                }
            }
            Menu::Audio => {
                for track in &info.audio_tracks {
                    if self.menu_row(ui, &format!("video.menu.audio.{}", track.index), &track.label, &track.codec, v.player.audio_track() == track.index, false) {
                        v.player.select_audio(track.index);
                        v.menu = None;
                    }
                }
            }
        }
    }

    /// Gives up on a web video that is loading when Escape is pressed or it has taken too long, putting its card back as it was.
    fn loading_watch(&mut self, ui: &mut Ui<'_>) -> bool {
        let Some((_, since)) = self.video_loading.clone() else { return false };
        let late = since.elapsed() > LOAD_LIMIT;
        if self.escape || late {
            if late {
                self.notify(cryptiom_notify::Severity::Error, "That video did not start in time, so it was given up on.");
            }
            self.video_wait = None;
            self.video_loading = None;
            self.drop_video(ui);
            return true;
        }
        ui.engine().request_redraw_after(Duration::from_millis(100));
        false
    }

    /// While the video is being fetched: a small card in the corner, so the window stays usable; the small player replaces it as soon as there is a player.
    fn video_wait_card(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(wait) = self.video_wait.clone() else { return };
        let mut at = Floating::new(FloatTarget::Root);
        at.element_attach_point = AttachPoint::RightBottom;
        at.parent_attach_point = AttachPoint::RightBottom;
        at.offset = Vec2::new(-16.0, -16.0);
        at.z_index = UiLayer::Dropdown.z(40);
        let mut cancel = false;
        {
            let _card = ui.element(&ElementDesc::new().id("video.wait".into()).width(Sizing::Fixed(380.0)).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::all(12)).child_gap(12).background(c(t.raised)).border(Border::all(c(t.divider), 1)).corner_radius(CornerRadius::all(10.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).floating(Some(at)));
            {
                let _text = ui.element(&ElementDesc::new().id("video.wait.text".into()).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
                ui.text(&format!("Getting {}...", wait.name), &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 14, false) });
            }
            cancel = button(ui, t, "video.cancel", "Cancel", false) || cancel;
        }
        if cancel {
            self.video_wait = None;
        }
        ui.engine().request_redraw_after(Duration::from_millis(100));
    }

    /// The small player in a corner of the window, over the app (which stays usable). It plays on while the app is used; the picture pauses and plays with a
    /// click, and its buttons make it big again or close it.
    pub(super) fn video_mini(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        // Textures of videos that were replaced.
        if !self.video_unload.is_empty() {
            let mut engine = ui.engine();
            let mut assets = engine.assets();
            for asset in std::mem::take(&mut self.video_unload) {
                let _ = assets.unload(asset);
            }
        }
        // Another video was asked for while one played in the corner: that one goes.
        if self.video_wait.is_some() && self.video.as_ref().is_some_and(|v| v.mini) {
            self.drop_video(ui);
        }
        // A web video that is loading shows in its own card, in place of its thumbnail; a long wait, or Escape, gives it up.
        if self.video_loading.is_some() && self.loading_watch(ui) {
            return;
        }
        let Some(mut v) = self.video.take() else {
            // Nothing to draw for a web video (its card shows it); a video of a message gets a small card in the corner.
            if self.video_loading.is_none() {
                self.video_wait_card(ui, t);
            }
            return;
        };
        if !v.mini {
            self.video = Some(v);
            return;
        }
        let state = v.player.state();
        if let Some(frame) = v.player.poll_frame() {
            upload(ui, &mut v.texture, &frame);
        }
        // Loading, and so with no controls (nothing to lock anyone into): until there is a picture, then the full player takes over. One that cannot play is put away,
        // with the reason in a notification, instead of being opened.
        if v.auto_expand {
            if state == State::Failed {
                let why = v.player.error().unwrap_or_else(|| "it could not be played".to_owned());
                self.notify(cryptiom_notify::Severity::Error, format!("That video could not be played: {why}"));
                self.video = Some(v);
                self.video_loading = None;
                self.drop_video(ui);
                return;
            }
            if v.texture.is_some() || v.player.info().is_some_and(|i| i.height == 0) {
                v.auto_expand = false;
                v.mini = false;
                v.last_motion = Instant::now();
                self.video_loading = None;
                self.video = Some(v);
                ui.engine().request_redraw_after(Duration::from_millis(16));
                return;
            }
            if self.video_loading.is_some() {
                // Decoding goes on; nothing is drawn here.
                self.video = Some(v);
                ui.engine().request_redraw_after(Duration::from_millis(33));
                return;
            }
        }
        let (width, height) = (380.0f32, 214.0f32);
        let mut at = Floating::new(FloatTarget::Root);
        at.element_attach_point = AttachPoint::RightBottom;
        at.parent_attach_point = AttachPoint::RightBottom;
        at.offset = Vec2::new(-16.0, -16.0);
        at.z_index = UiLayer::Dropdown.z(40);
        let hot = ui.hovered("video.mini");
        let (mut expand, mut toggle) = (false, false);
        let close;
        {
            let _box = ui.element(&ElementDesc::new().id("video.mini".into()).width(Sizing::Fixed(width)).height(Sizing::Fixed(height)).background(Vec4::new(0.0, 0.0, 0.0, 1.0)).corner_radius(CornerRadius::all(10.0)).border(Border::all(c(t.divider), 1)).clip(Clip { follow_corners: true, ..Clip::vertical() }).cursor(HAND).floating(Some(at)));
            if let Some(texture) = &v.texture {
                let k = (width / texture.width.max(1) as f32).min(height / texture.height.max(1) as f32);
                let mut place = Floating::new(FloatTarget::Parent);
                place.element_attach_point = AttachPoint::CenterCenter;
                place.parent_attach_point = AttachPoint::CenterCenter;
                place.capture_pointer = false;
                place.z_index = 1;
                ui.image(&ElementDesc::new().id("video.mini.picture".into()).width(Sizing::Fixed((texture.width as f32 * k).max(1.0))).height(Sizing::Fixed((texture.height as f32 * k).max(1.0))).floating(Some(place)), texture.handle);
            }
            if state == State::Failed || state == State::Opening || v.player.is_buffering() {
                let mut middle = Floating::new(FloatTarget::Parent);
                middle.element_attach_point = AttachPoint::CenterCenter;
                middle.parent_attach_point = AttachPoint::CenterCenter;
                middle.capture_pointer = false;
                middle.z_index = 2;
                let _m = ui.element(&ElementDesc::new().id("video.mini.message".into()).width(Sizing::Fit).height(Sizing::Fit).padding(Padding::all(8)).background(Vec4::new(0.0, 0.0, 0.0, 0.7)).corner_radius(CornerRadius::all(6.0)).floating(Some(middle)));
                ui.text(&if state == State::Failed { "Could not play".to_owned() } else { "Loading...".to_owned() }, &TextStyle { color: Vec4::ONE, font_size: 13, ..TextStyle::default() });
            }
            // A thin line of how far it has played, along the bottom.
            let fraction = if v.player.duration() > 0.0 { (v.player.position() / v.player.duration()).clamp(0.0, 1.0) as f32 } else { 0.0 };
            let mut line = Floating::new(FloatTarget::Parent);
            line.element_attach_point = AttachPoint::LeftBottom;
            line.parent_attach_point = AttachPoint::LeftBottom;
            line.capture_pointer = false;
            line.z_index = 3;
            {
                let _track = ui.element(&ElementDesc::new().id("video.mini.track".into()).width(Sizing::Grow).height(Sizing::Fixed(3.0)).background(Vec4::new(1.0, 1.0, 1.0, 0.3)).floating(Some(line)));
                drop(ui.element(&ElementDesc::new().id("video.mini.fill".into()).width(Sizing::Percent(fraction)).height(Sizing::Grow).background(c(t.accent))));
            }
            // The close button is always at the top right; the way back to the full player and the play mark show under the pointer.
            {
                let mut top = Floating::new(FloatTarget::Parent);
                top.element_attach_point = AttachPoint::RightTop;
                top.parent_attach_point = AttachPoint::RightTop;
                top.offset = Vec2::new(-6.0, 6.0);
                top.z_index = 4;
                let _bar = ui.element(&ElementDesc::new().id("video.mini.bar".into()).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(2).background(Vec4::new(0.0, 0.0, 0.0, 0.6)).corner_radius(CornerRadius::all(20.0)).floating(Some(top)));
                if hot {
                    expand = self.video_button(ui, "video.mini.expand", Icon::ArrowsMaximize, false, t);
                }
                close = self.video_button(ui, "video.mini.close", Icon::X, false, t);
            }
            if hot {
                let mut middle = Floating::new(FloatTarget::Parent);
                middle.element_attach_point = AttachPoint::CenterCenter;
                middle.parent_attach_point = AttachPoint::CenterCenter;
                middle.capture_pointer = false;
                middle.z_index = 3;
                let playing = state == State::Playing;
                let _m = ui.element(&ElementDesc::new().id("video.mini.state".into()).width(Sizing::Fixed(48.0)).height(Sizing::Fixed(48.0)).background(Vec4::new(0.0, 0.0, 0.0, 0.55)).corner_radius(CornerRadius::all(24.0)).align(ChildAlignment::center()).floating(Some(middle)));
                self.icons.draw(ui, "video.mini.state.icon", if playing { Icon::PlayerPause } else { Icon::PlayerPlay }, [1.0, 1.0, 1.0, 1.0], 24.0);
            }
            if ui.clicked("video.mini") && !ui.hovered("video.mini.bar") {
                toggle = true;
            }
        }
        if toggle {
            v.player.toggle();
            v.auto_paused = false;
        }
        // A video the layout has clipped away entirely (the window shrunk past it) stops, and carries on when it is back. Only the layout counts, not whether it is seen.
        let clipped = clipped_away(ui, "video.mini");
        if clipped && state == State::Playing {
            v.player.pause();
            v.auto_paused = true;
        } else if !clipped && v.auto_paused {
            v.auto_paused = false;
            if state == State::Paused {
                v.player.play();
            }
        }
        if expand {
            v.mini = false;
            v.auto_expand = false;
        }
        if state == State::Playing || state == State::Opening || v.player.is_buffering() {
            ui.engine().request_redraw_after(Duration::from_millis(16));
        }
        if close {
            self.video = Some(v);
            self.drop_video(ui);
            return;
        }
        self.video = Some(v);
    }
}

/// Whether the element's laid-out box lies wholly outside the window (as of the last layout). An element not laid out yet is not clipped.
fn clipped_away(ui: &Ui<'_>, id: &str) -> bool {
    let window = ui.viewport_size();
    ui.element_bounds(id).is_some_and(|(at, size)| at.x >= window.x || at.y >= window.y || at.x + size.x <= 0.0 || at.y + size.y <= 0.0)
}

/// Turns captions off if they are on; else on, with the track last used or the first one that can be shown.
fn toggle_captions(player: &Player, last: &mut Option<usize>) {
    if player.subtitle_track().is_some() {
        player.select_subtitle(None);
        return;
    }
    let pick = player.info().and_then(|i| last.filter(|l| i.subtitle_tracks.iter().any(|t| t.index == *l && t.supported)).or_else(|| i.subtitle_tracks.iter().find(|t| t.supported).map(|t| t.index)));
    if let Some(track) = pick {
        player.select_subtitle(Some(track));
        *last = Some(track);
    }
}

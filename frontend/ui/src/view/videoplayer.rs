//! The video player: a video that is a message's attachment, or a file a link names, plays over the whole window, YouTube-style. Picture and sound are decoded
//! by FFmpeg (the `frontend-video` crate, which brings its own FFmpeg); this draws the picture and the controls.
//!
//! Controls: click the picture (or Space, K) to play and pause; the bar at the bottom seeks (click or drag, with the time under the pointer); the speaker mutes
//! and a slider sets the volume; speed from 0.25x to 2x; repeat; fullscreen (F, or a double click); the arrows and J and L seek 10 seconds, as does a click on the outer third of the picture, left or right; Up and Down change
//! the volume; M mutes; C toggles captions; 0 to 9 jump to a tenth of the way through; Escape leaves fullscreen, then closes. The controls fade after a moment while it
//! plays. The gear has speed, quality (how big the picture is made, lighter on a slow computer), captions (the file's text subtitle tracks) and the audio track. The
//! mini player keeps the video going in a corner of the window while the app is used.

use std::time::{Duration, Instant};

use frontend_video::{Player, SPEEDS, State};
use sturdy::MouseButton;
use sturdy::assets::{Asset, TextureColorSpace, TextureKind, TexturePixelFormat};
use sturdy::widgets::{SliderConfig, SliderInput, SliderStyle};

use super::previews::clock_text;
use super::*;

use constants::frontend::ui::view::videoplayer::CONTROLS_STAY;
use constants::frontend::ui::view::videoplayer::DOUBLE_CLICK;
use constants::frontend::ui::view::videoplayer::SKIP_SECONDS;
use constants::frontend::ui::view::videoplayer::SKIP_SHOWN;
use constants::frontend::ui::view::videoplayer::LOAD_LIMIT;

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
pub(super) fn upload(ui: &mut Ui<'_>, texture: &mut Option<VideoTexture>, frame: &frontend_video::Frame) {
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

mod controls;
mod menu;
mod mini;

use self::controls::Wants;

impl ClientView {
    /// Starts playing a video whose bytes have arrived.
    pub(super) fn open_video(&mut self, bytes: Vec<u8>, name: &str) {
        let player = Player::open(bytes, self.sound.settings.media.clone(), self.sound.settings.media_speakers.channels());
        self.show_video(player, name);
    }

    /// Starts playing a video from the network as it arrives.
    pub(super) fn open_stream(&mut self, source: frontend_video::StreamSource, name: &str) {
        let player = Player::open_stream(source, self.sound.settings.media.clone(), self.sound.settings.media_speakers.channels());
        self.show_video(player, name);
    }

    /// Puts a player on screen: the one before it goes, and a song stops.
    fn show_video(&mut self, player: Player, name: &str) {
        self.media.video_wait = None;
        // One at a time: what was playing gives its texture back at the next frame.
        if let Some(old) = self.media.video.take()
            && let Some(texture) = old.texture
        {
            self.media.video_unload.push(texture.asset);
        }
        // Two sounds at once is not what anyone wants from pressing play: the song waits.
        if let Some(m) = &self.media.music {
            m.player.pause();
        }
        let now = Instant::now();
        self.media.video = Some(VideoView { player, name: name.to_owned(), texture: None, last_motion: now, last_pointer: Vec2::ZERO, menu: None, mini: true, last_captions: None, scrubbing: None, flash: None, last_click: None, skip: None, fullscreen: false, auto_expand: true, auto_paused: false });
    }

    /// Plays an attachment: fetched first if it is not here yet.
    pub(super) fn play_attachment(&mut self, guild: &str, file_id: &str, name: &str) {
        self.media.video_wait = Some(VideoWait { id: file_id.to_owned(), name: name.to_owned(), web: false });
        self.cmd(Command::FetchFile { guild: guild.to_owned(), file_id: file_id.to_owned() });
    }

    /// Plays a video file a link names: fetched from the website first (which learns this computer's address, as with any embed).
    pub(super) fn play_web_video(&mut self, url: &str, name: &str) {
        self.media.video_wait = Some(VideoWait { id: String::new(), name: name.to_owned(), web: true });
        self.media.video_loading = Some((url.to_owned(), Instant::now()));
        self.cmd(Command::WebVideo { url: url.to_owned() });
    }

    /// The player, drawn over the window (`z` is where it sits among the modals). Closes itself on Escape or its close button.
    pub(super) fn video_player(&mut self, ui: &mut Ui<'_>, t: &Theme, z: i16) {
        let window = ui.viewport_size();
        let Some(mut v) = self.media.video.take() else { return };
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
        let mut wants = Wants::default();
        let mouse = self.video_keys(ui, &mut v, &mut wants, now, duration);
        self.video_scrub(ui, &mut v, mouse, pointer, duration, playing);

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
            self.video_picture(ui, &v, window);
            self.video_status(ui, &v, state, now);
            self.video_caption(ui, &v, window, visible);
            if visible {
                self.video_top(ui, t, &v, &mut wants);
                self.video_bottom(ui, t, &mut v, &mut wants, playing, shown_position, duration);
                self.video_menu_open(ui, &mut v);
            }
            self.video_taps(ui, &mut v, &mut wants, now, over_controls);
            self.video_skip_mark(ui, &v, now);
        }
        self.video_finish(ui, v, wants, now, state, playing, visible);
    }

    /// Gets rid of the video: its texture is given back and the player stops.
    pub(super) fn drop_video(&mut self, ui: &mut Ui<'_>) {
        self.media.video_loading = None;
        if let Some(mut v) = self.media.video.take() {
            if v.fullscreen {
                set_fullscreen(ui, false);
            }
            if let Some(texture) = v.texture.take() {
                let mut engine = ui.engine();
                let _ = engine.assets().unload(texture.asset);
            }
        }
    }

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

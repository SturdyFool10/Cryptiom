//! The camera in a call: the pictures of the people who have one on, and the page that sets how this computer's is used.
//!
//! A picture lives in memory and on a texture and nowhere else: it is replaced by the next one, and let go of (the texture unloaded, the pixels wiped) when the camera goes
//! off, the person leaves, or the call ends.

use client_model::app::{CallPicture, CameraOffers, TEST_CAMERA_FACE, VideoAbilities};
use client_model::video::{EncoderPreference, Engine, MAX_KBPS, MIN_KBPS, Mode, Resolution, Video};

use super::videoplayer::{VideoTexture, upload_rgba};
use super::typography::OptionKind;
use super::*;

/// One person's picture on the screen: the texture, and the newest picture not yet put on it.
#[derive(Default)]
pub(super) struct FaceTexture {
    texture: Option<VideoTexture>,
    pending: Option<CallPicture>,
    /// Their camera is off (or they are gone): the texture is unloaded at the next frame.
    gone: bool,
}

impl FaceTexture {
    /// The size of the picture on the texture, when there is one.
    pub(super) fn texture_size(&self) -> Option<(f32, f32)> {
        self.texture.as_ref().filter(|_| !self.gone).map(|x| (x.width as f32, x.height as f32))
    }

    /// The texture and its size, when there is a picture.
    pub(super) fn texture_handle(&self) -> Option<(RendererTextureHandle, f32, f32)> {
        self.texture.as_ref().filter(|_| !self.gone).map(|x| (x.handle, x.width as f32, x.height as f32))
    }
}

/// How wide a tile is next to the width it is drawn at, at the most: a tall tile would push the call buttons off the sidebar.
const TILE_MAX_HEIGHT: f32 = 170.0;

impl ClientView {
    /// New pictures arrived, and the list of everyone who has one on screen now.
    pub(super) fn faces_arrived(&mut self, fresh: Vec<CallPicture>, present: Vec<String>) {
        for picture in fresh {
            if picture.account == TEST_CAMERA_FACE {
                self.camera.test_arrivals.push_back(std::time::Instant::now());
                self.camera.test_full = picture.full;
            }
            let face = self.camera.faces.entry(picture.account.clone()).or_default();
            face.gone = false;
            face.pending = Some(picture);
        }
        for (account, face) in &mut self.camera.faces {
            if !present.contains(account) {
                face.gone = true;
                face.pending = None;
            }
        }
    }

    /// Whether the window is the one in use. Heard from the engine's window events, listened for from the first frame.
    pub(super) fn window_in_use(&mut self, ui: &mut Ui<'_>) -> bool {
        use std::sync::atomic::Ordering;
        use sturdy::input_events::{EventType, ListenerOptions, Propagation};
        if !self.inputs.window_events_heard {
            self.inputs.window_events_heard = true;
            let active = self.inputs.window_active.clone();
            let mut engine = ui.engine();
            let mut bus = engine.input_events();
            let _ = bus.add_listener(
                &[EventType::WindowFocusGained, EventType::WindowFocusLost, EventType::WindowMinimized, EventType::WindowRestored, EventType::WindowHidden, EventType::WindowShown],
                ListenerOptions::default(),
                move |event| {
                    match EventType::from_u16(event.kind) {
                        Some(EventType::WindowFocusGained | EventType::WindowRestored | EventType::WindowShown) => active.store(true, Ordering::Relaxed),
                        Some(EventType::WindowFocusLost | EventType::WindowMinimized | EventType::WindowHidden) => active.store(false, Ordering::Relaxed),
                        _ => {}
                    }
                    Propagation::Continue
                },
            );
        }
        self.inputs.window_active.load(Ordering::Relaxed)
    }

    /// Once a frame: a window that is not in use shows no pictures of cameras and has the camera test off (it starts again when the window is back and the page is still there).
    pub(super) fn camera_focus_tend(&mut self, ui: &mut Ui<'_>) {
        let active = self.window_in_use(ui);
        if !active && self.camera.testing {
            self.camera.testing = false;
            self.camera.test_paused = true;
            self.cmd(Command::TestCamera { on: false });
        }
    }

    /// The call ended: everything is let go of at the next frame.
    pub(super) fn faces_end(&mut self) {
        for (account, face) in &mut self.camera.faces {
            if account != TEST_CAMERA_FACE {
                face.gone = true;
                face.pending = None;
            }
        }
    }

    /// Once a frame: puts new pictures on their textures and unloads those that are done with.
    pub(super) fn faces_tend(&mut self, ui: &mut Ui<'_>) {
        let active = self.window_in_use(ui);
        for face in self.camera.faces.values_mut() {
            // Not drawn, so not put on a texture: the newest picture waits for the window to come back.
            if let Some(p) = face.pending.take_if(|_| active) {
                upload_rgba(ui, &mut face.texture, p.rgba.rgba(), p.width, p.height);
            }
        }
        let done: Vec<String> = self.camera.faces.iter().filter(|(_, f)| f.gone).map(|(a, _)| a.clone()).collect();
        for account in done {
            if let Some(texture) = self.camera.faces.remove(&account).and_then(|f| f.texture) {
                let mut engine = ui.engine();
                let _ = engine.assets().unload(texture.asset);
            }
        }
    }

    /// Whether a picture of a call (a camera's, called by the account, or a stream's, with `stream.` before it) is of this device's own person.
    fn is_my_face(&self, face: &str) -> bool {
        let account = face.strip_prefix(super::call_screen::STREAM_PREFIX).unwrap_or(face);
        self.is_me(account)
    }

    /// The pictures of the call controls: only what comes from this device (its own camera, and its own stream), one under the other, each with its person's name. Other people's
    /// are on the voice screen and in the call's tiles, not in the controls. Nothing is drawn when this device sends none.
    pub(super) fn call_pictures(&mut self, ui: &mut Ui<'_>, t: &Theme, width: f32) {
        let accounts: Vec<String> = self.camera.faces.iter().filter(|(a, f)| a.as_str() != TEST_CAMERA_FACE && f.texture.is_some() && !f.gone && self.is_my_face(a)).map(|(a, _)| a.clone()).collect();
        for account in accounts {
            let Some((handle, w, h)) = self.camera.faces.get(&account).and_then(|f| f.texture.as_ref()).map(|x| (x.handle, x.width as f32, x.height as f32)) else { continue };
            let k = (width / w).min(TILE_MAX_HEIGHT / h);
            let name = self.person_name(&account);
            let id = format!("call.face.{account}");
            let _tile = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(2).align(ChildAlignment::new(AlignX::Center, AlignY::Top)));
            ui.image(&ElementDesc::new().id(format!("{id}.picture")).width(Sizing::Fixed((w * k).max(1.0))).height(Sizing::Fixed((h * k).max(1.0))).corner_radius(CornerRadius::all(6.0)), handle);
            ui.text(&name, &text(t, 11, true));
            // The picture changes on its own: the window is drawn again soon.
            ui.engine().request_redraw_after(self.camera.settings.picture_pace());
        }
    }

    /// The name to show for a person in a call: what the call already shows, or their short id.
    fn person_name(&self, account: &str) -> String {
        self.calls.call
            .as_ref()
            .and_then(|c| self.snapshot.guild(&c.guild).and_then(|g| g.channels.iter().find(|ch| ch.id == c.channel)))
            .and_then(|ch| ch.participants.iter().find(|p| p.account == account))
            .map(|p| if p.name.is_empty() { short(&p.account) } else { p.name.clone() })
            .unwrap_or_else(|| "You".to_owned())
    }

    /// The camera is on or off (asks the app; the call's snapshot says when it is).
    pub(super) fn set_camera(&mut self, on: bool) {
        self.cmd(Command::SetCamera { on });
    }

    /// The settings changed: they are kept, and the app is told (a camera already on keeps what it started with).
    pub(super) fn video_changed(&self) {
        self.save_settings();
        self.cmd(Command::SetVideo { video: self.camera.settings.clone() });
        // A camera being tried starts over with the new settings, so what is shown is always what is set.
        if self.camera.testing {
            self.cmd(Command::TestCamera { on: true });
        }
    }

    /// Settings, Camera and video.
    pub(super) fn video_page(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Camera and video", &text(t, 26, false));
        self.camera.test_seen = true;
        ui.text("Video in a call is encrypted for the people in the call before it leaves this computer, and is never saved: each picture is kept only until the next one replaces it.", &text(t, 13, true));
        if self.camera.abilities.is_none() && !self.camera.probing {
            self.camera.probing = true;
            self.cmd(Command::ProbeVideo);
        }
        if self.camera.probing {
            ui.text("Looking for cameras and ways of encoding video...", &text(t, 13, true));
        } else if button(ui, t, "video.refresh", "Look again", false) {
            self.camera.abilities = None;
        }
        let abilities = self.camera.abilities.clone().unwrap_or_default();
        self.group(ui, t, ("video.camera", "Camera"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.video_camera(ui, t, &abilities));
        self.group(ui, t, ("video.encoding", "Encoding"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.video_encoding(ui, t, &abilities));
        self.group(ui, t, ("video.quality", "Picture quality"), 1, false, |this: &mut Self, ui: &mut Ui<'_>| this.video_quality(ui, t));
    }

    fn video_camera(&mut self, ui: &mut Ui<'_>, t: &Theme, abilities: &VideoAbilities) {
        if let Some(e) = &abilities.error {
            ui.text(e, &TextStyle { color: c(t.danger), font_size: 12, ..TextStyle::default() });
        } else if abilities.cameras.is_empty() && !self.camera.probing {
            ui.text("No camera was found on this computer.", &text(t, 13, true));
        }
        let mut labels = vec!["The first one found".to_owned()];
        labels.extend(abilities.cameras.iter().map(|(_, name)| name.clone()));
        let selected = self.camera.settings.camera.as_ref().and_then(|id| abilities.cameras.iter().position(|(c, _)| c == id)).map_or(0, |i| i + 1);
        self.describe("Which camera a call uses when you turn yours on.");
        if let Some(i) = self.choice_by(ui, t, "video.camera.pick", "Camera", &labels, selected) {
            self.camera.settings.camera = i.checked_sub(1).and_then(|i| abilities.cameras.get(i)).map(|(id, _)| id.clone());
            self.video_changed();
        }
        self.camera_test_controls(ui, t);
        let steady = self.camera.settings.steady_fps;
        if self.option_row(ui, t, "video.steady", ("Keep the frame rate steady in dim light", Some("Many cameras slow down in dim light to let more of it in, so a camera set to 60 frames a second may give 28. This asks the camera not to, and the picture is darker and grainier where there is little light. Not every camera can do it. Either way, what you get is the camera's real rate, up to the one set.")), steady, OptionKind::Checkbox) {
            self.camera.settings.steady_fps = !steady;
            self.video_changed();
        }
        let on = self.camera.settings.mirror_preview;
        if self.option_row(ui, t, "video.mirror", ("Show my own picture mirrored", Some("Like a mirror: left is left. Only your own picture is flipped; the others see you as the camera does.")), on, OptionKind::Checkbox) {
            self.camera.settings.mirror_preview = !on;
            self.video_changed();
        }
    }

    fn video_encoding(&mut self, ui: &mut Ui<'_>, t: &Theme, abilities: &VideoAbilities) {
        let prefs = [EncoderPreference::Hardware, EncoderPreference::Software];
        let labels: Vec<String> = prefs.iter().map(|p| p.label().to_owned()).collect();
        let selected = prefs.iter().position(|p| *p == self.camera.settings.encoder).unwrap_or(0);
        self.describe("Hardware encoding uses the graphics card (or the video engine of the processor) and leaves the processor free for the call and everything else; software uses the processor. Whichever is not preferred is still used when the preferred one cannot do a format.");
        if let Some(i) = self.choice_by(ui, t, "video.engine", "Prefer", &labels, selected)
            && let Some(p) = prefs.get(i).copied()
        {
            self.camera.settings.encoder = p;
            self.video_changed();
        }
        ui.text("Formats, best first. The first one that starts is used; turn off any you do not want.", &text(t, 13, true));
        let order = self.camera.settings.format_order();
        for (n, format) in order.iter().copied().enumerate() {
            let used = self.camera.settings.formats.contains(&format);
            let works = |e: Engine| abilities.works.iter().find(|(f, en, _)| *f == format && *en == e).map(|(_, _, ok)| *ok);
            let status = match (works(Engine::Hardware), works(Engine::Software)) {
                (Some(true), Some(true)) => "hardware and software",
                (Some(true), _) => "hardware",
                (_, Some(true)) => "software",
                (None, None) => "not checked yet",
                _ => "does not start on this computer",
            };
            let _row = ui.element(&ElementDesc::new().id(format!("video.format.{n}.row")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            if self.option_row(ui, t, &format!("video.format.{n}"), (&format!("{} ({status})", format.label()), Some(format.hint())), used, OptionKind::Checkbox) {
                self.camera.settings.set_format_used(format, !used);
                self.video_changed();
            }
            if n > 0 && button(ui, t, &format!("video.format.{n}.up"), "Up", false) {
                self.camera.settings.move_format(format, true);
                self.video_changed();
            }
            if n + 1 < order.len() && button(ui, t, &format!("video.format.{n}.down"), "Down", false) {
                self.camera.settings.move_format(format, false);
                self.video_changed();
            }
        }
        let plan: Vec<String> = self.camera.settings.plan().iter().map(|(f, e)| format!("{} ({})", f.label(), if *e == Engine::Hardware { "hardware" } else { "software" })).collect();
        ui.text(&format!("Tried in this order: {}", plan.join(", then ")), &text(t, 12, true));
    }

    fn video_quality(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        // Every size at every frame rate in one list: the tallest picture first, and among those the fastest.
        // What the chosen camera offers (the first one when none is chosen); everything until it has said.
        let abilities = self.camera.abilities.clone().unwrap_or_default();
        let camera = self.camera.settings.camera.clone().or_else(|| abilities.cameras.first().map(|(id, _)| id.clone()));
        let offers = camera.and_then(|id| abilities.modes.iter().find(|(c, _)| *c == id).map(|(_, o)| o.clone()));
        let (modes, current, any_size) = match &offers {
            Some(CameraOffers::AnySize { min, max }) => (self.camera.settings.modes_in_range(*min, *max), self.camera.settings.mode_wide(), Some((*min, *max))),
            Some(CameraOffers::Modes(native)) => (self.camera.settings.modes_supported(native), self.camera.settings.mode(), None),
            None => (self.camera.settings.modes_listed(), self.camera.settings.mode(), None),
        };
        // A setting the camera cannot do (from before it was asked, or from another camera) becomes the nearest one it can.
        if offers.is_some() && !modes.contains(&current)
            && let Some(m) = self.camera.settings.nearest_in(&modes)
        {
            self.camera.settings.set_mode(m);
            self.video_changed();
        }
        let current = if offers.is_some() && !modes.contains(&current) { modes.first().copied().unwrap_or(current) } else { current };
        let labels: Vec<String> = modes.iter().map(|m| m.label()).collect();
        let selected = modes.iter().position(|m| *m == current).unwrap_or(0);
        self.describe("How big the picture you send is and how many pictures a second, from what your camera says it can do (a size is never bigger than the camera makes). Taller and faster is sharper and smoother and takes more of your connection and your computer.");
        if let Some(i) = self.choice_by(ui, t, "video.mode", "Size and frame rate", &labels, selected)
            && let Some(m) = modes.get(i).copied().filter(|m: &Mode| *m != current)
        {
            self.camera.settings.set_mode(m);
            self.video_changed();
        }
        if let Some((min, max)) = any_size {
            self.custom_size_controls(ui, t, min, max, current.fps);
        }
        let kbps = self.slider_setting(ui, t, "video.kbps", "Bitrate", Some("How much of your connection the picture may use, in kilobits per second. 0 chooses it from the size and the frame rate."), (0.0, f64::from(MAX_KBPS)), 100.0, f64::from(self.camera.settings.kbps), &|v| if v < 1.0 { "Automatic".to_owned() } else { format!("{v:.0} kbit/s") });
        let kbps = if kbps < f64::from(MIN_KBPS) { 0 } else { kbps.round() as u32 };
        if kbps != self.camera.settings.kbps {
            self.camera.settings.kbps = kbps;
            self.video_changed();
        }
    }
}

impl ClientView {
    /// The button that turns the camera on to try it, and what it sees.
    fn camera_test_controls(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        self.describe("Turns the camera on here, outside any call, so you can see what it sends at the size and frame rate below. Nothing is sent or kept; it stops when you leave this page.");
        // Back in use after the test was paused: it goes on.
        if self.camera.test_paused && self.window_in_use(ui) {
            self.camera.test_paused = false;
            self.camera.testing = true;
            self.cmd(Command::TestCamera { on: true });
        }
        let label = if self.camera.testing { "Stop testing the camera" } else { "Test the camera" };
        if button(ui, t, "video.test", label, !self.camera.testing) {
            self.camera.testing = !self.camera.testing;
            self.cmd(Command::TestCamera { on: self.camera.testing });
        }
        if !self.camera.testing {
            return;
        }
        // A tenth of the window's height at the most, whatever size the picture is.
        let tall = (ui.viewport_size().y * 0.1).max(48.0);
        match self.camera.faces.get(TEST_CAMERA_FACE).and_then(|f| f.texture.as_ref()).map(|x| (x.handle, x.width as f32, x.height as f32)) {
            Some((handle, w, h)) => {
                let k = tall / h;
                ui.image(&ElementDesc::new().id("video.test.picture".into()).width(Sizing::Fixed((w * k).max(1.0))).height(Sizing::Fixed(tall)).corner_radius(CornerRadius::all(6.0)), handle);
            }
            None => ui.text("Starting the camera...", &text(t, 13, true)),
        }
        // What is being shown: the size and rate that are set, and what the camera really gives.
        let now = std::time::Instant::now();
        while self.camera.test_arrivals.front().is_some_and(|at| now.duration_since(*at) > std::time::Duration::from_secs(1)) {
            self.camera.test_arrivals.pop_front();
        }
        let (fw, fh) = self.camera.test_full;
        let size = if fw > 0 { format!("{fw}\u{d7}{fh}") } else { "...".to_owned() };
        ui.text(&format!("Set: {}. Showing {size} at {} fps.", self.camera.settings.mode_wide().label_or_plain(&self.camera.settings), self.camera.test_arrivals.len()), &text(t, 12, true));
        // The picture changes on its own: the window is drawn again soon.
        ui.engine().request_redraw_after(self.camera.settings.picture_pace());
    }
}

impl ClientView {
    /// A camera that takes any size also takes the one the person types: width and height, kept inside what it takes.
    fn custom_size_controls(&mut self, ui: &mut Ui<'_>, t: &Theme, min: (u32, u32), max: (u32, u32), fps: u8) {
        ui.text(&format!("Or a size of your own, from {}\u{d7}{} to {}\u{d7}{}:", min.0.max(2), min.1.max(2), max.0, max.1), &text(t, 13, true));
        let (mut go, _row) = (false, ui.element(&ElementDesc::new().id("video.custom.row".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center))));
        go |= self.field(ui, t, "video.custom.w", "Width", false);
        go |= self.field(ui, t, "video.custom.h", "Height", false);
        if button(ui, t, "video.custom.use", "Use this size", false) || go {
            let (w, h) = (self.value("video.custom.w").trim().parse::<u32>().ok(), self.value("video.custom.h").trim().parse::<u32>().ok());
            match w.zip(h).and_then(|(w, h)| Video::custom_size(w, h, min, max)) {
                Some(size) => {
                    self.camera.settings.set_mode(Mode { resolution: Resolution::nearest(size.1), fps, size: Some(size) });
                    self.video_changed();
                    self.error = None;
                }
                None => self.error = Some("Type a width and a height in pixels, as numbers.".into()),
            }
        }
    }
}

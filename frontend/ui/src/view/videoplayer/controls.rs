//! The player's controls: the keys, the seek bar, what is drawn over the picture, and what a click does.

use super::*;

/// What the frame asked for, to be done once it is drawn.
#[derive(Default)]
pub(super) struct Wants {
    /// Play or pause was pressed (the middle of the picture shows a mark for it).
    pub(super) toggled: bool,
    pub(super) fullscreen: bool,
    /// To a corner of the window.
    pub(super) mini: bool,
    pub(super) close: bool,
}

impl ClientView {
    /// One icon button of the player, 40 px, round when hovered; true when clicked.
    pub(super) fn video_button(&mut self, ui: &mut Ui<'_>, id: &str, icon: Icon, active: bool, t: &Theme) -> bool {
        let hot = ui.hovered(id);
        {
            let _button = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(40.0)).height(Sizing::Fixed(40.0)).background(Vec4::new(1.0, 1.0, 1.0, if hot { 0.18 } else { 0.0 })).corner_radius(CornerRadius::all(20.0)).align(ChildAlignment::center()).cursor(HAND));
            self.icons.draw(ui, &format!("{id}.icon"), icon, if active { t.accent } else { [1.0, 1.0, 1.0, 1.0] }, 22.0);
        }
        ui.clicked(id)
    }

    /// The keyboard: what it asks of the player. Gives what the left button of the mouse did this frame, as (down, pressed, released).
    pub(super) fn video_keys(&mut self, ui: &mut Ui<'_>, v: &mut VideoView, wants: &mut Wants, now: Instant, duration: f64) -> (bool, bool, bool) {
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
        if captions_key {
            toggle_captions(&v.player, &mut v.last_captions);
        }
        if toggle {
            v.player.toggle();
            wants.toggled = true;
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
        wants.fullscreen = full;
        if self.inputs.escape {
            if v.fullscreen {
                set_fullscreen(ui, false);
                v.fullscreen = false;
            } else {
                wants.close = true;
            }
        }
        (down, pressed, released)
    }

    /// The seek bar: a press on it starts a drag; where the pointer is, is where it will go; letting go seeks.
    pub(super) fn video_scrub(&self, ui: &mut Ui<'_>, v: &mut VideoView, mouse: (bool, bool, bool), pointer: Vec2, duration: f64, playing: bool) {
        let (down, pressed, released) = mouse;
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
    }

    /// The picture, as large as fits, in the middle.
    pub(super) fn video_picture(&self, ui: &mut Ui<'_>, v: &VideoView, window: Vec2) {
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
    }

    /// What it is doing, in the middle: opening, buffering, failed, or the mark of a play or pause just now.
    pub(super) fn video_status(&mut self, ui: &mut Ui<'_>, v: &VideoView, state: State, now: Instant) {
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
    }

    /// The captions, above the controls.
    pub(super) fn video_caption(&self, ui: &mut Ui<'_>, v: &VideoView, window: Vec2, visible: bool) {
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
    }

    /// The top: its name, and the way out.
    pub(super) fn video_top(&mut self, ui: &mut Ui<'_>, t: &Theme, v: &VideoView, wants: &mut Wants) {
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
            wants.close |= self.video_button(ui, "video.close", Icon::X, false, t);
        }
    }

    /// The bottom: the seek bar, and the buttons.
    pub(super) fn video_bottom(&mut self, ui: &mut Ui<'_>, t: &Theme, v: &mut VideoView, wants: &mut Wants, playing: bool, shown_position: f64, duration: f64) {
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
                    wants.toggled = true;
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
                    wants.mini = true;
                }
                if self.video_button(ui, "video.fullscreen", if v.fullscreen { Icon::ArrowsMinimize } else { Icon::ArrowsMaximize }, false, t) {
                    wants.fullscreen = true;
                }
            }
        }
    }

    /// The gear's menu, closed by a click anywhere else.
    pub(super) fn video_menu_open(&mut self, ui: &mut Ui<'_>, v: &mut VideoView) {
        if v.menu.is_some() {
            if ui.clicked_outside("video.menu") && !ui.hovered("video.gear") {
                v.menu = None;
            }
            self.video_menu(ui, v);
        }
    }

    /// A click on the picture plays or pauses it; two in a row on the middle go fullscreen. Two in a row on the left or right third (a double tap, on a touch
    /// screen) go back or forward 10 seconds, and more taps on the same side while its mark shows add 10 more each.
    pub(super) fn video_taps(&mut self, ui: &mut Ui<'_>, v: &mut VideoView, wants: &mut Wants, now: Instant, over_controls: bool) {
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
                wants.fullscreen = true;
                v.last_click = None;
            } else {
                v.player.toggle();
                wants.toggled = true;
                v.last_click = Some(now);
            }
        }
    }

    /// The mark of a seek by tap: the third it went to lights up, with the seconds added up.
    pub(super) fn video_skip_mark(&mut self, ui: &mut Ui<'_>, v: &VideoView, now: Instant) {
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

    /// What the frame asked for, done: the mark of a play or pause, fullscreen, the corner, the next frame, and closing. Puts the player back unless it closed.
    pub(super) fn video_finish(&mut self, ui: &mut Ui<'_>, mut v: VideoView, wants: Wants, now: Instant, state: State, playing: bool, visible: bool) {
        if wants.toggled {
            v.flash = Some((now, v.player.state() == State::Playing || v.player.state() == State::Opening));
        }
        if wants.fullscreen {
            v.fullscreen = !v.fullscreen;
            set_fullscreen(ui, v.fullscreen);
        }
        // To a corner of the window: out of fullscreen, and the app is usable again.
        if wants.mini {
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
        if wants.close {
            if v.fullscreen {
                set_fullscreen(ui, false);
            }
            if let Some(texture) = v.texture.take() {
                let mut engine = ui.engine();
                let _ = engine.assets().unload(texture.asset);
            }
            return;
        }
        self.media.video = Some(v);
    }

    /// The seek bar: a thin track that thickens under the pointer, its played part, a round handle, and the time under the pointer.
    pub(super) fn video_seek_bar(&mut self, ui: &mut Ui<'_>, t: &Theme, v: &VideoView, position: f64, duration: f64) {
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
}

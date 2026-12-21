//! The image viewer: a picture in a message, clicked, opens over the whole window with room to look at it. The wheel zooms toward the pointer, dragging
//! moves the picture, a double click goes between fitting the window and one pixel to a pixel, and the buttons (and + - 0 on the keyboard) do the same.
//! A click on the dark area, or Escape, closes it.

use std::time::Instant;

use sturdy::MouseButton;

use super::*;

use constants::frontend::ui::view::viewer::MAX_SCALE;
use constants::frontend::ui::view::viewer::MIN_ZOOM;
use constants::frontend::ui::view::viewer::DOUBLE_CLICK;
use constants::frontend::ui::view::viewer::CLICK_SLOP;
use constants::frontend::ui::view::viewer::KEEP_IN_VIEW;

/// The picture being looked at, and how it is shown.
pub(super) struct ImageViewer {
    guild: String,
    file_id: String,
    name: String,
    /// 1 is the picture fitted to the window; more is bigger.
    zoom: f32,
    /// How far the middle of the picture is from the middle of the window, in pixels.
    offset: Vec2,
    /// Where a drag began: the pointer then, and the offset then.
    drag: Option<(Vec2, Vec2)>,
    /// Where the button went down, until it comes up.
    press: Option<Vec2>,
    last_click: Option<Instant>,
}

impl ImageViewer {
    pub(super) fn new(guild: &str, file_id: &str, name: &str) -> Self {
        Self { guild: guild.to_owned(), file_id: file_id.to_owned(), name: name.to_owned(), zoom: 1.0, offset: Vec2::ZERO, drag: None, press: None, last_click: None }
    }
}

/// How much the picture is shrunk to fit the window with a margin for the buttons: at most 1, so a small picture is not blown up until it is asked to be.
fn fit_scale(window: Vec2, picture: (u32, u32)) -> f32 {
    let (w, h) = (picture.0.max(1) as f32, picture.1.max(1) as f32);
    ((window.x * 0.94) / w).min((window.y * 0.82) / h).min(1.0)
}

impl ImageViewer {
    /// Zooms to `zoom` (kept within what is allowed), keeping the point of the picture that is under `anchor` where it is.
    fn zoom_to(&mut self, zoom: f32, anchor: Vec2, window: Vec2, base: f32) {
        let zoom = zoom.clamp(MIN_ZOOM, MAX_SCALE / base);
        let k = zoom / self.zoom;
        let center = window / 2.0 + self.offset;
        self.offset += (anchor - center) * (1.0 - k);
        self.zoom = zoom;
    }

    fn reset(&mut self) {
        self.zoom = 1.0;
        self.offset = Vec2::ZERO;
    }

    /// Keeps some of the picture on screen.
    fn keep_in_view(&mut self, window: Vec2, shown: Vec2) {
        let reach = (window / 2.0 + shown / 2.0 - Vec2::splat(KEEP_IN_VIEW)).max(Vec2::ZERO);
        self.offset = self.offset.clamp(-reach, reach);
    }
}

/// What the person did this frame that the viewer cares about.
struct ViewerInput {
    wheel: f32,
    pressed: bool,
    down: bool,
    released: bool,
    zoom_in: bool,
    zoom_out: bool,
    zoom_reset: bool,
}

impl ViewerInput {
    fn read(ui: &mut Ui<'_>) -> Self {
        let engine = ui.engine();
        let input = engine.input();
        Self {
            wheel: input.wheel_delta().y,
            pressed: input.mouse_just_pressed(MouseButton::Left),
            down: input.mouse_down(MouseButton::Left),
            released: input.mouse_just_released(MouseButton::Left),
            zoom_in: input.key_just_pressed(Key::Equal) || input.key_just_pressed(Key::NumpadAdd),
            zoom_out: input.key_just_pressed(Key::Minus) || input.key_just_pressed(Key::NumpadSubtract),
            zoom_reset: input.key_just_pressed(Key::Digit0) || input.key_just_pressed(Key::Numpad0),
        }
    }
}

/// Where the picture is looked at: the window it fills, how big it is when it fits, and how big it is.
#[derive(Clone, Copy)]
struct Frame {
    window: Vec2,
    base: f32,
    picture: (u32, u32),
}

impl Frame {
    /// How big the picture is shown at this zoom.
    fn shown(&self, zoom: f32) -> Vec2 {
        Vec2::new(self.picture.0 as f32, self.picture.1 as f32) * self.base * zoom
    }
}

impl ImageViewer {
    /// Zoom: the wheel toward the pointer, the keys toward the middle.
    fn zoom_by_input(&mut self, input: &ViewerInput, frame: Frame, pointer: Vec2, over_bar: bool) {
        if input.wheel != 0.0 && !over_bar {
            let zoom = self.zoom * 1.15f32.powf(input.wheel);
            self.zoom_to(zoom, pointer, frame.window, frame.base);
        }
        if input.zoom_in {
            self.zoom_to(self.zoom * 1.25, frame.window / 2.0, frame.window, frame.base);
        }
        if input.zoom_out {
            self.zoom_to(self.zoom / 1.25, frame.window / 2.0, frame.window, frame.base);
        }
        if input.zoom_reset {
            self.reset();
        }
    }

    /// Pan by dragging; a press and release that hardly moved is a click. True when the click was on the dark area, which closes the viewer.
    fn pan_by_input(&mut self, input: &ViewerInput, frame: Frame, pointer: Vec2, over_bar: bool) -> bool {
        if input.pressed && !over_bar {
            self.drag = Some((pointer, self.offset));
            self.press = Some(pointer);
        }
        if input.down && let Some((from, start)) = self.drag {
            self.offset = start + (pointer - from);
        }
        if !input.released {
            return false;
        }
        self.drag = None;
        let Some(at) = self.press.take() else { return false };
        if (pointer - at).length() >= CLICK_SLOP || over_bar {
            return false;
        }
        let half = frame.shown(self.zoom) / 2.0;
        let on_picture = (pointer - (frame.window / 2.0 + self.offset)).abs().cmple(half).all();
        if !on_picture {
            return true;
        }
        if self.last_click.is_some_and(|at| at.elapsed() < DOUBLE_CLICK) {
            // Fitting the window, or one pixel to a pixel where the pointer is.
            self.last_click = None;
            if self.zoom > 1.01 {
                self.reset();
            } else {
                self.zoom_to(1.0 / frame.base, pointer, frame.window, frame.base);
            }
        } else {
            self.last_click = Some(Instant::now());
        }
        false
    }
}

/// A floating element placed by one of its corners (or edge middles) against the same one of its parent, moved by `offset`.
fn anchored(target: FloatTarget, point: AttachPoint, offset: Vec2, z: i16, capture_pointer: bool) -> Floating {
    let mut at = Floating::new(target);
    at.element_attach_point = point;
    at.parent_attach_point = point;
    at.offset = offset;
    at.z_index = z;
    at.capture_pointer = capture_pointer;
    at
}

/// What it is and how to use it: the picture's name and size at the top, the keys at the bottom.
fn viewer_labels(ui: &mut Ui<'_>, name: &str, frame: Frame, scale: f32) {
    let title = anchored(FloatTarget::Parent, AttachPoint::LeftTop, Vec2::new(18.0, 20.0), 2, false);
    {
        let _title = ui.element(&ElementDesc::new().id("viewer.title".into()).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(2).floating(Some(title)));
        ui.text(name, &TextStyle { color: Vec4::ONE, font_size: 15, ..TextStyle::default() });
        ui.text(&format!("{}x{}  ·  {}%", frame.picture.0, frame.picture.1, (scale * 100.0).round() as i64), &TextStyle { color: Vec4::new(1.0, 1.0, 1.0, 0.65), font_size: 12, ..TextStyle::default() });
    }
    let hint = anchored(FloatTarget::Parent, AttachPoint::CenterBottom, Vec2::new(0.0, -14.0), 2, false);
    let _hint = ui.element(&ElementDesc::new().id("viewer.hint".into()).width(Sizing::Fit).height(Sizing::Fit).floating(Some(hint)));
    ui.text("Scroll to zoom  ·  drag to move  ·  double-click to zoom in or out  ·  Escape to close", &TextStyle { color: Vec4::new(1.0, 1.0, 1.0, 0.55), font_size: 12, ..TextStyle::default() });
}

/// The buttons at the top right. Says whether Save and Close were pressed.
fn viewer_bar(ui: &mut Ui<'_>, t: &Theme, v: &mut ImageViewer, frame: Frame) -> (bool, bool) {
    let bar = anchored(FloatTarget::Parent, AttachPoint::RightTop, Vec2::new(-16.0, 14.0), 3, true);
    let _bar = ui.element(&ElementDesc::new().id("viewer.bar".into()).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::all(6)).child_gap(6).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).floating(Some(bar)));
    if button(ui, t, "viewer.out", "-", false) {
        v.zoom_to(v.zoom / 1.25, frame.window / 2.0, frame.window, frame.base);
    }
    if button(ui, t, "viewer.in", "+", false) {
        v.zoom_to(v.zoom * 1.25, frame.window / 2.0, frame.window, frame.base);
    }
    if button(ui, t, "viewer.fit", "Fit", false) {
        v.reset();
    }
    if button(ui, t, "viewer.actual", "100%", false) {
        v.offset = Vec2::ZERO;
        v.zoom_to(1.0 / frame.base, frame.window / 2.0, frame.window, frame.base);
    }
    // A picture from the web or a link preview has no place on a server to save it from.
    let save = !v.guild.is_empty() && button(ui, t, "viewer.save", "Save", false);
    let close = button(ui, t, "viewer.close", "Close", true);
    (save, close)
}

impl ClientView {
    /// The viewer, drawn over everything (`z` is where it sits among the modals). Closes itself when its picture is gone.
    pub(super) fn image_viewer(&mut self, ui: &mut Ui<'_>, t: &Theme, z: i16) {
        let Some(mut v) = self.media.viewer.take() else { return };
        let Some((texture, picture)) = self.media.images.get(&v.file_id).map(|img| (img.texture(), img.size())) else { return };
        self.anim.seen.insert(v.file_id.clone());
        let window = ui.viewport_size();
        let frame = Frame { window, base: fit_scale(window, picture), picture };
        let pointer = ui.pointer_position();
        let over_bar = ui.hovered("viewer.bar");
        let input = ViewerInput::read(ui);
        v.zoom_by_input(&input, frame, pointer, over_bar);
        let mut close = v.pan_by_input(&input, frame, pointer, over_bar);
        let shown = frame.shown(v.zoom);
        v.keep_in_view(window, shown);
        let top_left = window / 2.0 + v.offset - shown / 2.0;

        // The dark area, which takes the pointer so nothing behind it is touched.
        let at = anchored(FloatTarget::Root, AttachPoint::LeftTop, Vec2::ZERO, z, true);
        let save;
        {
            let _scrim = ui.element(&ElementDesc::new().id("viewer".into()).width(Sizing::Fixed(window.x)).height(Sizing::Fixed(window.y)).background(Vec4::new(0.0, 0.0, 0.0, 0.88)).cursor(if v.drag.is_some() { sturdy::ui::Cursor::Grabbing } else { sturdy::ui::Cursor::Grab }).floating(Some(at)));
            viewer_labels(ui, &v.name, frame, frame.base * v.zoom);
            let (saved, closed) = viewer_bar(ui, t, &mut v, frame);
            (save, close) = (saved, close | closed);
        }
        // The picture, above the dark area.
        let place = anchored(FloatTarget::Root, AttachPoint::LeftTop, top_left, z + 1, false);
        ui.image(&ElementDesc::new().id("viewer.image".into()).width(Sizing::Fixed(shown.x.max(1.0))).height(Sizing::Fixed(shown.y.max(1.0))).floating(Some(place)), texture);
        if save {
            self.cmd(Command::SaveFile { guild: v.guild.clone(), file_id: v.file_id.clone(), name: v.name.clone() });
        }
        if !close {
            self.media.viewer = Some(v);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: Vec2 = Vec2::new(1200.0, 800.0);

    #[test]
    fn a_big_picture_is_shrunk_to_fit_and_a_small_one_is_left_alone() {
        assert!(fit_scale(WINDOW, (4000, 3000)) < 0.3);
        assert_eq!(fit_scale(WINDOW, (100, 80)), 1.0);
        let (w, h) = (4000.0 * fit_scale(WINDOW, (4000, 3000)), 3000.0 * fit_scale(WINDOW, (4000, 3000)));
        assert!(w <= WINDOW.x && h <= WINDOW.y);
    }

    #[test]
    fn zooming_keeps_the_point_under_the_pointer_where_it_is() {
        let mut v = ImageViewer::new("g", "f", "n.png");
        let base = 0.5;
        let anchor = Vec2::new(900.0, 300.0);
        // The point of the picture under the anchor, as a fraction of the picture, before and after.
        let under = |v: &ImageViewer| (anchor - (WINDOW / 2.0 + v.offset)) / (v.zoom * base);
        let before = under(&v);
        v.zoom_to(3.0, anchor, WINDOW, base);
        let after = under(&v);
        assert!((before - after).length() < 0.001, "{before} {after}");
        assert_eq!(v.zoom, 3.0);
    }

    #[test]
    fn zoom_stays_between_the_least_and_the_most() {
        let mut v = ImageViewer::new("g", "f", "n.png");
        v.zoom_to(0.0001, WINDOW / 2.0, WINDOW, 1.0);
        assert_eq!(v.zoom, MIN_ZOOM);
        v.zoom_to(1.0e6, WINDOW / 2.0, WINDOW, 0.5);
        assert_eq!(v.zoom * 0.5, MAX_SCALE);
    }

    #[test]
    fn the_picture_cannot_be_moved_out_of_sight() {
        let mut v = ImageViewer::new("g", "f", "n.png");
        v.offset = Vec2::new(99_999.0, -99_999.0);
        v.keep_in_view(WINDOW, Vec2::new(400.0, 300.0));
        assert!(v.offset.x <= WINDOW.x / 2.0 + 200.0 - KEEP_IN_VIEW && v.offset.y >= -(WINDOW.y / 2.0 + 150.0 - KEEP_IN_VIEW));
    }
}

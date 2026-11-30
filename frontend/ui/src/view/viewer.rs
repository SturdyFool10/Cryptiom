//! The image viewer: a picture in a message, clicked, opens over the whole window with room to look at it. The wheel zooms toward the pointer, dragging
//! moves the picture, a double click goes between fitting the window and one pixel to a pixel, and the buttons (and + - 0 on the keyboard) do the same.
//! A click on the dark area, or Escape, closes it.

use std::time::{Duration, Instant};

use sturdy::MouseButton;

use super::*;

/// The most the picture is magnified, as pixels shown per pixel of the picture; and the least it is shrunk to, as a share of fitting the window.
const MAX_SCALE: f32 = 32.0;
const MIN_ZOOM: f32 = 0.2;
/// Two clicks this close in time are a double click.
const DOUBLE_CLICK: Duration = Duration::from_millis(350);
/// A press and release this close together is a click, not a drag.
const CLICK_SLOP: f32 = 4.0;
/// How much of the picture stays on screen however far it is moved.
const KEEP_IN_VIEW: f32 = 80.0;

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

impl ClientView {
    /// The viewer, drawn over everything (`z` is where it sits among the modals). Closes itself when its picture is gone.
    pub(super) fn image_viewer(&mut self, ui: &mut Ui<'_>, t: &Theme, z: i16) {
        let Some(mut v) = self.viewer.take() else { return };
        let Some((texture, picture)) = self.images.get(&v.file_id).map(|img| (img.texture(), img.size())) else { return };
        self.anim_seen.insert(v.file_id.clone());
        let window = ui.viewport_size();
        let base = fit_scale(window, picture);
        let pointer = ui.pointer_position();
        let over_bar = ui.hovered("viewer.bar");
        let (wheel, pressed, down, released, zoom_in, zoom_out, zoom_reset) = {
            let engine = ui.engine();
            let input = engine.input();
            (
                input.wheel_delta().y,
                input.mouse_just_pressed(MouseButton::Left),
                input.mouse_down(MouseButton::Left),
                input.mouse_just_released(MouseButton::Left),
                input.key_just_pressed(Key::Equal) || input.key_just_pressed(Key::NumpadAdd),
                input.key_just_pressed(Key::Minus) || input.key_just_pressed(Key::NumpadSubtract),
                input.key_just_pressed(Key::Digit0) || input.key_just_pressed(Key::Numpad0),
            )
        };
        let mut save = false;
        let mut close = false;
        let size_now = |v: &ImageViewer| Vec2::new(picture.0 as f32, picture.1 as f32) * base * v.zoom;

        // Zoom: the wheel toward the pointer, the keys toward the middle.
        if wheel != 0.0 && !over_bar {
            let zoom = v.zoom * 1.15f32.powf(wheel);
            v.zoom_to(zoom, pointer, window, base);
        }
        if zoom_in {
            let zoom = v.zoom * 1.25;
            v.zoom_to(zoom, window / 2.0, window, base);
        }
        if zoom_out {
            let zoom = v.zoom / 1.25;
            v.zoom_to(zoom, window / 2.0, window, base);
        }
        if zoom_reset {
            v.reset();
        }

        // Pan by dragging; a press and release that hardly moved is a click.
        if pressed && !over_bar {
            v.drag = Some((pointer, v.offset));
            v.press = Some(pointer);
        }
        if down && let Some((from, start)) = v.drag {
            v.offset = start + (pointer - from);
        }
        if released {
            v.drag = None;
            if let Some(at) = v.press.take()
                && (pointer - at).length() < CLICK_SLOP
                && !over_bar
            {
                let half = size_now(&v) / 2.0;
                let center = window / 2.0 + v.offset;
                let on_picture = (pointer - center).abs().cmple(half).all();
                if !on_picture {
                    close = true;
                } else if v.last_click.is_some_and(|at| at.elapsed() < DOUBLE_CLICK) {
                    // Fitting the window, or one pixel to a pixel where the pointer is.
                    v.last_click = None;
                    if v.zoom > 1.01 {
                        v.reset();
                    } else {
                        v.zoom_to(1.0 / base, pointer, window, base);
                    }
                } else {
                    v.last_click = Some(Instant::now());
                }
            }
        }
        let shown = size_now(&v);
        v.keep_in_view(window, shown);
        let scale = base * v.zoom;
        let top_left = window / 2.0 + v.offset - shown / 2.0;

        // The dark area, which takes the pointer so nothing behind it is touched.
        let mut at = Floating::new(FloatTarget::Root);
        at.element_attach_point = AttachPoint::LeftTop;
        at.parent_attach_point = AttachPoint::LeftTop;
        at.z_index = z;
        {
            let _scrim = ui.element(&ElementDesc::new().id("viewer".into()).width(Sizing::Fixed(window.x)).height(Sizing::Fixed(window.y)).background(Vec4::new(0.0, 0.0, 0.0, 0.88)).cursor(if v.drag.is_some() { sturdy::ui::Cursor::Grabbing } else { sturdy::ui::Cursor::Grab }).floating(Some(at)));
            // What it is, and how to use it.
            let mut title = Floating::new(FloatTarget::Parent);
            title.element_attach_point = AttachPoint::LeftTop;
            title.parent_attach_point = AttachPoint::LeftTop;
            title.offset = Vec2::new(18.0, 20.0);
            title.z_index = 2;
            title.capture_pointer = false;
            {
                let _title = ui.element(&ElementDesc::new().id("viewer.title".into()).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(2).floating(Some(title)));
                ui.text(&v.name, &TextStyle { color: Vec4::ONE, font_size: 15, ..TextStyle::default() });
                ui.text(&format!("{}x{}  ·  {}%", picture.0, picture.1, (scale * 100.0).round() as i64), &TextStyle { color: Vec4::new(1.0, 1.0, 1.0, 0.65), font_size: 12, ..TextStyle::default() });
            }
            let mut hint = Floating::new(FloatTarget::Parent);
            hint.element_attach_point = AttachPoint::CenterBottom;
            hint.parent_attach_point = AttachPoint::CenterBottom;
            hint.offset = Vec2::new(0.0, -14.0);
            hint.z_index = 2;
            hint.capture_pointer = false;
            {
                let _hint = ui.element(&ElementDesc::new().id("viewer.hint".into()).width(Sizing::Fit).height(Sizing::Fit).floating(Some(hint)));
                ui.text("Scroll to zoom  ·  drag to move  ·  double-click to zoom in or out  ·  Escape to close", &TextStyle { color: Vec4::new(1.0, 1.0, 1.0, 0.55), font_size: 12, ..TextStyle::default() });
            }
            // The buttons.
            let mut bar = Floating::new(FloatTarget::Parent);
            bar.element_attach_point = AttachPoint::RightTop;
            bar.parent_attach_point = AttachPoint::RightTop;
            bar.offset = Vec2::new(-16.0, 14.0);
            bar.z_index = 3;
            {
                let _bar = ui.element(&ElementDesc::new().id("viewer.bar".into()).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::all(6)).child_gap(6).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).floating(Some(bar)));
                if button(ui, t, "viewer.out", "-", false) {
                    let zoom = v.zoom / 1.25;
                    v.zoom_to(zoom, window / 2.0, window, base);
                }
                if button(ui, t, "viewer.in", "+", false) {
                    let zoom = v.zoom * 1.25;
                    v.zoom_to(zoom, window / 2.0, window, base);
                }
                if button(ui, t, "viewer.fit", "Fit", false) {
                    v.reset();
                }
                if button(ui, t, "viewer.actual", "100%", false) {
                    v.offset = Vec2::ZERO;
                    v.zoom_to(1.0 / base, window / 2.0, window, base);
                }
                // A picture from the web or a link preview has no place on a server to save it from.
                save = !v.guild.is_empty() && button(ui, t, "viewer.save", "Save", false);
                close |= button(ui, t, "viewer.close", "Close", true);
            }
        }
        // The picture, above the dark area.
        let mut place = Floating::new(FloatTarget::Root);
        place.element_attach_point = AttachPoint::LeftTop;
        place.parent_attach_point = AttachPoint::LeftTop;
        place.offset = top_left;
        place.z_index = z + 1;
        place.capture_pointer = false;
        ui.image(&ElementDesc::new().id("viewer.image".into()).width(Sizing::Fixed(shown.x.max(1.0))).height(Sizing::Fixed(shown.y.max(1.0))).floating(Some(place)), texture);
        if save {
            self.cmd(Command::SaveFile { guild: v.guild.clone(), file_id: v.file_id.clone(), name: v.name.clone() });
        }
        if !close {
            self.viewer = Some(v);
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

//! Geometry for our own window frame.
//!
//! The window has no OS decorations. The OS still moves and resizes it (so snapping, edge cursors and compositor
//! behaviour stay native) but only where we tell it: a drag region (the title bar), holes in it for the buttons,
//! and an invisible resize border around the edge. This module computes those regions from where the bar and its
//! buttons were laid out; the drawing lives in `view.rs`.

use sturdy::window::{HitTestRegions, WindowRect};

pub const BAR_HEIGHT: f32 = 36.0;
/// Width of each window button.
pub const BUTTON_WIDTH: f32 = 46.0;
/// Invisible resize border inside each edge, in logical pixels.
pub const RESIZE_BORDER: u32 = 6;
/// The smallest window we lay out for.
pub const MIN_SIZE: (u32, u32) = (900, 560);

pub const BAR_ID: &str = "chrome.bar";
pub const MINIMIZE_ID: &str = "chrome.minimize";
pub const MAXIMIZE_ID: &str = "chrome.maximize";
pub const CLOSE_ID: &str = "chrome.close";
/// The title area at the left of the bar. The OS swallows every click in a drag region (SDL hands them to the window
/// manager, so the app never sees them), which means a double-click can only be counted where the OS is *not* dragging.
/// This zone is that place: double-click it to maximize or restore. The rest of the bar drags the window natively.
pub const TITLE_ID: &str = "chrome.title";
pub const TITLE_ZONE_WIDTH: f32 = 220.0;
/// Everything in the bar that must stay clickable instead of dragging the window. Anything added to the bar later
/// (a menu, a search box, a status area) goes here too.
pub const CONTROL_IDS: [&str; 4] = [TITLE_ID, MINIMIZE_ID, MAXIMIZE_ID, CLOSE_ID];
/// The window buttons, right-aligned in the bar.
pub const BUTTON_IDS: [&str; 3] = [MINIMIZE_ID, MAXIMIZE_ID, CLOSE_ID];

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl Rect {
    pub fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }

    fn to_window(self) -> WindowRect {
        // Grow outwards so a fractional edge never leaves a one-pixel gap.
        let (x0, y0) = (self.x.floor(), self.y.floor());
        let (x1, y1) = ((self.x + self.w).ceil(), (self.y + self.h).ceil());
        WindowRect { x: x0 as i32, y: y0 as i32, width: (x1 - x0) as i32, height: (y1 - y0) as i32 }
    }

    fn intersect(self, o: Rect) -> Option<Rect> {
        let (x0, y0) = (self.x.max(o.x), self.y.max(o.y));
        let (x1, y1) = ((self.x + self.w).min(o.x + o.w), (self.y + self.h).min(o.y + o.h));
        (x1 > x0 && y1 > y0).then(|| Rect::new(x0, y0, x1 - x0, y1 - y0))
    }
}

/// Where the bar and its clickable parts are expected before the first layout has measured them: the bar across the
/// top, the title zone at its left end and the three buttons at its right end.
pub fn default_layout(viewport_width: f32) -> (Rect, Vec<Rect>) {
    let bar = Rect::new(0.0, 0.0, viewport_width, BAR_HEIGHT);
    let n = BUTTON_IDS.len() as f32;
    let mut holes = vec![Rect::new(0.0, 0.0, TITLE_ZONE_WIDTH.min(viewport_width), BAR_HEIGHT)];
    holes.extend((0..BUTTON_IDS.len()).map(|i| Rect::new(viewport_width - BUTTON_WIDTH * (n - i as f32), 0.0, BUTTON_WIDTH, BAR_HEIGHT)));
    (bar, holes)
}

/// The regions to give the OS. `bar` and `controls` are measured rectangles (window coordinates) or `None` before
/// the first frame. A maximized window has no resize border (there is nothing to resize against), and a window
/// with no room for a bar gets no regions at all rather than a drag area that covers the content.
pub fn hit_test_regions(bar: Option<Rect>, controls: &[Rect], maximized: bool, viewport: (f32, f32)) -> HitTestRegions {
    let (default_bar, default_controls) = default_layout(viewport.0);
    let (bar, controls) = match bar {
        Some(b) => (b, controls.to_vec()),
        None => (default_bar, default_controls),
    };
    if bar.w < 1.0 || bar.h < 1.0 || viewport.0 < 1.0 {
        return HitTestRegions { enabled: false, resize_border: 0, drag: vec![], no_drag: vec![] };
    }
    HitTestRegions {
        enabled: true,
        resize_border: if maximized { 0 } else { RESIZE_BORDER },
        drag: vec![bar.to_window()],
        // Holes are clipped to the bar so a stray rectangle cannot make some other part of the window undraggable.
        no_drag: controls.iter().filter_map(|c| c.intersect(bar)).map(Rect::to_window).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rects(r: &[WindowRect]) -> Vec<(i32, i32, i32, i32)> {
        r.iter().map(|w| (w.x, w.y, w.width, w.height)).collect()
    }

    #[test]
    fn before_the_first_layout_the_defaults_cover_the_bar_and_leave_the_buttons_clickable() {
        let r = hit_test_regions(None, &[], false, (1280.0, 800.0));
        assert!(r.enabled);
        assert_eq!(rects(&r.drag), [(0, 0, 1280, 36)]);
        assert_eq!(rects(&r.no_drag), [(0, 0, 220, 36), (1280 - 138, 0, 46, 36), (1280 - 92, 0, 46, 36), (1280 - 46, 0, 46, 36)]);
        assert_eq!(r.resize_border, RESIZE_BORDER);
    }

    #[test]
    fn measured_rectangles_win_and_fractions_round_outwards() {
        let bar = Rect::new(0.0, 0.0, 1000.5, 36.0);
        let btn = Rect::new(900.4, 0.5, 45.2, 35.0);
        let r = hit_test_regions(Some(bar), &[btn], false, (1001.0, 700.0));
        assert_eq!(rects(&r.drag), [(0, 0, 1001, 36)]);
        assert_eq!(rects(&r.no_drag), [(900, 0, 46, 36)]);
    }

    #[test]
    fn a_maximized_window_has_no_resize_border() {
        assert_eq!(hit_test_regions(None, &[], true, (1920.0, 1080.0)).resize_border, 0);
        assert_eq!(hit_test_regions(None, &[], false, (1920.0, 1080.0)).resize_border, RESIZE_BORDER);
    }

    #[test]
    fn holes_outside_the_bar_are_dropped_and_clipped() {
        let bar = Rect::new(0.0, 0.0, 500.0, 36.0);
        let r = hit_test_regions(Some(bar), &[Rect::new(10.0, 100.0, 40.0, 40.0), Rect::new(480.0, 20.0, 60.0, 40.0)], false, (500.0, 400.0));
        assert_eq!(rects(&r.no_drag), [(480, 20, 20, 16)], "the one below the bar is gone, the overhanging one is clipped");
    }

    #[test]
    fn a_window_with_no_room_gets_no_regions() {
        assert!(!hit_test_regions(None, &[], false, (0.0, 0.0)).enabled);
        assert!(!hit_test_regions(Some(Rect::new(0.0, 0.0, 0.0, 0.0)), &[], false, (800.0, 600.0)).enabled);
    }

    #[test]
    fn every_control_has_an_id_and_the_default_layout_matches_the_count() {
        let (_, b) = default_layout(800.0);
        assert_eq!(b.len(), CONTROL_IDS.len());
        assert!(b.windows(2).all(|w| w[0].x + w[0].w <= w[1].x + 0.001), "title zone and buttons do not overlap");
        assert!(CONTROL_IDS.starts_with(&[TITLE_ID]) && CONTROL_IDS[1..] == BUTTON_IDS);
    }
}

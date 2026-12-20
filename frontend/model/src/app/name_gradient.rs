//! The gradient a role can give the names of its holders: its colors and where they sit, which way across the name it runs, and how it moves.

use crate::theme::Rgba;

/// The fewest and most colors a gradient has.
pub const GRADIENT_MIN_COLORS: usize = 2;
pub const GRADIENT_MAX_COLORS: usize = 8;

/// The way a gradient moves along the name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Motion {
    /// The colors travel along the gradient's direction.
    #[default]
    Forward,
    /// Against it.
    Backward,
    /// They stay where they are.
    Still,
}

impl Motion {
    pub fn to_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(n: u8) -> Self {
        match n {
            1 => Self::Backward,
            2 => Self::Still,
            _ => Self::Forward,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Forward => "Forward",
            Self::Backward => "Backward",
            Self::Still => "Still",
        }
    }
}

/// How fast a gradient moves when it was not set: this many hundredths of a trip along it every second.
pub const DEFAULT_SPEED: u8 = 25;
pub const MIN_SPEED: u8 = 2;
pub const MAX_SPEED: u8 = 100;

/// How wide the gradient is laid out across a name, in percent of the usual (one trip out and back across the name): less packs more of it in, more shows only a part.
pub const DEFAULT_SCALE: u16 = 100;
pub const MIN_SCALE: u16 = 25;
pub const MAX_SCALE: u16 = 400;

/// How strongly a role's name glows, in percent of the usual glow: 0 is no glow, and a glow is kept between the least that can be seen and the most that is still a glow
/// around a name and not a light over the screen.
pub const BLOOM_USUAL: u8 = 100;
pub const BLOOM_MIN: u8 = 25;
pub const BLOOM_MAX: u8 = 150;

/// A glow strength kept to what is allowed: 0 stays off, anything else is held between [`BLOOM_MIN`] and [`BLOOM_MAX`].
pub fn clean_bloom(strength: u8) -> u8 {
    if strength == 0 { 0 } else { strength.clamp(BLOOM_MIN, BLOOM_MAX) }
}

/// A gradient of two to eight colors (`0xRRGGBB`), each at a place along it (percent, 0 to 100, never going back; evenly spread when none are given), running across
/// the name at an angle (degrees, as CSS has it: 0 runs upward, 90 to the right), and moving along itself at a speed in one of the [`Motion`]s. It goes round: past the
/// last color it comes back to the first. No colors is no gradient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameGradient {
    pub colors: Vec<u32>,
    pub positions: Vec<u8>,
    pub angle: u16,
    pub motion: Motion,
    /// Hundredths of a trip along the gradient every second.
    pub speed: u8,
    /// How wide it is laid out across the name, in percent of the usual ([`MIN_SCALE`] to [`MAX_SCALE`]).
    pub scale: u16,
    /// Where along the gradient the name starts, in percent of a trip (0 to 99).
    pub offset: u8,
    /// The direction the colors travel in, in degrees as the angle is given (0 upward, 90 to the right), when that is not the way the gradient runs. The colors move along
    /// the gradient by as much of that travel as lies along it: all of it when the two agree, none when they are a quarter turn apart, backward when they face away. `None`
    /// is along the gradient.
    pub flow: Option<u16>,
}

impl Default for NameGradient {
    fn default() -> Self {
        Self { colors: Vec::new(), positions: Vec::new(), angle: 90, motion: Motion::Forward, speed: DEFAULT_SPEED, scale: DEFAULT_SCALE, offset: 0, flow: None }
    }
}

fn rgb(v: u32) -> Rgba {
    [((v >> 16) & 0xFF) as f32 / 255.0, ((v >> 8) & 0xFF) as f32 / 255.0, (v & 0xFF) as f32 / 255.0, 1.0]
}

impl NameGradient {
    /// Whether this is a gradient (two colors or more).
    pub fn is_set(&self) -> bool {
        self.colors.len() >= GRADIENT_MIN_COLORS
    }

    /// Kept to what can be drawn: two to eight colors (else none), places that are percentages in order and one for each color (else even), an angle under 360, a speed in
    /// range.
    #[must_use]
    pub fn clean(&self) -> Self {
        let colors: Vec<u32> = self.colors.iter().map(|c| c & 0xFF_FFFF).take(GRADIENT_MAX_COLORS).collect();
        if colors.len() < GRADIENT_MIN_COLORS {
            return Self { colors: Vec::new(), ..Self::default() };
        }
        let mut positions: Vec<u8> = self.positions.iter().map(|p| (*p).min(100)).collect();
        if positions.len() != colors.len() || positions.windows(2).any(|w| w[1] < w[0]) {
            positions.clear();
        }
        Self { colors, positions, angle: self.angle % 360, motion: self.motion, speed: self.speed.clamp(MIN_SPEED, MAX_SPEED), scale: self.scale.clamp(MIN_SCALE, MAX_SCALE), offset: self.offset.min(99), flow: self.flow.map(|f| f % 360) }
    }

    /// Where each color is, as 0 to 1: as given, or spread evenly from the first to the last.
    pub fn places(&self) -> Vec<f32> {
        let n = self.colors.len();
        if self.positions.len() == n {
            return self.positions.iter().map(|p| f32::from(*p) / 100.0).collect();
        }
        (0..n).map(|i| if n < 2 { 0.0 } else { i as f32 / (n - 1) as f32 }).collect()
    }

    /// The color at `u` (0 to 1) along the colors as they are laid out: before the first color and after the last it is that color, and between two it is a mix.
    pub fn stops_at(&self, u: f32) -> Rgba {
        let n = self.colors.len();
        if n == 0 {
            return [1.0; 4];
        }
        if n == 1 {
            return rgb(self.colors[0]);
        }
        let places = self.places();
        let u = u.clamp(0.0, 1.0);
        if u <= places[0] {
            return rgb(self.colors[0]);
        }
        if u >= places[n - 1] {
            return rgb(self.colors[n - 1]);
        }
        let i = (0..n - 1).rev().find(|i| u >= places[*i]).unwrap_or(0);
        let width = places[i + 1] - places[i];
        let f = if width <= f32::EPSILON { 0.0 } else { (u - places[i]) / width };
        let (a, b) = (rgb(self.colors[i]), rgb(self.colors[i + 1]));
        std::array::from_fn(|k| a[k] + (b[k] - a[k]) * f)
    }

    /// The color at `along` (any number: it goes on in both directions without end). The colors run from the first to the last and then back from the last to the first,
    /// so there is no edge anywhere: each end fades into the same color it came from, whatever the colors are and wherever they sit.
    pub fn at(&self, along: f32) -> Rgba {
        let p = along.rem_euclid(1.0);
        self.stops_at(if p < 0.5 { 2.0 * p } else { 2.0 - 2.0 * p })
    }

    /// How far along the gradient a point of a box `aspect` wide for each unit tall is (`x` and `y` from 0 to 1 across it): the gradient line runs through the middle of
    /// the box at [`angle`](Self::angle), and is as long as it takes to reach the corners, as CSS draws it.
    pub fn place(&self, x: f32, y: f32, aspect: f32) -> f32 {
        let a = f32::from(self.angle % 360).to_radians();
        let (dx, dy) = (a.sin(), -a.cos());
        let (w, h) = (aspect.max(0.01), 1.0);
        let length = (w * dx).abs() + (h * dy).abs();
        (((x - 0.5) * w * dx + (y - 0.5) * h * dy) / length.max(f32::EPSILON)) + 0.5
    }

    /// How much of the colors' travel is along the gradient, from 1 (all of it, forward) to -1 (all of it, the other way): 1 when they travel the way the gradient runs, and
    /// the cosine of the angle between the two when they have a direction of their own.
    pub fn along_factor(&self) -> f32 {
        self.flow.map_or(1.0, |flow| (f32::from(flow % 360) - f32::from(self.angle % 360)).to_radians().cos())
    }

    /// How many trips along the gradient the colors make every second, going back when it is negative.
    pub fn trips_per_second(&self) -> f32 {
        let trips = f32::from(self.speed) / 100.0 * self.along_factor();
        match self.motion {
            Motion::Forward => trips,
            Motion::Backward => -trips,
            Motion::Still => 0.0,
        }
    }

    /// How far the colors have moved along the gradient after `seconds`.
    pub fn drift(&self, seconds: f32) -> f32 {
        self.trips_per_second() * seconds
    }

    /// The color at `u` (0 at the start of the name to 1 at its end, along the gradient) when the colors have moved `drift` of a trip: the gradient laid out at its scale
    /// and from where it starts, going on in both directions without end ([`at`](Self::at)).
    pub fn lay(&self, u: f32, drift: f32) -> Rgba {
        self.at(u * f32::from(DEFAULT_SCALE) / f32::from(self.scale.max(1)) + f32::from(self.offset) / 100.0 - drift)
    }

    /// The color of the `k`th of `letters` letters of a name at `seconds`: the name is a single line, and a short one is drawn as if it were at least eight letters wide
    /// (so a short name shows more than one color).
    pub fn letter(&self, k: usize, letters: usize, seconds: f32) -> Rgba {
        let span = letters.max(8);
        let aspect = span as f32 * 0.55;
        // Colors move the way the gradient runs: a color that was ahead is behind a moment later.
        self.lay(self.place((k as f32 + 0.5) / span as f32, 0.5, aspect), self.drift(seconds))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rgb3(c: Rgba) -> [i32; 3] {
        [(c[0] * 255.0).round() as i32, (c[1] * 255.0).round() as i32, (c[2] * 255.0).round() as i32]
    }

    #[test]
    fn colors_sit_where_they_are_put_and_hold_past_their_ends() {
        let g = NameGradient { colors: vec![0xFF0000, 0x00FF00, 0x0000FF], positions: vec![0, 25, 100], ..Default::default() };
        assert_eq!(rgb3(g.stops_at(0.0)), [255, 0, 0]);
        assert_eq!(rgb3(g.stops_at(0.25)), [0, 255, 0]);
        assert_eq!(rgb3(g.stops_at(0.625)), [0, 128, 128], "halfway between the second and third");
        assert_eq!(rgb3(g.stops_at(1.0)), [0, 0, 255]);
        let even = NameGradient { colors: vec![0xFF0000, 0x0000FF], ..Default::default() };
        assert_eq!(rgb3(even.stops_at(0.5)), [128, 0, 128]);
        assert_eq!(rgb3(even.stops_at(0.25)), [191, 0, 64]);
        // Colors that do not reach the ends are held there: the first up to its place and the last from its place.
        let inner = NameGradient { colors: vec![0xFF0000, 0x0000FF], positions: vec![20, 80], ..Default::default() };
        assert_eq!(rgb3(inner.stops_at(0.0)), [255, 0, 0]);
        assert_eq!(rgb3(inner.stops_at(0.2)), [255, 0, 0]);
        assert_eq!(rgb3(inner.stops_at(0.8)), [0, 0, 255]);
        assert_eq!(rgb3(inner.stops_at(1.0)), [0, 0, 255]);
    }

    #[test]
    fn the_colors_fade_both_ways_and_there_is_no_edge_anywhere() {
        // The colors go out and come back: the middle is the last color, and the two ends of a trip are the first, so one trip joins the next without a jump.
        for g in [
            NameGradient { colors: vec![0xFF0000, 0x00FF00, 0x0000FF], ..Default::default() },
            NameGradient { colors: vec![0xFF0000, 0x0000FF], positions: vec![20, 80], ..Default::default() },
            NameGradient { colors: vec![0x000000, 0xFFFFFF], positions: vec![0, 100], ..Default::default() },
        ] {
            let last = *g.colors.last().unwrap();
            assert_eq!(rgb3(g.at(0.0)), rgb3(g.stops_at(0.0)));
            assert_eq!(rgb3(g.at(0.5)), rgb3(g.stops_at(1.0)));
            assert_eq!(rgb3(g.at(0.5)), [((last >> 16) & 255) as i32, ((last >> 8) & 255) as i32, (last & 255) as i32]);
            assert_eq!(rgb3(g.at(1.0)), rgb3(g.at(0.0)));
            assert_eq!(rgb3(g.at(0.25)), rgb3(g.at(0.75)), "the same on the way back");
            // Moving a tiny step anywhere, including across the end of a trip and through zero, changes the color by a tiny amount only.
            let mut x = -1.3f32;
            while x < 2.3 {
                let (a, b) = (g.at(x), g.at(x + 0.002));
                let jump = (0..3).map(|k| (a[k] - b[k]).abs()).fold(0.0, f32::max);
                assert!(jump < 0.02, "an edge at {x}: {a:?} then {b:?}");
                x += 0.002;
            }
        }
    }

    #[test]
    fn the_angle_sets_how_far_along_a_point_is_and_zero_runs_upward() {
        let g = |angle| NameGradient { colors: vec![1, 2], angle, ..Default::default() };
        // 90 degrees runs left to right: the left edge is 0, the right edge 1, and height does not matter.
        let right = g(90);
        assert!((right.place(0.0, 0.5, 4.0)).abs() < 1e-5 && (right.place(1.0, 0.5, 4.0) - 1.0).abs() < 1e-5 && (right.place(0.5, 0.0, 4.0) - 0.5).abs() < 1e-5);
        // 270 is the other way round; 0 runs from the bottom to the top (so the top is 1) and ignores how far across a point is.
        assert!((g(270).place(0.0, 0.5, 4.0) - 1.0).abs() < 1e-5);
        let up = g(0);
        assert!((up.place(0.3, 1.0, 4.0)).abs() < 1e-5 && (up.place(0.9, 0.0, 4.0) - 1.0).abs() < 1e-5);
        // A diagonal reaches 0 and 1 at the corners.
        let diagonal = g(45);
        assert!(diagonal.place(0.0, 1.0, 1.0).abs() < 1e-5 && (diagonal.place(1.0, 0.0, 1.0) - 1.0).abs() < 1e-5);
    }

    #[test]
    fn colors_move_forward_backward_or_not_at_all_and_at_the_speed_set() {
        let mut g = NameGradient { colors: vec![1, 2], speed: 50, ..Default::default() };
        assert!((g.drift(2.0) - 1.0).abs() < 1e-6);
        g.motion = Motion::Backward;
        assert!((g.drift(2.0) + 1.0).abs() < 1e-6);
        g.motion = Motion::Still;
        assert_eq!(g.drift(100.0), 0.0);
        // A letter's color changes with time unless it is still, and forward and backward are opposite ways round.
        let moving = NameGradient { colors: vec![0xFF0000, 0x0000FF], ..Default::default() };
        assert_ne!(moving.letter(3, 10, 0.0), moving.letter(3, 10, 0.7));
        let back = NameGradient { motion: Motion::Backward, ..moving.clone() };
        assert_eq!(moving.letter(3, 10, 0.4)[0].to_bits(), back.letter(3, 10, -0.4)[0].to_bits());
    }

    #[test]
    fn scale_and_start_lay_the_gradient_out_and_the_travel_direction_sets_how_much_of_the_movement_is_along_it() {
        let g = NameGradient { colors: vec![0xFF0000, 0x0000FF], ..Default::default() };
        // The usual scale and start lay the colors out as they are.
        assert_eq!(g.lay(0.3, 0.0), g.at(0.3));
        // Twice the scale shows half of it; half the scale shows two trips across the name; the start is a share of a trip.
        let wide = NameGradient { scale: 200, ..g.clone() };
        assert_eq!(wide.lay(0.6, 0.0), g.at(0.3));
        let tight = NameGradient { scale: 50, ..g.clone() };
        assert_eq!(tight.lay(0.25, 0.0), g.at(0.5));
        let started = NameGradient { offset: 25, ..g.clone() };
        assert_eq!(started.lay(0.0, 0.0), g.at(0.25));
        // Travel: with the gradient is all of it, across it none, against it backward, and the way it goes is the cosine in between.
        let flow = |degrees| NameGradient { angle: 90, flow: Some(degrees), speed: 50, ..g.clone() };
        assert!((flow(90).trips_per_second() - 0.5).abs() < 1e-6);
        assert!(flow(0).trips_per_second().abs() < 1e-6, "a quarter turn from the gradient moves it not at all");
        assert!((flow(270).trips_per_second() + 0.5).abs() < 1e-6, "facing away runs backward");
        assert!((flow(45).trips_per_second() - 0.5 * 45f32.to_radians().cos()).abs() < 1e-6);
        let back = NameGradient { motion: Motion::Backward, ..flow(90) };
        assert!((back.trips_per_second() + 0.5).abs() < 1e-6, "backward turns it round");
        // What is out of range is brought back.
        let wild = NameGradient { colors: vec![1, 2], scale: 5000, offset: 200, flow: Some(725), ..Default::default() }.clean();
        assert_eq!((wild.scale, wild.offset, wild.flow), (MAX_SCALE, 99, Some(5)));
        assert_eq!(NameGradient { colors: vec![1, 2], scale: 1, ..Default::default() }.clean().scale, MIN_SCALE);
    }

    #[test]
    fn a_gradient_is_kept_to_what_can_be_drawn() {
        let one = NameGradient { colors: vec![5], ..Default::default() }.clean();
        assert!(!one.is_set());
        let many = NameGradient { colors: vec![1; 12], angle: 725, speed: 0, ..Default::default() }.clean();
        assert_eq!((many.colors.len(), many.angle, many.speed), (GRADIENT_MAX_COLORS, 5, MIN_SPEED));
        // Places that are not one for each color, or that go back, are dropped for even ones.
        assert!(NameGradient { colors: vec![1, 2, 3], positions: vec![0, 50], ..Default::default() }.clean().positions.is_empty());
        assert!(NameGradient { colors: vec![1, 2, 3], positions: vec![0, 60, 40], ..Default::default() }.clean().positions.is_empty());
        assert_eq!(NameGradient { colors: vec![1, 2, 3], positions: vec![0, 60, 200], ..Default::default() }.clean().positions, vec![0, 60, 100]);
    }
}

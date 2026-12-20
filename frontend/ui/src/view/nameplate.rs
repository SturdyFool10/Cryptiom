//! A person's name as it is drawn: the name, then the icon of their highest role that has one, then their clan tag in a box.
//!
//! The name is in its color; or, when their highest colored role is a gradient, in colors that move along it (each letter takes the color at its place on the gradient,
//! and the places drift with time), and with a glow around it when the role asks for one. The icon is one of the server's custom emoji drawn as tall as the text, so it
//! can be see-through and can move. The clan tag is in a small box with a border, in the size of the name. They are in that order, with a little room between.

use cryptiom_client_model::app::{BLOOM_USUAL, NameGradient, clean_bloom};
use sturdy::ui_effects::{ColorSpace, Glow, GradientStop, HueMethod, Interpolation, UiEffect};
use sturdy::glam::Vec4;

use super::*;

/// How much room is between the name, the icon and the clan tag.
const GAP: u16 = 4;
/// The clan tag's box reaches this far out from its letters: a line of this much inside which there is room for the rest.
const TAG_REACH: u16 = 3;
const TAG_LINE: u16 = 1;
/// The engine's bloom, as it is set for a name: how much of the blurred copy is added, how far it scatters, how many halvings (the halo reaches about 2^(levels + 2) points, and the engine does not cut it off at the clip of what holds the name),
/// and no threshold, so all of the name blooms and not only what is bright.
/// The intensity at the usual strength; a role's strength (percent of the usual) scales it.
const BLOOM_INTENSITY: f32 = 0.9;
const BLOOM_SCATTER: f32 = 0.7;
const BLOOM_LEVELS: u32 = 5;
const BLOOM_THRESHOLD: f32 = 0.0;
const BLOOM_SOFT_KNEE: f32 = 0.5;

/// A name shorter than this many letters is given the gradient as if it were this wide (from its start), so it shows more than one color.
const GRADIENT_MIN_LETTERS: usize = 8;
/// How many places along its trip the moving colors are told apart at: a step is a thousandth of the way along the name, under a pixel for any name that fits on a line, so
/// a slow movement is a smooth glide and not a jump every little while. An effect is made only for a place that is reached, and kept (up to `GRADIENT_CACHE` of them) for the
/// next time round.
const GRADIENT_PHASES: u32 = 1024;
const GRADIENT_CACHE: usize = 4096;
/// The soonest and the latest the window is drawn again to show the colors moving.
const MOVE_FASTEST: std::time::Duration = std::time::Duration::from_millis(16);
const MOVE_SLOWEST: std::time::Duration = std::time::Duration::from_millis(250);
/// How many stops the colors are laid out in: the colors go out and back along the gradient, and this is plenty to follow every bend of that.
const GRADIENT_SAMPLES: usize = 64;

/// How long until the colors have moved on by one step (see `GRADIENT_PHASES`), kept between the soonest and the latest the window is drawn again: a fast gradient is drawn
/// at the screen's pace, and a slow one only when it has moved, so it neither jumps nor makes the window draw for nothing.
pub(super) fn move_interval(gradient: &NameGradient) -> std::time::Duration {
    let trips_per_second = (f64::from(gradient.trips_per_second()).abs()).max(1.0e-6);
    std::time::Duration::from_secs_f64(1.0 / (f64::from(GRADIENT_PHASES) * trips_per_second)).clamp(MOVE_FASTEST, MOVE_SLOWEST)
}

/// What makes one gradient effect different from another.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct GradientKey {
    colors: Vec<u32>,
    positions: Vec<u8>,
    angle: u16,
    scale: u16,
    offset: u8,
    reach: u8,
    phase: u16,
}

/// The stops the engine's gradient is given for a name: the colors of `gradient` at `GRADIENT_SAMPLES + 1` places along the name, after the colors have moved `drift` of a
/// trip, with the name taking `reach` (0 to 1) of the length the gradient is laid out over. Each stop is the color [`NameGradient::at`] gives, so the engine mixing between
/// them follows the same fade both ways with no edge.
fn gradient_stops(gradient: &NameGradient, reach: f32, drift: f32) -> Vec<GradientStop> {
    (0..=GRADIENT_SAMPLES)
        .map(|k| {
            let u = k as f32 / GRADIENT_SAMPLES as f32;
            let [r, g, b, _] = gradient.lay(u * reach, drift);
            GradientStop::new(Vec4::new(r, g, b, 1.0), u)
        })
        .collect()
}

/// The engine's glow property for a name whose role glows at `strength` percent of the usual.
fn glow_of(strength: u8) -> Glow {
    let strength = clean_bloom(strength);
    Glow { intensity: BLOOM_INTENSITY * f32::from(strength) / f32::from(BLOOM_USUAL), scatter: BLOOM_SCATTER, levels: BLOOM_LEVELS, threshold: BLOOM_THRESHOLD, soft_knee: BLOOM_SOFT_KNEE }
}

/// How one person's name is drawn.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct NameLook {
    /// The color of the name (and of the glow when there is no gradient).
    pub color: Rgba,
    /// The gradient that moves along the name; no colors for the one color.
    pub gradient: NameGradient,
    /// How strongly the name glows, in percent of the usual glow; 0 for none.
    pub bloom: u8,
    /// The hash of the custom emoji drawn after the name; empty for none.
    pub icon: String,
    /// The clan tag; empty for none.
    pub clan: String,
}

impl ClientView {
    /// How a person's name is drawn in a server (`gid`; with no server, as in a direct conversation, nobody has a role and the name is plain): their role's color, gradient, glow
    /// and icon, and their clan tag.
    /// `base` is the color for a name with no role color.
    pub(super) fn name_look(&self, account: &str, gid: &str, base: Rgba) -> NameLook {
        let member = self.snapshot.guild(gid).and_then(|g| g.members.iter().find(|m| m.account == account));
        let Some(m) = member else { return NameLook { color: base, ..NameLook::default() } };
        NameLook {
            color: if m.color != 0 { profile::rgb(m.color) } else { base },
            gradient: m.gradient.clone(),
            bloom: m.bloom,
            icon: m.icon.clone(),
            clan: m.card.as_ref().map(|c| c.clan_tag.clone()).unwrap_or_default(),
        }
    }

    /// The engine's gradient effect for a name: the gradient's colors laid along the name at its angle, as they are after `drift` of a trip, and the effect colors every pixel
    /// of the name by where that pixel is. One effect is made for each gradient, each phase of its movement and each short length of name, and shared by every name that
    /// needs it, so a list of names in the same role makes one.
    fn gradient_effect(&mut self, gradient: &NameGradient, letters: usize) -> Option<UiEffect> {
        // A short name is drawn as if it were at least eight letters wide (the gradient is laid over that, from the start), so it shows more than one color.
        let reach = letters.clamp(1, GRADIENT_MIN_LETTERS);
        let phase = (gradient.drift(self.anim_clock).rem_euclid(1.0) * GRADIENT_PHASES as f32).round() as u32 % GRADIENT_PHASES;
        let key = GradientKey { colors: gradient.colors.clone(), positions: gradient.positions.clone(), angle: gradient.angle, scale: gradient.scale, offset: gradient.offset, reach: reach as u8, phase: phase as u16 };
        if !self.name_gradients.contains_key(&key) {
            if self.name_gradients.len() >= GRADIENT_CACHE {
                self.name_gradients.clear();
            }
            let effect = UiEffect::linear_gradient(f32::from(gradient.angle).to_radians() - std::f32::consts::FRAC_PI_2, &gradient_stops(gradient, reach as f32 / GRADIENT_MIN_LETTERS as f32, phase as f32 / GRADIENT_PHASES as f32), Interpolation { space: ColorSpace::Srgb, hue: HueMethod::Shorter }).ok()?;
            self.name_gradients.insert(key.clone(), effect);
        }
        self.name_gradients.get(&key).cloned()
    }

    /// The name itself as it is drawn everywhere (the element named `{id}.name`): in its color, or in its gradient pixel by pixel, with the role's glow around it. `font` is the
    /// font of the text around it when it is part of a line of text (the default font otherwise).
    pub(super) fn name_text(&mut self, ui: &mut Ui<'_>, id: &str, name: &str, size: u16, font: Option<u16>, look: &NameLook) {
        // The glow is a property of the name's element (the engine's `glow`): the element and everything inside it, its gradient made first, is drawn into the frame's glow mask,
        // clipped as its containers clip it, and the one bloom of the frame spreads its light over the whole window.
        let mut desc = ElementDesc::new().id(format!("{id}.name")).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight);
        if look.bloom != 0 {
            desc = desc.glow(glow_of(look.bloom));
        }
        let _name = ui.element(&desc);
        self.name_body(ui, id, name, size, font, look);
    }

    /// A round dot `size` across that looks as a name of this role does: its color, or its moving gradient (the whole gradient across the dot, pixel by pixel), and its glow.
    pub(super) fn role_dot(&mut self, ui: &mut Ui<'_>, id: &str, size: f32, color: Rgba, gradient: &NameGradient, bloom: u8) {
        let mut desc = ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(size)).height(Sizing::Fixed(size)).corner_radius(CornerRadius::all(size / 2.0));
        if gradient.is_set() {
            // The element is white and the effect gives each of its pixels the gradient's color there.
            desc = desc.background(Vec4::ONE).effect(self.gradient_effect(gradient, GRADIENT_MIN_LETTERS));
            if gradient.motion != cryptiom_client_model::app::Motion::Still {
                ui.engine().request_redraw_after(move_interval(gradient));
            }
        } else {
            desc = desc.background(c(color));
        }
        if bloom != 0 && (gradient.is_set() || color != Rgba::default()) {
            desc = desc.glow(glow_of(bloom));
        }
        let _dot = ui.element(&desc);
    }

    /// The text of a name in its color, or in its gradient pixel by pixel (ids under `id`).
    fn name_body(&mut self, ui: &mut Ui<'_>, id: &str, name: &str, size: u16, font: Option<u16>, look: &NameLook) {
        let moving = look.gradient.is_set();
        if moving {
            // The name is drawn once, in any one color, inside an element whose effect gives every pixel of it the color of the gradient at that pixel (the pixel's place along
            // the gradient, not its letter's).
            let gradient = self.gradient_effect(&look.gradient, name.chars().count());
            // The element the effect is on is a whole number of pixels across, from the size its text had last time: the engine draws an effect's element into a picture of
            // its own as big as the element's box, and that picture is made again whenever the size changes, which a box of some fraction of a pixel does when it moves
            // across the pixel grid (as it does when a page scrolls).
            let (w, h) = ui.element_bounds(&format!("{id}.paint.text")).map_or((Sizing::Fit, Sizing::Fit), |(_, s)| (Sizing::Fixed(s.x.ceil()), Sizing::Fixed(s.y.ceil())));
            let _painted = ui.element(&ElementDesc::new().id(format!("{id}.paint")).width(w).height(h).direction(Direction::LeftToRight).effect(gradient));
            let _text = ui.element(&ElementDesc::new().id(format!("{id}.paint.text")).width(Sizing::Fit).height(Sizing::Fit));
            ui.text(name, &TextStyle { color: c([1.0, 1.0, 1.0, 1.0]), font_size: size, font_id: font.unwrap_or(TextStyle::default().font_id), ..TextStyle::default() });
        } else {
            ui.text(name, &TextStyle { color: c(look.color), font_size: size, font_id: font.unwrap_or(TextStyle::default().font_id), ..TextStyle::default() });
        }
        // The colors move (unless they are still): the window is drawn again soon.
        if moving && look.gradient.motion != cryptiom_client_model::app::Motion::Still {
            ui.engine().request_redraw_after(move_interval(&look.gradient));
        }
    }

    /// Draws a name, the icon of their role and their clan tag, in that order, `size` points tall. `id` names the row; `gid` is the server whose emoji the icon is one of.
    pub(super) fn name_plate(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, gid: &str, name: &str, size: u16, look: &NameLook) {
        let _row = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(GAP).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        self.name_text(ui, id, name, size, None, look);
        if !look.icon.is_empty()
            && let Some(e) = self.snapshot.guild(gid).and_then(|g| g.expressions.iter().find(|e| !e.sound && e.hash == look.icon).cloned())
        {
            self.draw_emoji(ui, &format!("{id}.icon"), gid, &e, f32::from(size));
        }
        if !look.clan.is_empty() {
            let _tag = ui.element(&ElementDesc::new().id(format!("{id}.clan")).width(Sizing::Fit).height(Sizing::Fit).padding(Padding::all(TAG_REACH - TAG_LINE)).border(Border::all(c([t.text_muted[0], t.text_muted[1], t.text_muted[2], 1.0]), TAG_LINE)).corner_radius(CornerRadius::all(3.0)).align(ChildAlignment::center()));
            ui.text(&look.clan, &TextStyle { color: c(t.text_muted), font_size: size, ..TextStyle::default() });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_client_model::app::MIN_SPEED;

    fn rgb(stop: &GradientStop) -> [f32; 3] {
        [stop.color.x, stop.color.y, stop.color.z]
    }

    #[test]
    fn the_stops_follow_the_gradient_from_end_to_end_and_move_with_the_drift() {
        let g = NameGradient { colors: vec![0xFF0000, 0x00FF00, 0x0000FF], ..NameGradient::default() };
        let stops = gradient_stops(&g, 1.0, 0.0);
        assert_eq!(stops.len(), GRADIENT_SAMPLES + 1);
        assert_eq!((stops[0].position, stops[GRADIENT_SAMPLES].position), (0.0, 1.0), "from one end to the other");
        assert!(stops.windows(2).all(|w| w[1].position > w[0].position), "in ascending order, as the engine needs");
        for stop in &stops {
            let at = g.at(stop.position);
            assert_eq!(rgb(stop), [at[0], at[1], at[2]], "each stop is the gradient's color at its place");
        }
        // Moving the colors on by a quarter trip puts what was a quarter of the way along at the start; a short name shows only the start of the gradient.
        let moved = gradient_stops(&g, 1.0, -0.25);
        let at = g.at(0.25);
        assert_eq!(rgb(&moved[0]), [at[0], at[1], at[2]]);
        let short = gradient_stops(&g, 0.5, 0.0);
        let at = g.at(0.5);
        assert_eq!(rgb(&short[GRADIENT_SAMPLES]), [at[0], at[1], at[2]], "the end of a short name is half way along");
    }

    #[test]
    fn the_window_is_drawn_again_when_the_colors_have_moved_a_step_and_never_oftener_than_the_screen_needs() {
        let at = |speed| move_interval(&NameGradient { colors: vec![1, 2], speed, ..NameGradient::default() });
        assert_eq!(at(100), MOVE_FASTEST, "the fastest is drawn at the screen's pace");
        let step = std::time::Duration::from_secs_f64(1.0 / (f64::from(GRADIENT_PHASES) * f64::from(MIN_SPEED) / 100.0));
        assert!(at(MIN_SPEED).abs_diff(step.min(MOVE_SLOWEST)) < std::time::Duration::from_millis(1));
        // A gradient whose travel is across it hardly moves, and is drawn again as seldom as can be.
        assert_eq!(move_interval(&NameGradient { colors: vec![1, 2], angle: 90, flow: Some(0), ..NameGradient::default() }), MOVE_SLOWEST);
        assert!(at(25) >= at(50) && at(50) >= at(100), "slower colors are drawn again less often");
    }

    #[test]
    fn the_color_never_jumps_between_two_places_along_the_name() {
        let g = NameGradient { colors: vec![0xFF0000, 0x0000FF], ..NameGradient::default() };
        for drift in [0.0, 0.37, -0.81, 1.9] {
            let stops = gradient_stops(&g, 1.0, drift);
            for w in stops.windows(2) {
                let jump = (0..3).map(|k| (rgb(&w[0])[k] - rgb(&w[1])[k]).abs()).fold(0.0, f32::max);
                assert!(jump < 0.1, "an edge at {} with drift {drift}", w[0].position);
            }
        }
    }
}

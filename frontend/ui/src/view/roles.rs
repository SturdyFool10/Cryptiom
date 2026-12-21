//! The roles dialog: the list of roles, and an editor for one with its name, color (one color, picked, or a gradient that is designed), icon, whether its members are
//! listed apart, whether newcomers get it, and every permission.

use client_model::app::{BLOOM_MAX, BLOOM_MIN, BLOOM_USUAL, clean_bloom, GRADIENT_MAX_COLORS, GRADIENT_MIN_COLORS, GuildSnap, MAX_SCALE, MAX_SPEED, MIN_SCALE, MIN_SPEED, Motion, NameGradient, RoleSnap, perm};
use sturdy::widgets::{SliderConfig, SliderInput, SliderStyle};

use super::nameplate::NameLook;
use super::typography::{ColorTarget, OptionKind};
use super::*;

/// What color a role gives its holders' names.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ColorMode {
    None,
    One,
    Gradient,
}

/// The role being made or changed.
pub(super) struct Editing {
    /// `None` is a role that does not exist yet.
    role: Option<String>,
    permissions: u64,
    default: bool,
    /// How strongly the name glows, in percent of the usual glow; 0 for no glow.
    bloom: u8,
    /// Its members are listed apart from the others, under its name.
    hoist: bool,
    /// The hash of the custom emoji drawn after the name; empty for none.
    icon: String,
    mode: ColorMode,
    /// The one color (`0xRRGGBB`).
    color: u32,
    /// The gradient being designed (kept while another mode is chosen, so it is not lost), and which of its colors is being edited.
    gradient: NameGradient,
    selected: usize,
}

/// The colors a gradient starts with when one is first asked for: the role's color, and a partner for it.
const FIRST_GRADIENT: [u32; 2] = [0x5865F2, 0xEB459E];

impl Editing {
    fn new(role: Option<String>, permissions: u64, default: bool) -> Self {
        Self { role, permissions, default, bloom: 0, hoist: false, icon: String::new(), mode: ColorMode::None, color: 0, gradient: NameGradient::default(), selected: 0 }
    }

    fn from_role(r: &RoleSnap) -> Self {
        let mode = if r.gradient.is_set() { ColorMode::Gradient } else if r.color != 0 { ColorMode::One } else { ColorMode::None };
        Self { bloom: r.bloom, hoist: r.hoist, icon: r.icon.clone(), mode, color: r.color, gradient: r.gradient.clone(), ..Self::new(Some(r.id.clone()), r.permissions, r.default) }
    }

    /// What the role gives names now, as it would be saved: the color, and the gradient when that is what was chosen.
    fn look(&self) -> (u32, NameGradient) {
        match self.mode {
            ColorMode::None => (0, NameGradient::default()),
            ColorMode::One => (self.color, NameGradient::default()),
            ColorMode::Gradient => {
                let g = self.gradient.clean();
                (g.colors.first().copied().unwrap_or(0), g)
            }
        }
    }

    /// A color was picked for the one color, or for color `i` of the gradient.
    pub(super) fn set_color(&mut self, i: usize, rgb: u32) {
        match self.mode {
            ColorMode::Gradient => {
                if let Some(slot) = self.gradient.colors.get_mut(i) {
                    *slot = rgb;
                }
            }
            _ => self.color = rgb,
        }
    }

    /// Makes sure a gradient has colors to work on.
    fn seed_gradient(&mut self) {
        if self.gradient.colors.len() < GRADIENT_MIN_COLORS {
            let first = if self.color != 0 { self.color } else { FIRST_GRADIENT[0] };
            self.gradient.colors = vec![first, FIRST_GRADIENT[1]];
            self.gradient.positions.clear();
        }
        self.selected = self.selected.min(self.gradient.colors.len().saturating_sub(1));
    }

    /// Adds a color in the middle of the widest gap (in the color the gradient has there), and selects it.
    fn add_color(&mut self) {
        let n = self.gradient.colors.len();
        if n >= GRADIENT_MAX_COLORS {
            return;
        }
        let mut places: Vec<f32> = self.gradient.places();
        // The gaps between neighbours, and the one from the last back round to the first.
        let (mut at, mut widest) = (n, 1.0 - places[n - 1] + places[0]);
        for i in 0..n - 1 {
            if places[i + 1] - places[i] > widest {
                (at, widest) = (i + 1, places[i + 1] - places[i]);
            }
        }
        let middle = if at == n { (places[n - 1] + widest / 2.0).min(1.0) } else { places[at - 1] + widest / 2.0 };
        let picked = self.gradient.stops_at(middle);
        let color = ((picked[0] * 255.0).round() as u32) << 16 | ((picked[1] * 255.0).round() as u32) << 8 | (picked[2] * 255.0).round() as u32;
        places.insert(at, middle);
        self.gradient.colors.insert(at, color);
        self.gradient.positions = places.iter().map(|p| (p * 100.0).round().clamp(0.0, 100.0) as u8).collect();
        self.selected = at;
    }

    fn remove_color(&mut self, i: usize) {
        if self.gradient.colors.len() <= GRADIENT_MIN_COLORS || i >= self.gradient.colors.len() {
            return;
        }
        let evenly = self.gradient.positions.len() != self.gradient.colors.len();
        self.gradient.colors.remove(i);
        if evenly {
            self.gradient.positions.clear();
        } else {
            self.gradient.positions.remove(i);
        }
        self.selected = self.selected.min(self.gradient.colors.len() - 1);
    }
}

impl ClientView {
    pub(super) fn role_manager(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap) {
        ui.text("Roles give people permissions and a name color. A person's name takes the color of their highest role that has one. Everyone starts with @everyone's permissions.", &text(t, 13, true));
        for r in &g.roles {
            self.role_row(ui, t, g, r);
        }
        if self.forms.role_edit.is_none() && button(ui, t, "role.new", "New role", true) {
            self.forms.role_edit = Some(Editing::new(None, perm::BASIC, false));
            self.set_field("form.rolename", "");
        }
        if self.forms.role_edit.is_some() {
            self.role_editor(ui, t, g);
        }
    }

    fn role_row(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, r: &RoleSnap) {
        let _row = ui.element(&ElementDesc::new().id(format!("role.row.{}", r.id)).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        // Everyone is in @everyone, though it is not on the list of the roles they hold.
        let holders = holder_count(g, r);
        {
            let _name = ui.element(&ElementDesc::new().id(format!("role.name.{}", r.id)).width(Sizing::Grow).height(Sizing::Fit));
            let mut words = format!("{}  ({} {})", r.name, holders, if holders == 1 { "member" } else { "members" });
            if r.default {
                words.push_str("  - given to newcomers");
            }
            if r.hoist {
                words.push_str("  - listed apart");
            }
            // The name as its holders have it: in its color, or a gradient that moves.
            let look = NameLook { color: if r.color != 0 { profile::rgb(r.color) } else { t.text }, gradient: r.gradient.clone(), bloom: r.bloom, icon: r.icon.clone(), clan: String::new() };
            let _line = ui.element(&ElementDesc::new().id(format!("role.line.{}", r.id)).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(2).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            let (name, rest) = (r.name.clone(), words[r.name.len()..].to_owned());
            self.name_plate(ui, t, &format!("role.plate.{}", r.id), &g.id, &name, 14, &look);
            ui.text(&rest, &text(t, 14, false));
        }
        if button(ui, t, &format!("role.edit.{}", r.id), "Edit", self.forms.role_edit.as_ref().is_some_and(|e| e.role.as_deref() == Some(&r.id))) {
            self.forms.role_edit = Some(Editing::from_role(r));
            self.set_field("form.rolename", if r.is_everyone { "" } else { &r.name });
        }
        if !r.is_everyone && button(ui, t, &format!("role.del.{}", r.id), "Delete", false) {
            self.cmd(Command::DeleteRole { guild: g.id.clone(), role: r.id.clone() });
            if self.forms.role_edit.as_ref().is_some_and(|e| e.role.as_deref() == Some(&r.id)) {
                self.forms.role_edit = None;
            }
        }
    }

    fn role_editor(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap) {
        let Some(mut edit) = self.forms.role_edit.take() else { return };
        let everyone = edit.role.as_deref().is_some_and(|id| g.roles.iter().any(|r| r.id == id && r.is_everyone));
        ui.text(&if edit.role.is_none() { "New role".to_owned() } else if everyone { "@everyone".to_owned() } else { "Edit role".to_owned() }, &text(t, 16, false));
        if !everyone {
            self.field(ui, t, "form.rolename", "Role name (for example Moderators)", false);
            self.role_color_section(ui, t, &mut edit);
            self.role_icon_picker(ui, t, g, &mut edit.icon);
            if self.option_row(ui, t, "role.hoist", ("Show members with this role separately", Some("In the member list, people who have this role are listed under its name, apart from everyone else. Someone with several such roles is listed under their highest.")), edit.hoist, OptionKind::Checkbox) {
                edit.hoist = !edit.hoist;
            }
            if self.option_row(ui, t, "role.default", ("Give to everyone who joins", Some("So newcomers have this role (and its color) from the start")), edit.default, OptionKind::Checkbox) {
                edit.default = !edit.default;
            }
        }
        for (title, items) in perm::GROUPS {
            // Only what you hold yourself can be given away.
            self.group(ui, t, (&format!("role.perm.group.{title}"), title), 2, title == "Text", |this: &mut Self, ui: &mut Ui<'_>| {
                for (bit, label, hint) in items {
                    let held = g.my_permissions & perm::ADMINISTRATOR != 0 || g.my_permissions & bit != 0;
                    let on = edit.permissions & bit != 0;
                    let hint = if held { *hint } else { "You do not hold this yourself, so you cannot give it" };
                    if this.option_row(ui, t, &format!("role.perm.{bit}"), (label, Some(hint)), on, OptionKind::Checkbox) && held {
                        edit.permissions ^= bit;
                    }
                }
            });
        }
        let name = self.value("form.rolename");
        let ready = everyone || !name.trim().is_empty();
        let _row = ui.element(&ElementDesc::new().id("role.save.row".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
        let mut keep = true;
        if button(ui, t, "role.save", if edit.role.is_none() { "Create role" } else { "Save role" }, ready) && ready {
            let (color, gradient) = edit.look();
            self.cmd(Command::SaveRole { guild: g.id.clone(), role: edit.role.clone(), name, color, gradient, bloom: if color != 0 { clean_bloom(edit.bloom) } else { 0 }, hoist: edit.hoist, icon: edit.icon.clone(), permissions: edit.permissions, default: edit.default });
            keep = false;
        }
        if button(ui, t, "role.cancel", "Close editor", false) {
            keep = false;
        }
        if keep {
            self.forms.role_edit = Some(edit);
        }
    }

    /// The role's name color: none, one color from the color picker, or a gradient from the designer; with a glow, and a name to see it on.
    fn role_color_section(&mut self, ui: &mut Ui<'_>, t: &Theme, edit: &mut Editing) {
        ui.text("Name color", &text(t, 14, false));
        {
            let _modes = ui.element(&ElementDesc::new().id("role.mode".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6));
            for (mode, label) in [(ColorMode::None, "No color"), (ColorMode::One, "One color"), (ColorMode::Gradient, "Gradient")] {
                if button(ui, t, &format!("role.mode.{label}"), label, edit.mode == mode) {
                    edit.mode = mode;
                    match mode {
                        ColorMode::One if edit.color == 0 => edit.color = edit.gradient.colors.first().copied().unwrap_or(FIRST_GRADIENT[0]),
                        ColorMode::Gradient => edit.seed_gradient(),
                        _ => {}
                    }
                }
            }
        }
        match edit.mode {
            ColorMode::None => {}
            ColorMode::One => {
                let _row = ui.element(&ElementDesc::new().id("role.one".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                if self.color_swatch(ui, t, "role.one.swatch", edit.color) {
                    self.open_role_color(edit.color, 0);
                }
                ui.text(&format!("#{:06x}", edit.color), &text(t, 13, true));
            }
            ColorMode::Gradient => self.gradient_designer(ui, t, edit),
        }
        if edit.mode != ColorMode::None && self.option_row(ui, t, "role.bloom", ("Glow (bloom)", Some("A soft glow around the name, in the color the middle of it has.")), edit.bloom != 0, OptionKind::Checkbox) {
            edit.bloom = if edit.bloom == 0 { BLOOM_USUAL } else { 0 };
        }
        if edit.mode != ColorMode::None && edit.bloom != 0 {
            ui.text(&format!("Glow strength: {}%", edit.bloom), &text(t, 12, true));
            let strength = self.small_slider(ui, t, "role.glow.strength", f64::from(BLOOM_MIN), f64::from(BLOOM_MAX), f64::from(edit.bloom));
            if (strength - f64::from(edit.bloom)).abs() >= 1.0 {
                edit.bloom = strength as u8;
            }
        }
        if edit.mode != ColorMode::None {
            // The name as its holders will see it.
            let (color, gradient) = edit.look();
            let look = NameLook { color: if color != 0 { profile::rgb(color) } else { t.text }, gradient, bloom: edit.bloom, icon: String::new(), clan: String::new() };
            ui.text("Preview", &text(t, 12, true));
            self.name_plate(ui, t, "role.preview", "", "Preview of the name", 18, &look);
        }
    }

    /// The engine gradient the designer's bar is drawn with: the colors where they sit, from one end to the other (not as they move), kept until they change.
    fn designer_bar(&mut self, gradient: &NameGradient) -> Option<sturdy::ui_effects::UiEffect> {
        use sturdy::ui_effects::{ColorSpace, GradientStop, HueMethod, Interpolation, UiEffect};
        let key = (gradient.colors.clone(), gradient.positions.clone());
        if self.anim.designer_bar.as_ref().is_none_or(|(k, _)| *k != key) {
            let places = gradient.places();
            let ordered = places.windows(2).all(|w| w[1] >= w[0]);
            let stops: Vec<GradientStop> = gradient
                .colors
                .iter()
                .enumerate()
                .map(|(i, rgb)| {
                    let at = if ordered { places[i] } else { i as f32 / gradient.colors.len().saturating_sub(1).max(1) as f32 };
                    GradientStop::new(Vec4::new(((rgb >> 16) & 0xFF) as f32 / 255.0, ((rgb >> 8) & 0xFF) as f32 / 255.0, (rgb & 0xFF) as f32 / 255.0, 1.0), at)
                })
                .collect();
            let effect = UiEffect::linear_gradient(0.0, &stops, Interpolation { space: ColorSpace::Srgb, hue: HueMethod::Shorter }).ok()?;
            self.anim.designer_bar = Some((key, effect));
        }
        self.anim.designer_bar.as_ref().map(|(_, e)| e.clone())
    }

    /// A square of a color that is a button: opens the color picker.
    fn color_swatch(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, color: u32) -> bool {
        let hot = ui.hovered(id);
        {
            let _swatch = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(40.0)).height(Sizing::Fixed(28.0)).background(c(profile::rgb(color))).corner_radius(CornerRadius::all(8.0)).border(Border::all(c(if hot { t.text } else { t.divider }), if hot { 2 } else { 1 })).cursor(HAND));
        }
        ui.clicked(id)
    }

    /// Opens the color picker for the role's one color (`which` 0) or one of the gradient's colors.
    fn open_role_color(&mut self, rgb: u32, which: usize) {
        if self.profile.color_dialog.is_some() {
            return;
        }
        let v = profile::rgb(rgb);
        self.profile.color_dialog = Some(super::ColorDialog { state: sturdy::widgets::ColorPickerState::new(), color: Vec4::new(v[0], v[1], v[2], 1.0), target: ColorTarget::Role(which) });
    }

    /// A slider across the width of what it sits in, on `min..=max` in whole steps.
    fn small_slider(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, min: f64, max: f64, value: f64) -> f64 {
        let style = SliderStyle { track: c(t.divider), fill: c(t.accent), thumb: c(t.text), thumb_hovered: c(t.text), thumb_dragging: c(t.accent), ..SliderStyle::default() };
        let config = SliderConfig { min, max, step: Some(1.0), ..SliderConfig::default() };
        let state = self.sliders.entry(id.to_owned()).or_default();
        ui.slider(&ElementDesc::new().id(id.to_owned().into()).width(Sizing::Grow).height(Sizing::Fixed(24.0)), &config, &style, state, value, &SliderInput::default(), true).value
    }

    /// The gradient designer, built the way the color picker is (a big picture of the thing being made, with the controls under it): a bar that shows the colors where they
    /// sit, with a handle for each to choose it by; the chosen color's own controls (its color from the picker, its place, take it away, add another); the way the
    /// gradient runs across a name (an angle in degrees, with the usual ones to hand); and how it moves (which way, how fast).
    fn gradient_designer(&mut self, ui: &mut Ui<'_>, t: &Theme, edit: &mut Editing) {
        edit.seed_gradient();
        const BAR_W: f32 = 360.0;
        const HANDLE: f32 = 14.0;
        let _card = ui.element(&ElementDesc::new().id("role.designer".into()).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(12)).child_gap(8).background(c(t.raised)).corner_radius(CornerRadius::all(10.0)).border(Border::all(c(t.divider), 1)));
        // The bar: the gradient from the start to the end of its line, as it is before it moves.
        {
            // One element with the engine's gradient on it, so the colors are mixed by the same code that draws the name and run smoothly from end to end.
            let bar = self.designer_bar(&edit.gradient);
            let _bar = ui.element(&ElementDesc::new().id("role.designer.bar".into()).width(Sizing::Fixed(BAR_W)).height(Sizing::Fixed(28.0)).background(Vec4::ONE).corner_radius(CornerRadius::all(8.0)).effect(bar));
        }
        // The handles, one for each color, at its place under the bar; the chosen one is lit.
        {
            let _handles = ui.element(&ElementDesc::new().id("role.designer.handles".into()).width(Sizing::Fixed(BAR_W)).height(Sizing::Fixed(22.0)).direction(Direction::LeftToRight));
            let places = edit.gradient.places();
            let mut used = 0.0;
            for (i, color) in edit.gradient.colors.clone().into_iter().enumerate() {
                let x = (places[i] * (BAR_W - HANDLE)).max(used);
                if x > used {
                    let _gap = ui.element(&ElementDesc::new().id(format!("role.designer.gap.{i}")).width(Sizing::Fixed(x - used)).height(Sizing::Fixed(1.0)));
                }
                let id = format!("role.designer.handle.{i}");
                let chosen = i == edit.selected;
                {
                    let _handle = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Fixed(HANDLE)).height(Sizing::Fixed(22.0)).background(c(profile::rgb(color))).corner_radius(CornerRadius::all(4.0)).border(Border::all(c(if chosen { t.text } else { t.divider }), if chosen { 3 } else { 1 })).cursor(HAND));
                }
                if ui.clicked(&id) {
                    edit.selected = i;
                }
                used = x + HANDLE;
            }
        }
        // The chosen color.
        let sel = edit.selected.min(edit.gradient.colors.len() - 1);
        {
            let _row = ui.element(&ElementDesc::new().id("role.designer.color".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            ui.text(&format!("Color {} of {}", sel + 1, edit.gradient.colors.len()), &text(t, 13, false));
            let rgb = edit.gradient.colors[sel];
            if self.color_swatch(ui, t, "role.designer.swatch", rgb) {
                self.open_role_color(rgb, sel);
            }
            ui.text(&format!("#{rgb:06x}"), &text(t, 12, true));
            if edit.gradient.colors.len() < GRADIENT_MAX_COLORS && button(ui, t, "role.designer.add", "Add a color", false) {
                edit.add_color();
            }
            if edit.gradient.colors.len() > GRADIENT_MIN_COLORS && button(ui, t, "role.designer.remove", "Take this one away", false) {
                edit.remove_color(sel);
            }
        }
        // Where it sits: between its neighbours, which it cannot pass. (A color may have just been added or taken away: which one is chosen is read again.)
        let sel = edit.selected.min(edit.gradient.colors.len() - 1);
        {
            let places = edit.gradient.places();
            let (low, high) = (if sel == 0 { 0.0 } else { places[sel - 1] }, places.get(sel + 1).copied().unwrap_or(1.0));
            let (low, high) = (f64::from((low * 100.0).round()), f64::from((high * 100.0).round()));
            ui.text(&format!("Place along the gradient: {}%", (places[sel] * 100.0).round()), &text(t, 12, true));
            let now = f64::from((places[sel] * 100.0).round());
            let asked = self.small_slider(ui, t, "role.designer.place", 0.0, 100.0, now).clamp(low, high);
            if (asked - now).abs() >= 1.0 {
                let mut set: Vec<u8> = places.iter().map(|p| (p * 100.0).round() as u8).collect();
                set[sel] = asked as u8;
                edit.gradient.positions = set;
            }
            if button(ui, t, "role.designer.even", "Spread the colors evenly", false) {
                edit.gradient.positions.clear();
            }
        }
        // Which way it runs across a name.
        ui.text(&format!("Direction across the name: {} degrees (0 runs upward, 90 to the right)", edit.gradient.angle), &text(t, 12, true));
        let angle = self.small_slider(ui, t, "role.designer.angle", 0.0, 359.0, f64::from(edit.gradient.angle));
        if (angle - f64::from(edit.gradient.angle)).abs() >= 1.0 {
            edit.gradient.angle = angle as u16;
        }
        {
            let _presets = ui.element(&ElementDesc::new().id("role.designer.angles".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(4));
            for degrees in [0u16, 45, 90, 135, 180, 225, 270, 315] {
                if button(ui, t, &format!("role.designer.angle.{degrees}"), &format!("{degrees}"), edit.gradient.angle == degrees) {
                    edit.gradient.angle = degrees;
                }
            }
        }
        // How it is laid out: how wide, and where it starts.
        ui.text(&format!("Gradient scale: {}% (less packs more of the gradient into a name, more shows part of it)", edit.gradient.scale), &text(t, 12, true));
        let scale = self.small_slider(ui, t, "role.designer.scale", f64::from(MIN_SCALE), f64::from(MAX_SCALE), f64::from(edit.gradient.scale));
        if (scale - f64::from(edit.gradient.scale)).abs() >= 1.0 {
            edit.gradient.scale = scale as u16;
        }
        ui.text(&format!("Start: {}% of the way along", edit.gradient.offset), &text(t, 12, true));
        let start = self.small_slider(ui, t, "role.designer.offset", 0.0, 99.0, f64::from(edit.gradient.offset));
        if (start - f64::from(edit.gradient.offset)).abs() >= 1.0 {
            edit.gradient.offset = start as u8;
        }
        // How it moves.
        {
            let _moves = ui.element(&ElementDesc::new().id("role.designer.moves".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            ui.text("Colors move", &text(t, 13, false));
            for motion in [Motion::Forward, Motion::Backward, Motion::Still] {
                if button(ui, t, &format!("role.designer.motion.{}", motion.label()), motion.label(), edit.gradient.motion == motion) {
                    edit.gradient.motion = motion;
                }
            }
        }
        if edit.gradient.motion != Motion::Still {
            // The way the colors travel can be its own: they move along the gradient by as much of it as lies that way.
            let own = edit.gradient.flow.is_some();
            {
                let _flow = ui.element(&ElementDesc::new().id("role.designer.flow".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                ui.text("Travel", &text(t, 13, false));
                if button(ui, t, "role.designer.flow.with", "Along the gradient", !own) {
                    edit.gradient.flow = None;
                }
                if button(ui, t, "role.designer.flow.own", "Its own direction", own) && !own {
                    edit.gradient.flow = Some(edit.gradient.angle);
                }
            }
            if let Some(flow) = edit.gradient.flow {
                ui.text(&format!("Travel direction: {flow} degrees (the colors move {}% as fast along the gradient as they would with it)", (edit.gradient.along_factor() * 100.0).round()), &text(t, 12, true));
                let asked = self.small_slider(ui, t, "role.designer.flow.angle", 0.0, 359.0, f64::from(flow));
                if (asked - f64::from(flow)).abs() >= 1.0 {
                    edit.gradient.flow = Some(asked as u16);
                }
            }
            ui.text(&format!("Speed: {} trips along the gradient every ten seconds", f32::from(edit.gradient.speed) / 10.0), &text(t, 12, true));
            let speed = self.small_slider(ui, t, "role.designer.speed", f64::from(MIN_SPEED), f64::from(MAX_SPEED), f64::from(edit.gradient.speed));
            if (speed - f64::from(edit.gradient.speed)).abs() >= 1.0 {
                edit.gradient.speed = speed as u8;
            }
        }
    }

    /// The role's icon: one of the server's custom emoji (a picture that can move and be see-through), or none. Drawn after the name of everyone who holds the role.
    fn role_icon_picker(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, icon: &mut String) {
        ui.text("Role icon, drawn after the name (one of this server's custom emoji):", &text(t, 13, false));
        let pictures: Vec<_> = g.expressions.iter().filter(|e| !e.sound).cloned().collect();
        let _row = ui.element(&ElementDesc::new().id("role.icon.row".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        if button(ui, t, "role.icon.none", "No icon", icon.is_empty()) {
            icon.clear();
        }
        if pictures.is_empty() {
            ui.text("This server has no custom emoji yet: add one in its emoji settings first.", &text(t, 12, true));
        }
        for e in pictures {
            let id = format!("role.icon.{}", e.hash);
            let chosen = *icon == e.hash;
            {
                let _b = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Fixed(32.0)).height(Sizing::Fixed(32.0)).background(c(if chosen { t.accent } else if ui.hovered(&id) { t.hover } else { t.surface })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
                if !self.draw_emoji(ui, &format!("{id}.picture"), &g.id, &e, 22.0) {
                    ui.text(&e.name, &text(t, 10, true));
                }
            }
            if ui.clicked(&id) {
                *icon = e.hash.clone();
            }
        }
    }

    pub(super) fn set_field(&mut self, id: &str, words: &str) {
        self.inputs.fields.entry(id.to_owned()).or_default().set_text(words);
    }
}

/// How many people hold a role: everyone is in @everyone (it is not among the roles a member lists), and for any other role it is the members who list it.
pub(super) fn holder_count(g: &GuildSnap, r: &RoleSnap) -> usize {
    if r.is_everyone { g.members.len() } else { g.members.iter().filter(|m| m.roles.contains(&r.name)).count() }
}

#[cfg(test)]
mod tests {
    use super::holder_count;
    use client_model::app::{GuildSnap, MemberSnap, RoleSnap};

    #[test]
    fn everyone_counts_every_member_and_another_role_counts_those_who_hold_it() {
        let g = GuildSnap { members: vec![MemberSnap { roles: vec!["Mods".into()], ..Default::default() }, MemberSnap::default(), MemberSnap::default()], ..Default::default() };
        assert_eq!(holder_count(&g, &RoleSnap { name: "@everyone".into(), is_everyone: true, ..Default::default() }), 3);
        assert_eq!(holder_count(&g, &RoleSnap { name: "Mods".into(), ..Default::default() }), 1);
        assert_eq!(holder_count(&g, &RoleSnap { name: "Nobody".into(), ..Default::default() }), 0);
    }
}

#[cfg(test)]
mod editing_tests {
    use super::*;

    fn eight() -> Editing {
        let mut e = Editing::new(None, 0, false);
        e.mode = ColorMode::Gradient;
        e.gradient.colors = (1..=GRADIENT_MAX_COLORS as u32).collect();
        e
    }

    #[test]
    fn taking_the_chosen_color_away_leaves_a_color_chosen_whichever_it_was() {
        // The last of all of them, then the one before it, down to the two that are the least a gradient has.
        let mut e = eight();
        e.selected = GRADIENT_MAX_COLORS - 1;
        while e.gradient.colors.len() > GRADIENT_MIN_COLORS {
            let at = e.selected;
            e.remove_color(at);
            assert!(e.selected < e.gradient.colors.len(), "{} of {}", e.selected, e.gradient.colors.len());
            assert_eq!(e.gradient.places().len(), e.gradient.colors.len());
        }
        e.remove_color(0);
        assert_eq!(e.gradient.colors.len(), GRADIENT_MIN_COLORS, "two is the least");
        // The same with places that were set.
        let mut e = eight();
        e.gradient.positions = (0..GRADIENT_MAX_COLORS as u8).map(|i| i * 10).collect();
        e.remove_color(GRADIENT_MAX_COLORS - 1);
        assert_eq!((e.gradient.colors.len(), e.gradient.positions.len()), (GRADIENT_MAX_COLORS - 1, GRADIENT_MAX_COLORS - 1));
    }

    #[test]
    fn adding_a_color_chooses_it_and_keeps_every_color_with_its_place() {
        let mut e = Editing::new(None, 0, false);
        e.mode = ColorMode::Gradient;
        e.seed_gradient();
        while e.gradient.colors.len() < GRADIENT_MAX_COLORS {
            e.add_color();
            assert!(e.selected < e.gradient.colors.len());
            assert_eq!(e.gradient.positions.len(), e.gradient.colors.len());
            assert!(e.gradient.positions.windows(2).all(|w| w[0] <= w[1]), "still in order: {:?}", e.gradient.positions);
        }
        e.add_color();
        assert_eq!(e.gradient.colors.len(), GRADIENT_MAX_COLORS, "eight is the most");
    }
}

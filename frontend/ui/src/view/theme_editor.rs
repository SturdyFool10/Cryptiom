//! The theme customizer: make a theme of your own, from plain tones or a gradient, and change any color it uses. The window shows the theme
//! as it is being made; Save keeps it in the themes folder, Cancel puts back what was there.

use cryptiom_client_model::theme::{Color, Gradient, Palette, PaletteSlot, palette_from_colors};
use sturdy::ui_effects::UiEffect;
use sturdy::widgets::{SliderConfig, SliderInput, SliderStyle};

use super::typography::{ColorTarget, OptionKind, ThemeColor};
use super::*;

/// A theme being made.
pub(super) struct ThemeEditor {
    /// Whether the panels are light (dark text) or dark (light text) when they are worked out from the colors.
    light: bool,
    /// A gradient behind the window, or plain tones.
    gradient: bool,
    /// The colors the panels are worked out from: one to seven (a gradient has two to seven). Plain tones use the first.
    colors: Vec<Color>,
    angle: i32,
    strength: u8,
    /// Every color the theme uses. Worked out from `colors` when those change, and changeable one by one.
    palette: Palette,
    /// The theme to go back to on Cancel.
    before: std::sync::Arc<Theme>,
    /// The gradient strip, and what it was made for.
    preview: Option<(Gradient, UiEffect)>,
}

impl ThemeEditor {
    fn used_colors(&self) -> &[Color] {
        if self.gradient { &self.colors } else { &self.colors[..1] }
    }

    fn rederive(&mut self) {
        self.palette = palette_from_colors(self.used_colors(), self.light);
    }

    fn gradient_value(&self) -> Gradient {
        Gradient { colors: self.colors.clone(), angle: self.angle, strength: self.strength }
    }

    fn theme(&self, name: &str) -> Theme {
        Theme::custom(name, self.palette, self.gradient.then(|| self.gradient_value()))
    }
}

/// A small clickable box of a color.
fn color_swatch(ui: &mut Ui<'_>, t: &Theme, id: &str, color: Color) -> bool {
    let hot = ui.hovered(id);
    {
        let _box = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(44.0)).height(Sizing::Fixed(30.0)).background(c(color.to_rgba())).border(Border::all(c(if hot { t.accent } else { t.border }), 2)).corner_radius(CornerRadius::all(6.0)).cursor(HAND));
    }
    ui.clicked(id)
}

impl ClientView {
    /// Opens the customizer on the theme in use (`from_current`), or on a new gradient theme.
    pub(super) fn start_theme_editor(&mut self, from_current: bool) {
        use cryptiom_client_model::theme::contrast;
        let current = self.theme.clone();
        let is_builtin = cryptiom_client_model::theme::builtin().iter().any(|b| b.name == current.name);
        let (editor, name) = if from_current {
            let (colors, angle, strength, gradient) = match &current.gradient {
                Some(g) => (g.colors.clone(), g.angle, g.strength, true),
                None => (vec![current.palette.bg_light], 135, 60, false),
            };
            let light = contrast(current.palette.bg_light.to_rgba(), Color::BLACK.to_rgba()) > contrast(current.palette.bg_light.to_rgba(), Color::WHITE.to_rgba());
            let name = if is_builtin { format!("{} (custom)", current.name) } else { current.name.clone() };
            (ThemeEditor { light, gradient, colors, angle, strength, palette: current.palette, before: current, preview: None }, name)
        } else {
            let colors = vec![Color::rgb(0x3a2aa6), Color::rgb(0x8a2fb0)];
            let palette = palette_from_colors(&colors, false);
            (ThemeEditor { light: false, gradient: true, colors, angle: 135, strength: 60, palette, before: current, preview: None }, "My theme".to_owned())
        };
        self.fields.entry("theme.edit.name".to_owned()).or_default().set_text(&name);
        self.theme_menu = false;
        self.theme_editor = Some(editor);
    }

    /// Opens the color picker for one of the theme's colors.
    fn pick_theme_color(&mut self, which: ThemeColor, start: Color) {
        if self.color_dialog.is_none() {
            let rgba = start.to_rgba();
            self.color_dialog = Some(super::ColorDialog { state: sturdy::widgets::ColorPickerState::new(), color: Vec4::new(rgba[0], rgba[1], rgba[2], 1.0), target: ColorTarget::Theme(which) });
        }
    }

    /// The color picker's answer for the theme being made.
    pub(super) fn apply_theme_color(&mut self, which: ThemeColor, color: Color) {
        let Some(editor) = self.theme_editor.as_mut() else { return };
        match which {
            ThemeColor::Seed(i) => {
                if let Some(seed) = editor.colors.get_mut(i) {
                    *seed = color;
                    editor.rederive();
                }
            }
            ThemeColor::Slot(slot) => slot.set(&mut editor.palette, color),
        }
    }

    /// A labelled slider; returns the value to keep.
    fn slider_row(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, label: &str, range: (f64, f64), value: f64, unit: &str) -> f64 {
        let _row = ui.element(&ElementDesc::new().id(format!("{id}.row")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        {
            let _l = ui.element(&ElementDesc::new().id(format!("{id}.label")).width(Sizing::Fixed(150.0)).height(Sizing::Fit));
            ui.text(label, &text(t, 14, false));
        }
        let style = SliderStyle { track: c(t.divider), fill: c(t.accent), thumb: c(t.text), thumb_hovered: c(t.text), thumb_dragging: c(t.accent), ..SliderStyle::default() };
        let config = SliderConfig { min: range.0, max: range.1, step: Some(1.0), ..SliderConfig::default() };
        let state = self.sliders.entry(id.to_owned()).or_default();
        let result = ui.slider(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(240.0)).height(Sizing::Fixed(24.0)), &config, &style, state, value, &SliderInput::default(), true);
        ui.text(&format!("{}{unit}", result.value.round() as i64), &text(t, 13, true));
        result.value
    }

    /// The customizer, in place of the dropdown while a theme is being made.
    pub(super) fn theme_editor_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(mut ed) = self.theme_editor.take() else { return };
        let mut pick: Option<(ThemeColor, Color)> = None;
        ui.text("Make your own theme: plain tones or a gradient, light or dark. You see it on the whole window as you change it.", &text(t, 13, true));
        self.field(ui, t, "theme.edit.name", "Theme name", false);

        // Plain tones or a gradient, and the base.
        let before = (ed.gradient, ed.light);
        if self.option_row(ui, t, "theme.edit.solid", ("Plain tones", Some("One color, like the themes without a gradient")), !ed.gradient, OptionKind::Radio) {
            ed.gradient = false;
        }
        if self.option_row(ui, t, "theme.edit.gradient", ("Gradient", Some("Two to seven colors blending behind the window")), ed.gradient, OptionKind::Radio) {
            ed.gradient = true;
            if ed.colors.len() < 2 {
                let first = ed.colors[0];
                ed.colors.push(first.mix(Color::rgb(0x8a2fb0), 0.6));
            }
        }
        if self.option_row(ui, t, "theme.edit.dark", ("Dark panels", Some("Light text")), !ed.light, OptionKind::Radio) {
            ed.light = false;
        }
        if self.option_row(ui, t, "theme.edit.light", ("Light panels", Some("Dark text")), ed.light, OptionKind::Radio) {
            ed.light = true;
        }
        if (ed.gradient, ed.light) != before {
            ed.rederive();
        }

        // The colors, each with a button to take it out when there are more than two.
        {
            ui.text(if ed.gradient { "Gradient colors, evenly spaced (click one to change it)" } else { "Tone (click it to change it)" }, &text(t, 14, false));
            let _row = ui.element(&ElementDesc::new().id("theme.edit.colors".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Top)));
            let mut remove = None;
            for i in 0..ed.used_colors().len() {
                let _column = ui.element(&ElementDesc::new().id(format!("theme.edit.seed.{i}.column")).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(4).align(ChildAlignment::new(AlignX::Center, AlignY::Top)));
                if color_swatch(ui, t, &format!("theme.edit.seed.{i}"), ed.colors[i]) {
                    pick = Some((ThemeColor::Seed(i), ed.colors[i]));
                }
                if ed.gradient && ed.colors.len() > 2 && button(ui, t, &format!("theme.edit.seed.{i}.remove"), "x", false) {
                    remove = Some(i);
                }
            }
            if ed.gradient && ed.colors.len() < Gradient::MAX_COLORS && button(ui, t, "theme.edit.add", "+", false) {
                let last = *ed.colors.last().unwrap_or(&Color::BLACK);
                ed.colors.push(last.mix(Color::WHITE, 0.25));
                ed.rederive();
            }
            if let Some(i) = remove {
                ed.colors.remove(i);
                ed.rederive();
            }
        }

        // What it looks like.
        if ed.gradient {
            let wanted = Gradient { strength: 100, ..ed.gradient_value() };
            if ed.preview.as_ref().is_none_or(|(made_for, _)| *made_for != wanted) {
                ed.preview = super::gradient_effect(&wanted, 100).ok().map(|effect| (wanted, effect));
            }
            if let Some((_, effect)) = &ed.preview {
                let _strip = ui.element(&ElementDesc::new().id("theme.edit.strip".into()).width(Sizing::Grow).height(Sizing::Fixed(44.0)).corner_radius(CornerRadius::all(8.0)).clip(Clip { follow_corners: true, ..Clip::vertical() }));
                super::gradient_fill(ui, "theme.edit.strip.layer", effect, 0);
            }
            ed.angle = self.slider_row(ui, t, "theme.edit.angle", "Angle", (0.0, 359.0), f64::from(ed.angle), "°") as i32;
            {
                let _row = ui.element(&ElementDesc::new().id("theme.edit.angles".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6));
                for angle in [0, 45, 90, 135, 180, 225, 270, 315] {
                    if button(ui, t, &format!("theme.edit.angle.{angle}"), &format!("{angle}°"), ed.angle == angle) {
                        ed.angle = angle;
                    }
                }
            }
            ed.strength = self.slider_row(ui, t, "theme.edit.strength", "Gradient strength", (0.0, 100.0), f64::from(ed.strength), "%") as u8;
            ui.text("At 0 the panels are solid and hide the gradient; at 100 it shows through them the most.", &text(t, 12, true));
        } else {
            let _strip = ui.element(&ElementDesc::new().id("theme.edit.strip".into()).width(Sizing::Grow).height(Sizing::Fixed(44.0)).background(c(ed.palette.bg_light.to_rgba())).corner_radius(CornerRadius::all(8.0)));
        }

        // Every color, one at a time.
        self.group(ui, t, ("theme.edit.all", "All colors"), 2, false, |this: &mut Self, ui: &mut Ui<'_>| {
            ui.text("Change any color the theme uses. Changing the colors above works all of these out again.", &text(t, 12, true));
            for slot in PaletteSlot::ALL {
                let color = slot.get(&ed.palette);
                let _row = ui.element(&ElementDesc::new().id(format!("theme.edit.slot.{slot:?}.row")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                if color_swatch(ui, t, &format!("theme.edit.slot.{slot:?}"), color) {
                    pick = Some((ThemeColor::Slot(slot), color));
                }
                ui.text(slot.label(), &text(t, 14, false));
                ui.text(&color.to_hex(), &text(t, 12, true));
            }
            let _ = this;
        });

        if let Some((which, color)) = pick {
            self.pick_theme_color(which, color);
        }

        let name = self.value("theme.edit.name").trim().to_owned();
        // The window shows the theme as it is now.
        let live = ed.theme(if name.is_empty() { "Custom theme" } else { &name });
        if live != *self.theme {
            cryptiom_client_model::theme::store().set(live.clone());
            self.theme = std::sync::Arc::new(live.clone());
        }

        let (save, again, cancel) = {
            let _row = ui.element(&ElementDesc::new().id("theme.edit.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            (button(ui, t, "theme.edit.save", "Save theme", true), button(ui, t, "theme.edit.rederive", "Work colors out again", false), button(ui, t, "theme.edit.cancel", "Cancel", false))
        };
        if again {
            ed.rederive();
        }
        if save {
            if name.is_empty() {
                self.notify(cryptiom_notify::Severity::Warn, "Give the theme a name first.");
            } else if cryptiom_client_model::theme::builtin().iter().any(|b| b.name == name) {
                self.notify(cryptiom_notify::Severity::Warn, format!("\"{name}\" is the name of a built-in theme. Choose another name."));
            } else {
                // Written off the window thread; the editor closes when that is done (and stays, with a notice, if it fails).
                self.start_themes_job(Some((live.clone(), true)));
            }
        }
        if cancel {
            cryptiom_client_model::theme::store().set((*ed.before).clone());
            self.theme = ed.before.clone();
            self.clear("theme.edit.name");
            return;
        }
        self.theme_editor = Some(ed);
    }
}

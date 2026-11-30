//! Themes. Every theme is free: there is no premium tier, and nothing here is gated.
//!
//! A theme is a [`Palette`]: one named color per job, in a plain `serde` struct that is `Copy`, so it can be stored as JSON, handed to any
//! thread and compared. The names are the same everywhere (`bg-dark`, `text-muted`, `primary`, ...). [`Theme`] is a palette plus a name and
//! the colors the drawing code reads, as straight-alpha sRGB `[r, g, b, a]` in 0..=1 so this crate stays independent of the engine.
//!
//! The theme in use lives in a [`ThemeStore`]: switching it is one atomic swap of an `Arc<Theme>`, so a thread that reads it gets either
//! the old theme whole or the new one whole, never a mixture, and many threads can read while one switches.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

pub type Rgba = [f32; 4];

/// An 8-bit sRGB color with alpha. Written in files as `#rrggbb` (or `#rrggbbaa` when not opaque).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    pub const BLACK: Self = Self::rgb(0x000000);
    pub const WHITE: Self = Self::rgb(0xffffff);

    /// Opaque, from `0xRRGGBB`.
    pub const fn rgb(rgb: u32) -> Self {
        Self { r: ((rgb >> 16) & 0xff) as u8, g: ((rgb >> 8) & 0xff) as u8, b: (rgb & 0xff) as u8, a: 255 }
    }

    pub fn to_rgba(self) -> Rgba {
        [f32::from(self.r) / 255.0, f32::from(self.g) / 255.0, f32::from(self.b) / 255.0, f32::from(self.a) / 255.0]
    }

    pub fn from_rgba(c: Rgba) -> Self {
        let byte = |v: f32| (v.clamp(0.0, 1.0) * 255.0).round() as u8;
        Self { r: byte(c[0]), g: byte(c[1]), b: byte(c[2]), a: byte(c[3]) }
    }

    /// `amount` of the way from `self` to `other` (0 is `self`, 1 is `other`).
    pub fn mix(self, other: Self, amount: f32) -> Self {
        let (a, b) = (self.to_rgba(), other.to_rgba());
        let step = |from: f32, to: f32| from + (to - from) * amount;
        Self::from_rgba([step(a[0], b[0]), step(a[1], b[1]), step(a[2], b[2]), step(a[3], b[3])])
    }

    pub fn to_hex(self) -> String {
        if self.a == 255 { format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b) } else { format!("#{:02x}{:02x}{:02x}{:02x}", self.r, self.g, self.b, self.a) }
    }

    pub fn from_hex(text: &str) -> Option<Self> {
        let digits = text.strip_prefix('#')?;
        if !digits.is_ascii() || !(digits.len() == 6 || digits.len() == 8) {
            return None;
        }
        let byte = |at: usize| digits.get(at..at + 2).and_then(|d| u8::from_str_radix(d, 16).ok());
        Some(Self { r: byte(0)?, g: byte(2)?, b: byte(4)?, a: if digits.len() == 8 { byte(6)? } else { 255 } })
    }
}

impl Serialize for Color {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Color {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::from_hex(&text).ok_or_else(|| de::Error::custom(format!("\"{text}\" is not a color like #1e1f22")))
    }
}

/// Every color a theme sets, by the job it does. Serialised with the same names (`bg-dark`, `text-muted`, ...), so a theme file reads the
/// way a style sheet does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Palette {
    /// The darkest background: the server rail, the window behind everything.
    pub bg_dark: Color,
    /// The usual background: the sidebar.
    pub bg: Color,
    /// The lightest background: the main content area.
    pub bg_light: Color,
    pub text: Color,
    pub text_muted: Color,
    /// What is chosen or selected, as a background.
    pub highlight: Color,
    pub border: Color,
    /// Dividers and borders that should not draw the eye.
    pub border_muted: Color,
    pub primary: Color,
    pub secondary: Color,
    pub danger: Color,
    pub warning: Color,
    pub success: Color,
    pub info: Color,
    // ---- what sits on top of those ----
    /// Raised elements: search box, popups, cards.
    pub raised: Color,
    pub hover: Color,
    /// Text and icons on a `primary` fill.
    pub on_primary: Color,
    /// Unread badges and mention counts.
    pub badge: Color,
    /// The box or ring of a checkbox or round choice when it is not chosen, and when the pointer is over it.
    pub selector_idle: Color,
    pub selector_hover: Color,
    /// What a chosen checkbox or round choice is filled with.
    pub selector_checked: Color,
    /// The dot in the middle of a chosen round choice. A round choice is a ring on the page with a dot inside, so this is drawn on the page's
    /// own background (not on the fill): it has to stand out from every background a choice sits on.
    pub selector_dot: Color,
    /// The tick of a chosen checkbox. A checkbox is a filled box, so this is drawn on `selector_checked`: it has to stand out from the fill.
    pub selector_tick: Color,
}

impl Palette {
    /// Sets the selector colors from the rest: the ring is the border, the hover the highlight, the fill (and the ring of a chosen round
    /// choice) `selector_fill`, the dot of a round choice the same color as its ring so it is as easy to see as the ring is against every
    /// background, and the tick of a checkbox whichever of black, white and the theme's own text and backgrounds stands out most from the fill.
    fn with_selectors(mut self, selector_fill: Color) -> Self {
        self.selector_idle = self.border;
        self.selector_hover = self.highlight;
        self.selector_checked = selector_fill;
        self.selector_dot = selector_fill;
        self.selector_tick = most_visible_on(selector_fill, &[Color::WHITE, Color::BLACK, self.text, self.bg_dark, self.bg_light]);
        self
    }
}

/// Of `candidates`, the color with the highest contrast against `on`.
pub fn most_visible_on(on: Color, candidates: &[Color]) -> Color {
    candidates.iter().copied().max_by(|a, b| contrast(a.to_rgba(), on.to_rgba()).total_cmp(&contrast(b.to_rgba(), on.to_rgba()))).unwrap_or(Color::WHITE)
}

/// A gradient laid behind the whole window, as Discord's gradient themes do. The sidebar, the rail and the content area are drawn
/// see-through by `strength`, so the gradient shows between and behind them; popups and cards stay solid.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gradient {
    /// Two to seven colors, spaced evenly, in order along the gradient.
    pub colors: Vec<Color>,
    /// The direction in degrees, as in CSS: 0 runs bottom to top, 90 left to right, 180 top to bottom (so 135 is toward the lower right).
    #[serde(default = "default_angle")]
    pub angle: i32,
    /// How much of the gradient shows through the panels, 0 to 100 (0 hides it behind solid panels).
    #[serde(default = "default_strength")]
    pub strength: u8,
}

fn default_angle() -> i32 {
    135
}

fn default_strength() -> u8 {
    70
}

impl Gradient {
    /// The most colors a gradient has. The engine draws three per gradient, so the window stacks several to make more (see `gradient_effect` in the UI).
    pub const MAX_COLORS: usize = 7;

    /// In range: at most seven colors (a single one is doubled), an angle in 0..360 and a strength of at most 100. `None` for no colors at all.
    pub fn clamped(&self) -> Option<Self> {
        let mut colors: Vec<Color> = self.colors.iter().copied().take(Self::MAX_COLORS).collect();
        match colors.len() {
            0 => return None,
            1 => colors.push(colors[0]),
            _ => {}
        }
        Some(Self { colors, angle: self.angle.rem_euclid(360), strength: self.strength.min(100) })
    }

    /// How opaque a panel is, from its base opacity `at_full` when the gradient is at full strength.
    fn panel_alpha(&self, at_full: f32) -> f32 {
        1.0 - (1.0 - at_full) * f32::from(self.strength) / 100.0
    }
}

/// A palette with a name (and maybe a gradient behind it): what a theme file holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeSpec {
    pub name: String,
    pub palette: Palette,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gradient: Option<Gradient>,
}

/// What the drawing code reads: the palette's colors as floats under the names the interface uses.
#[derive(Clone, Debug, PartialEq)]
pub struct Theme {
    pub name: String,
    pub palette: Palette,
    /// The server rail (leftmost column): `bg-dark`.
    pub rail: Rgba,
    /// The channel / conversation sidebar: `bg`.
    pub sidebar: Rgba,
    /// The main content area: `bg-light`.
    pub surface: Rgba,
    /// Raised elements: search box, popups, cards.
    pub raised: Rgba,
    pub hover: Rgba,
    /// `highlight`.
    pub selected: Rgba,
    /// `primary`.
    pub accent: Rgba,
    /// `on-primary`.
    pub accent_text: Rgba,
    pub text: Rgba,
    pub text_muted: Rgba,
    pub danger: Rgba,
    pub success: Rgba,
    pub warning: Rgba,
    pub info: Rgba,
    pub secondary: Rgba,
    /// Unread badges and mention counts.
    pub badge: Rgba,
    /// `border-muted`: the lines between things.
    pub divider: Rgba,
    pub border: Rgba,
    pub highlight: Rgba,
    pub selector_idle: Rgba,
    pub selector_hover: Rgba,
    pub selector_checked: Rgba,
    pub selector_dot: Rgba,
    pub selector_tick: Rgba,
    /// A gradient behind the window, shown through `rail`, `sidebar` and `surface`, which are see-through when there is one.
    pub gradient: Option<Gradient>,
}

impl Theme {
    pub fn from_palette(name: impl Into<String>, p: Palette) -> Self {
        let f = Color::to_rgba;
        Self {
            name: name.into(),
            palette: p,
            rail: f(p.bg_dark),
            sidebar: f(p.bg),
            surface: f(p.bg_light),
            raised: f(p.raised),
            hover: f(p.hover),
            selected: f(p.highlight),
            accent: f(p.primary),
            accent_text: f(p.on_primary),
            text: f(p.text),
            text_muted: f(p.text_muted),
            danger: f(p.danger),
            success: f(p.success),
            warning: f(p.warning),
            info: f(p.info),
            secondary: f(p.secondary),
            badge: f(p.badge),
            divider: f(p.border_muted),
            border: f(p.border),
            highlight: f(p.highlight),
            selector_idle: f(p.selector_idle),
            selector_hover: f(p.selector_hover),
            selector_checked: f(p.selector_checked),
            selector_dot: f(p.selector_dot),
            selector_tick: f(p.selector_tick),
            gradient: None,
        }
    }

    /// This theme with a gradient behind the window. The rail, sidebar and content area become see-through by the gradient's strength
    /// (the rail most, the content area least), so the gradient shows through them.
    #[must_use]
    pub fn with_gradient(mut self, gradient: &Gradient) -> Self {
        let Some(g) = gradient.clamped() else { return self };
        let p = self.palette;
        let see_through = |color: Color, at_full: f32| {
            let mut rgba = color.to_rgba();
            rgba[3] *= g.panel_alpha(at_full);
            rgba
        };
        self.rail = see_through(p.bg_dark, 0.25);
        self.sidebar = see_through(p.bg, 0.35);
        self.surface = see_through(p.bg_light, 0.45);
        self.gradient = Some(g);
        self
    }

    /// This theme with its panels (the rail, the sidebar and the content area) `percent` opaque, so what is behind a transparent or blurred window shows
    /// through them. Popups, cards and raised things stay solid so they stay readable. 100 changes nothing.
    #[must_use]
    pub fn with_ui_opacity(mut self, percent: u8) -> Self {
        if percent >= 100 {
            return self;
        }
        let k = f32::from(percent) / 100.0;
        for panel in [&mut self.rail, &mut self.sidebar, &mut self.surface] {
            panel[3] *= k;
        }
        self
    }

    pub fn from_spec(spec: &ThemeSpec) -> Self {
        let theme = Self::from_palette(spec.name.clone(), spec.palette);
        match &spec.gradient {
            Some(g) => theme.with_gradient(g),
            None => theme,
        }
    }

    pub fn spec(&self) -> ThemeSpec {
        ThemeSpec { name: self.name.clone(), palette: self.palette, gradient: self.gradient.clone() }
    }

    /// A theme from its JSON (`{"name": ..., "palette": {"bg-dark": "#1e1f22", ...}}`).
    pub fn from_json(json: &str) -> Result<Self, String> {
        serde_json::from_str::<ThemeSpec>(json).map(|s| Self::from_spec(&s)).map_err(|e| e.to_string())
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(&self.spec()).unwrap_or_default()
    }

    pub fn dark() -> Self {
        let p = Palette {
            bg_dark: Color::rgb(0x1e1f22),
            bg: Color::rgb(0x2b2d31),
            bg_light: Color::rgb(0x313338),
            text: Color::rgb(0xf2f3f5),
            text_muted: Color::rgb(0x949ba4),
            highlight: Color::rgb(0x4e5058),
            border: Color::rgb(0x5b5e68),
            border_muted: Color::rgb(0x3f4147),
            primary: Color::rgb(0x5865f2),
            secondary: Color::rgb(0xeb459e),
            danger: Color::rgb(0xda373c),
            warning: Color::rgb(0xf0b132),
            success: Color::rgb(0x23a55a),
            info: Color::rgb(0x00a8fc),
            raised: Color::rgb(0x383a40),
            hover: Color::rgb(0x3f4147),
            on_primary: Color::rgb(0xffffff),
            badge: Color::rgb(0xf23f42),
            selector_idle: Color::BLACK,
            selector_hover: Color::BLACK,
            selector_checked: Color::BLACK,
            selector_dot: Color::BLACK,
            selector_tick: Color::BLACK,
        }
        .with_selectors(Color::rgb(0x7a85ff));
        Self::from_palette("Dark", p)
    }

    pub fn light() -> Self {
        let p = Palette {
            bg_dark: Color::rgb(0xe3e5e8),
            bg: Color::rgb(0xf2f3f5),
            bg_light: Color::rgb(0xffffff),
            text: Color::rgb(0x060607),
            text_muted: Color::rgb(0x5c5e66),
            highlight: Color::rgb(0xd4d7dc),
            border: Color::rgb(0x9da1a9),
            border_muted: Color::rgb(0xd4d7dc),
            primary: Color::rgb(0x5865f2),
            secondary: Color::rgb(0xc2257f),
            danger: Color::rgb(0xd83c3e),
            warning: Color::rgb(0x8a5a00),
            success: Color::rgb(0x248046),
            info: Color::rgb(0x0b6bcb),
            raised: Color::rgb(0xebedef),
            hover: Color::rgb(0xdfe1e5),
            on_primary: Color::rgb(0xffffff),
            badge: Color::rgb(0xd83c3e),
            selector_idle: Color::BLACK,
            selector_hover: Color::BLACK,
            selector_checked: Color::BLACK,
            selector_dot: Color::BLACK,
            selector_tick: Color::BLACK,
        }
        .with_selectors(Color::rgb(0x4752c4));
        Self::from_palette("Light", p)
    }

    /// Pure black surfaces for OLED panels.
    pub fn midnight() -> Self {
        let p = Palette {
            bg_dark: Color::rgb(0x000000),
            bg: Color::rgb(0x0a0a0c),
            bg_light: Color::rgb(0x101012),
            text: Color::rgb(0xf2f3f5),
            text_muted: Color::rgb(0x8a8f98),
            highlight: Color::rgb(0x2c2c34),
            border: Color::rgb(0x55555f),
            border_muted: Color::rgb(0x222228),
            primary: Color::rgb(0x7c86ff),
            secondary: Color::rgb(0xff7ac6),
            danger: Color::rgb(0xff5a5f),
            warning: Color::rgb(0xffb454),
            success: Color::rgb(0x3ddc84),
            info: Color::rgb(0x5ac8fa),
            raised: Color::rgb(0x1a1a1e),
            hover: Color::rgb(0x222228),
            on_primary: Color::rgb(0x000000),
            badge: Color::rgb(0xff5a5f),
            selector_idle: Color::BLACK,
            selector_hover: Color::BLACK,
            selector_checked: Color::BLACK,
            selector_dot: Color::BLACK,
            selector_tick: Color::BLACK,
        }
        .with_selectors(Color::rgb(0x7c86ff));
        Self::from_palette("Midnight", p)
    }

    /// WCAG-AAA contrast for text on every surface.
    pub fn high_contrast() -> Self {
        let p = Palette {
            bg_dark: Color::rgb(0x000000),
            bg: Color::rgb(0x000000),
            bg_light: Color::rgb(0x000000),
            text: Color::rgb(0xffffff),
            text_muted: Color::rgb(0xd0d0d0),
            highlight: Color::rgb(0x444444),
            border: Color::rgb(0xd0d0d0),
            border_muted: Color::rgb(0x808080),
            primary: Color::rgb(0xffd60a),
            secondary: Color::rgb(0x00e5ff),
            danger: Color::rgb(0xff6b6b),
            warning: Color::rgb(0xffb000),
            success: Color::rgb(0x5dff8f),
            info: Color::rgb(0x6bc7ff),
            raised: Color::rgb(0x1c1c1c),
            hover: Color::rgb(0x2e2e2e),
            on_primary: Color::rgb(0x000000),
            badge: Color::rgb(0xff6b6b),
            selector_idle: Color::BLACK,
            selector_hover: Color::BLACK,
            selector_checked: Color::BLACK,
            selector_dot: Color::BLACK,
            selector_tick: Color::BLACK,
        }
        .with_selectors(Color::rgb(0xffd60a));
        Self::from_palette("High contrast", p)
    }

    /// A theme made from a gradient alone, the way Discord's gradient themes are: the panels, text and accent are worked out from the gradient's
    /// colors (see [`palette_from_colors`]).
    pub fn from_gradient(name: &str, colors: &[u32], angle: i32, light: bool) -> Self {
        let colors: Vec<Color> = colors.iter().map(|&c| Color::rgb(c)).collect();
        Self::custom(name, palette_from_colors(&colors, light), Some(Gradient { colors, angle, strength: 60 }))
    }

    /// A theme from a whole palette and, if wanted, a gradient behind it: what the theme customizer builds.
    pub fn custom(name: impl Into<String>, palette: Palette, gradient: Option<Gradient>) -> Self {
        let theme = Self::from_palette(name, palette);
        match gradient {
            Some(g) => theme.with_gradient(&g),
            None => theme,
        }
    }

    /// The gradient themes read off Discord's gradient picker (the swatches, matched by eye and by sampling each one: up to five colors and an angle
    /// each). The names are our own. The first eight are pale, so their panels are light.
    pub fn picker_gradients() -> Vec<Self> {
        PICKER_GRADIENTS.iter().map(|&(name, colors, angle, light)| Self::from_gradient(name, colors, angle, light)).collect()
    }

    /// One of the four Catppuccin flavours from its published colors (<https://catppuccin.com/palette>). The three backgrounds are crust,
    /// mantle and base; the accent is mauve, as the project's own default.
    fn catppuccin(name: &str, c: Catppuccin) -> Self {
        let k = Color::rgb;
        let p = Palette {
            bg_dark: k(c.crust),
            bg: k(c.mantle),
            bg_light: k(c.base),
            text: k(c.text),
            text_muted: k(c.subtext0),
            highlight: k(c.surface2),
            border: k(c.overlay0),
            border_muted: k(c.surface1),
            primary: k(c.mauve),
            secondary: k(c.pink),
            danger: k(c.red),
            warning: k(c.yellow),
            success: k(c.green),
            info: k(c.blue),
            raised: k(c.surface0),
            hover: k(c.surface1),
            on_primary: most_visible_on(k(c.mauve), &[k(c.base), k(c.crust), Color::WHITE, Color::BLACK]),
            badge: k(c.red),
            selector_idle: Color::BLACK,
            selector_hover: Color::BLACK,
            selector_checked: Color::BLACK,
            selector_dot: Color::BLACK,
            selector_tick: Color::BLACK,
        }
        .with_selectors(k(c.selector));
        Self::from_palette(name, p)
    }

    pub fn catppuccin_latte() -> Self {
        Self::catppuccin("Catppuccin Latte", Catppuccin { crust: 0xdce0e8, mantle: 0xe6e9ef, base: 0xeff1f5, surface0: 0xccd0da, surface1: 0xbcc0cc, surface2: 0xacb0be, overlay0: 0x8c8fa1, text: 0x4c4f69, subtext0: 0x5c5f77, mauve: 0x8839ef, pink: 0xea76cb, red: 0xd20f39, yellow: 0xdf8e1d, green: 0x40a02b, blue: 0x1e66f5, selector: 0x7427e0 })
    }

    pub fn catppuccin_frappe() -> Self {
        Self::catppuccin("Catppuccin Frappé", Catppuccin { crust: 0x232634, mantle: 0x292c3c, base: 0x303446, surface0: 0x414559, surface1: 0x51576d, surface2: 0x626880, overlay0: 0x838ba7, text: 0xc6d0f5, subtext0: 0xa5adce, mauve: 0xca9ee6, pink: 0xf4b8e4, red: 0xe78284, yellow: 0xe5c890, green: 0xa6d189, blue: 0x8caaee, selector: 0xca9ee6 })
    }

    pub fn catppuccin_macchiato() -> Self {
        Self::catppuccin("Catppuccin Macchiato", Catppuccin { crust: 0x181926, mantle: 0x1e2030, base: 0x24273a, surface0: 0x363a4f, surface1: 0x494d64, surface2: 0x5b6078, overlay0: 0x8087a2, text: 0xcad3f5, subtext0: 0xa5adcb, mauve: 0xc6a0f6, pink: 0xf5bde6, red: 0xed8796, yellow: 0xeed49f, green: 0xa6da95, blue: 0x8aadf4, selector: 0xc6a0f6 })
    }

    pub fn catppuccin_mocha() -> Self {
        Self::catppuccin("Catppuccin Mocha", Catppuccin { crust: 0x11111b, mantle: 0x181825, base: 0x1e1e2e, surface0: 0x313244, surface1: 0x45475a, surface2: 0x585b70, overlay0: 0x7f849c, text: 0xcdd6f4, subtext0: 0xa6adc8, mauve: 0xcba6f7, pink: 0xf5c2e7, red: 0xf38ba8, yellow: 0xf9e2af, green: 0xa6e3a1, blue: 0x89b4fa, selector: 0xcba6f7 })
    }

    /// A user-made theme, starting from `base` with a different accent. Custom themes are free too.
    pub fn with_accent(mut self, name: impl Into<String>, accent: Rgba) -> Self {
        let mut p = self.palette;
        p.primary = Color::from_rgba(accent);
        // Whichever of black and white contrasts more with the accent.
        p.on_primary = most_visible_on(p.primary, &[Color::BLACK, Color::WHITE]);
        p.selector_checked = p.primary;
        p.selector_dot = p.primary;
        p.selector_tick = most_visible_on(p.primary, &[Color::WHITE, Color::BLACK, p.text, p.bg_dark, p.bg_light]);
        let gradient = self.gradient.take();
        self = Self::from_palette(name, p);
        match gradient {
            Some(g) => self.with_gradient(&g),
            None => self,
        }
    }
}

/// A palette worked out from one to seven colors: the panels are their average darkened (or, for a `light` palette, lightened), the text is
/// light on dark panels and dark on light ones, and the accent is the most colorful of the colors, made stronger and then moved toward the
/// text color until it stands out from every panel (the selectors and the tests ask for 3:1). One color gives a plain tinted theme, more the
/// colors of a gradient.
pub fn palette_from_colors(colors: &[Color], light: bool) -> Palette {
    let k = Color::rgb;
    let colors: Vec<Color> = if colors.is_empty() { vec![k(0x40424a)] } else { colors.iter().copied().take(Gradient::MAX_COLORS).collect() };
    let channel = |i: usize| (colors.iter().map(|c| u32::from([c.r, c.g, c.b][i])).sum::<u32>() as f32 / colors.len() as f32).round() as u8;
    let avg = Color { r: channel(0), g: channel(1), b: channel(2), a: 255 };
    let (toward, steps, text, status) = if light {
        (Color::BLACK, [0.50, 0.62, 0.74, 0.86, 0.40, 0.30], k(0x16161f), [0xd6333a, 0xb36b00, 0x1f9d55, 0x1c7fc2])
    } else {
        (Color::WHITE, [0.86, 0.80, 0.74, 0.66, 0.58, 0.50], k(0xffffff), [0xff5a5f, 0xffb454, 0x3ddc84, 0x5ac8fa])
    };
    // Panels: the average color darkened (or, for a light palette, lightened) by these amounts.
    let from = if light { Color::WHITE } else { Color::BLACK };
    let [bg_dark, bg, bg_light, raised, hover, highlight] = steps.map(|t| avg.mix(from, t));
    let backgrounds = [bg_dark, bg, bg_light, raised, hover];
    let border = push_toward(avg.mix(toward, 0.5), toward, &[bg_light, raised], 2.0);
    let mut by_color = colors;
    by_color.sort_by_key(|c| std::cmp::Reverse(chroma(*c)));
    let strong = |c: Color, min: f32| push_toward(saturate(c, if light { 1.2 } else { 0.5 }), toward, &backgrounds, min);
    let primary = strong(by_color[0], 3.5);
    Palette {
        bg_dark,
        bg,
        bg_light,
        text,
        text_muted: text.mix(bg_light, 0.38),
        highlight,
        border,
        border_muted: bg_light.mix(toward, 0.12),
        primary,
        secondary: strong(by_color[1.min(by_color.len() - 1)], 3.0),
        danger: k(status[0]),
        warning: k(status[1]),
        success: k(status[2]),
        info: k(status[3]),
        raised,
        hover,
        on_primary: most_visible_on(primary, &[Color::BLACK, Color::WHITE]),
        badge: k(status[0]),
        selector_idle: Color::BLACK,
        selector_hover: Color::BLACK,
        selector_checked: Color::BLACK,
        selector_dot: Color::BLACK,
        selector_tick: Color::BLACK,
    }
    .with_selectors(primary)
}

/// One of a palette's colors, by the job it does, so a customizer can list and change them one at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaletteSlot {
    BgDark,
    Bg,
    BgLight,
    Raised,
    Hover,
    Highlight,
    Text,
    TextMuted,
    Border,
    BorderMuted,
    Primary,
    OnPrimary,
    Secondary,
    Danger,
    Warning,
    Success,
    Info,
    Badge,
    SelectorIdle,
    SelectorHover,
    SelectorChecked,
    SelectorDot,
    SelectorTick,
}

impl PaletteSlot {
    pub const ALL: [PaletteSlot; 23] = [
        Self::BgDark, Self::Bg, Self::BgLight, Self::Raised, Self::Hover, Self::Highlight, Self::Text, Self::TextMuted, Self::Border, Self::BorderMuted, Self::Primary, Self::OnPrimary, Self::Secondary, Self::Danger, Self::Warning, Self::Success, Self::Info, Self::Badge, Self::SelectorIdle, Self::SelectorHover, Self::SelectorChecked, Self::SelectorDot, Self::SelectorTick,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::BgDark => "Server rail and window edge",
            Self::Bg => "Sidebar",
            Self::BgLight => "Main content",
            Self::Raised => "Cards, popups and boxes",
            Self::Hover => "Under the pointer",
            Self::Highlight => "Chosen or selected",
            Self::Text => "Text",
            Self::TextMuted => "Quiet text",
            Self::Border => "Borders",
            Self::BorderMuted => "Dividers",
            Self::Primary => "Accent",
            Self::OnPrimary => "Text on the accent",
            Self::Secondary => "Second accent",
            Self::Danger => "Danger",
            Self::Warning => "Warning",
            Self::Success => "Success",
            Self::Info => "Information",
            Self::Badge => "Unread badges",
            Self::SelectorIdle => "Empty checkbox or choice",
            Self::SelectorHover => "Checkbox or choice, pointer over",
            Self::SelectorChecked => "Chosen checkbox or choice",
            Self::SelectorDot => "Dot of a chosen choice",
            Self::SelectorTick => "Tick of a chosen checkbox",
        }
    }

    pub fn get(self, p: &Palette) -> Color {
        match self {
            Self::BgDark => p.bg_dark,
            Self::Bg => p.bg,
            Self::BgLight => p.bg_light,
            Self::Raised => p.raised,
            Self::Hover => p.hover,
            Self::Highlight => p.highlight,
            Self::Text => p.text,
            Self::TextMuted => p.text_muted,
            Self::Border => p.border,
            Self::BorderMuted => p.border_muted,
            Self::Primary => p.primary,
            Self::OnPrimary => p.on_primary,
            Self::Secondary => p.secondary,
            Self::Danger => p.danger,
            Self::Warning => p.warning,
            Self::Success => p.success,
            Self::Info => p.info,
            Self::Badge => p.badge,
            Self::SelectorIdle => p.selector_idle,
            Self::SelectorHover => p.selector_hover,
            Self::SelectorChecked => p.selector_checked,
            Self::SelectorDot => p.selector_dot,
            Self::SelectorTick => p.selector_tick,
        }
    }

    pub fn set(self, p: &mut Palette, color: Color) {
        let field = match self {
            Self::BgDark => &mut p.bg_dark,
            Self::Bg => &mut p.bg,
            Self::BgLight => &mut p.bg_light,
            Self::Raised => &mut p.raised,
            Self::Hover => &mut p.hover,
            Self::Highlight => &mut p.highlight,
            Self::Text => &mut p.text,
            Self::TextMuted => &mut p.text_muted,
            Self::Border => &mut p.border,
            Self::BorderMuted => &mut p.border_muted,
            Self::Primary => &mut p.primary,
            Self::OnPrimary => &mut p.on_primary,
            Self::Secondary => &mut p.secondary,
            Self::Danger => &mut p.danger,
            Self::Warning => &mut p.warning,
            Self::Success => &mut p.success,
            Self::Info => &mut p.info,
            Self::Badge => &mut p.badge,
            Self::SelectorIdle => &mut p.selector_idle,
            Self::SelectorHover => &mut p.selector_hover,
            Self::SelectorChecked => &mut p.selector_checked,
            Self::SelectorDot => &mut p.selector_dot,
            Self::SelectorTick => &mut p.selector_tick,
        };
        *field = color;
        // The accent carries the selectors with it, as `with_accent` does, unless one of them is what is being set.
        if self == Self::Primary {
            p.on_primary = most_visible_on(color, &[Color::BLACK, Color::WHITE]);
            p.selector_checked = color;
            p.selector_dot = color;
            p.selector_tick = most_visible_on(color, &[Color::WHITE, Color::BLACK, p.text, p.bg_dark, p.bg_light]);
        }
    }
}

/// How colorful a color is: the spread of its channels.
fn chroma(c: Color) -> i32 {
    i32::from(c.r.max(c.g).max(c.b)) - i32::from(c.r.min(c.g).min(c.b))
}

/// `c` with its colors pushed `k` further from gray.
fn saturate(c: Color, k: f32) -> Color {
    let mean = (f32::from(c.r) + f32::from(c.g) + f32::from(c.b)) / 3.0;
    let push = |v: u8| (mean + (f32::from(v) - mean) * (1.0 + k)).clamp(0.0, 255.0).round() as u8;
    Color { r: push(c.r), g: push(c.g), b: push(c.b), a: c.a }
}

/// `color`, moved toward `toward` in tenths until it has at least `min` contrast against every one of `against` (or all the way there).
fn push_toward(color: Color, toward: Color, against: &[Color], min: f32) -> Color {
    (0..=10)
        .map(|i| color.mix(toward, i as f32 / 10.0))
        .find(|c| against.iter().all(|b| contrast(c.to_rgba(), b.to_rgba()) >= min))
        .unwrap_or(toward)
}

/// Name, colors (two to five), angle (CSS degrees) and whether the panels are light, for each swatch of Discord's gradient picker, in its order.
const PICKER_GRADIENTS: [(&str, &[u32], i32, bool); 22] = [
    ("Mint Meadow", &[0xa8d9c9, 0xaddcad, 0xc4e1af], 180, true),
    ("Peach Cream", &[0xf6baab, 0xf8ce9d, 0xf9db93], 0, true),
    ("Lavender Mist", &[0x8bbac9, 0xbdbcdb, 0xb6bcd9], 0, true),
    ("Pistachio Cream", &[0xceedce, 0xd4ebce, 0xf1ebc9, 0xfce0cd], 180, true),
    ("Dusty Rose", &[0xd1a3b6, 0xe0c6ad, 0xccc894], 180, true),
    ("Cotton Candy", &[0xdbddf8, 0xf8d4db], 0, true),
    ("Sky Mint", &[0xd0e4fc, 0xd3f2ea, 0xdceed1], 180, true),
    ("Vanilla", &[0xeee7d6, 0xefebcb], 0, true),
    ("Cosmic", &[0x0b74ad, 0x2a69b9, 0x803dc8, 0x7d0283, 0x2015ca], 309, false),
    ("Deep Moss", &[0x132116, 0x253f2e, 0x373c27, 0x435e43, 0x7b7342], 163, false),
    ("Blood Moon", &[0x770707, 0x000000], 65, false),
    ("Midnight Violet", &[0x110728, 0x0f0524, 0x251c5b, 0x3d3493], 228, false),
    ("Terracotta", &[0x6e4233, 0x733436], 171, false),
    ("Dusk Haze", &[0x727fa2, 0x524155], 0, false),
    ("Sage", &[0x4e6352, 0x466a5d, 0x506a65], 179, false),
    ("Twilight Steel", &[0x246f83, 0x46477b, 0x45477b], 329, false),
    ("Teal to Plum", &[0x813884, 0x614f95, 0x1b7784], 0, false),
    ("Amber Berry", &[0xbd8a1f, 0x9c5819, 0x8b115a], 341, false),
    ("Deep Sea", &[0x012132, 0x141293, 0x0f6284, 0x167665, 0x184658], 239, false),
    ("Bronze", &[0x625543, 0x49361a, 0x49361a], 70, false),
    ("Royal Blue", &[0x1e1768, 0x1e176a, 0x21238d, 0x232faf], 228, false),
    ("Neon Dusk", &[0x5600da, 0x990eb6, 0xce5674, 0xc37509], 135, false),
];

/// The published Catppuccin colors one flavour needs (as `0xRRGGBB`).
struct Catppuccin {
    crust: u32,
    mantle: u32,
    base: u32,
    surface0: u32,
    surface1: u32,
    surface2: u32,
    overlay0: u32,
    text: u32,
    subtext0: u32,
    mauve: u32,
    pink: u32,
    red: u32,
    yellow: u32,
    green: u32,
    blue: u32,
    /// What a chosen checkbox is filled with.
    selector: u32,
}

fn lin(c: f32) -> f32 {
    if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) }
}

/// WCAG relative-luminance contrast ratio between two colors.
pub fn contrast(a: Rgba, b: Rgba) -> f32 {
    let l = |c: Rgba| 0.2126 * lin(c[0]) + 0.7152 * lin(c[1]) + 0.0722 * lin(c[2]);
    let (x, y) = (l(a), l(b));
    (x.max(y) + 0.05) / (x.min(y) + 0.05)
}

/// The colors Markdown draws with, worked out from a theme so that every one of them can be read on the backgrounds text sits on.
/// The Markdown renderer's own defaults are made for dark panels (pale code colors, a white tint behind code), which fade away on a light theme.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MarkdownColors {
    /// Body text, headings, list items, table cells and math.
    pub text: Rgba,
    pub muted: Rgba,
    pub link: Rgba,
    pub link_visited: Rgba,
    pub link_hover: Rgba,
    /// The fill behind inline code and code blocks: one of the theme's own panel colors.
    pub code_background: Rgba,
    /// The outline of a code block.
    pub code_border: Rgba,
    /// Laid over every other row of a table.
    pub table_zebra: Rgba,
    /// The bar beside a quote, the lines of rules and the borders of tables: marks, not text.
    pub quote_bar: Rgba,
    pub rule: Rgba,
    pub table_border: Rgba,
    /// The fill of a table's header row, and the color of its text.
    pub table_header: Rgba,
    pub table_header_text: Rgba,
    /// The ticked box of a task item.
    pub task_box: Rgba,
    /// The Copy button of a code block: resting, under the pointer, and pressed.
    pub button_idle: Rgba,
    pub button_hover: Rgba,
    pub button_pressed: Rgba,
    /// The highlight behind selected text, see-through.
    pub selection: Rgba,
    /// The thumb of a code block's sideways scrollbar: resting, under the pointer, and being dragged.
    pub scroll_thumb: Rgba,
    pub scroll_thumb_hover: Rgba,
    pub scroll_thumb_drag: Rgba,
    pub keyword: Rgba,
    pub string: Rgba,
    pub comment: Rgba,
    pub number: Rgba,
    pub ty: Rgba,
    pub function: Rgba,
    pub punctuation: Rgba,
    pub note: Rgba,
    pub tip: Rgba,
    pub important: Rgba,
    pub warning: Rgba,
    pub caution: Rgba,
}

/// The contrast every Markdown color has against the panels (WCAG's level AA for text).
pub const MARKDOWN_CONTRAST: f32 = 4.5;

impl Theme {
    /// The Markdown colors for this theme: a different hue for each kind of code token and each alert, kept apart from each other by
    /// their hues, and moved toward the theme's text color just far enough to reach [`MARKDOWN_CONTRAST`] on the panels, the code
    /// background included.
    pub fn markdown_colors(&self) -> MarkdownColors {
        let p = &self.palette;
        let dark = contrast(p.bg_light.to_rgba(), [1.0; 4]) > contrast(p.bg_light.to_rgba(), [0.0, 0.0, 0.0, 1.0]);
        // The code background is one of the theme's own panel colors, whichever sets it apart from the page most; a theme whose panels are all
        // alike (high contrast) gets a tint of white or black over the page instead.
        let tint = if dark { Color::WHITE } else { Color::BLACK };
        let code_bg = [p.bg_dark, p.raised, p.bg]
            .into_iter()
            .max_by(|a, b| contrast(a.to_rgba(), p.bg_light.to_rgba()).total_cmp(&contrast(b.to_rgba(), p.bg_light.to_rgba())))
            .filter(|c| contrast(c.to_rgba(), p.bg_light.to_rgba()) >= 1.08)
            .unwrap_or_else(|| p.bg_light.mix(tint, 0.10));
        let header_fill = p.highlight;
        let zebra = p.hover;
        let zebra_over_page = p.bg_light.mix(zebra, 0.5);
        let panels = [p.bg_light, p.bg, p.raised, code_bg, header_fill, zebra_over_page];
        // Pale hues for dark panels, deep ones for light panels.
        let hue = |dark_rgb: u32, light_rgb: u32| {
            let base = Color::rgb(if dark { dark_rgb } else { light_rgb });
            push_toward(base, p.text, &panels, MARKDOWN_CONTRAST).to_rgba()
        };
        let readable = |color: Color| push_toward(color, p.text, &panels, MARKDOWN_CONTRAST);
        let link = readable(p.primary);
        let accent_color = push_toward(p.primary, p.text, &[p.bg_light, p.raised], 3.0);
        let accent_mark = accent_color.to_rgba();
        // The most the accent can tint a fill and still leave the text readable on it.
        let tinted = |base: Color, amount: f32| {
            (0..=10).map(|i| base.mix(p.primary, amount * (1.0 - i as f32 / 10.0))).find(|c| contrast(p.text.to_rgba(), c.to_rgba()) >= MARKDOWN_CONTRAST).unwrap_or(base)
        };
        let border = p.border.to_rgba();
        let rgb = |c: Color, a: f32| {
            let v = c.to_rgba();
            [v[0], v[1], v[2], a]
        };
        MarkdownColors {
            text: readable(p.text).to_rgba(),
            muted: readable(p.text_muted).to_rgba(),
            link: link.to_rgba(),
            link_visited: readable(link.mix(p.text_muted, 0.5)).to_rgba(),
            link_hover: link.mix(p.text, 0.35).to_rgba(),
            code_background: code_bg.to_rgba(),
            code_border: border,
            table_zebra: rgb(zebra, 0.5),
            quote_bar: accent_mark,
            rule: p.border_muted.to_rgba(),
            table_border: border,
            table_header: header_fill.to_rgba(),
            table_header_text: push_toward(p.text, most_visible_on(header_fill, &[Color::WHITE, Color::BLACK]), &panels, MARKDOWN_CONTRAST).to_rgba(),
            task_box: accent_mark,
            button_idle: tinted(code_bg, 0.22).to_rgba(),
            button_hover: tinted(code_bg, 0.36).to_rgba(),
            button_pressed: tinted(code_bg, 0.12).to_rgba(),
            selection: rgb(accent_color, 0.35),
            scroll_thumb: rgb(p.border, 0.6),
            scroll_thumb_hover: rgb(p.border, 0.8),
            scroll_thumb_drag: rgb(p.border, 1.0),
            keyword: hue(0xc785eb, 0x8c33bf),
            string: hue(0x9ed173, 0x2e8026),
            comment: hue(0x8d98a6, 0x66737f),
            number: hue(0xf2a65a, 0xbf590d),
            ty: hue(0x59c7d9, 0x0d8094),
            function: hue(0x73a6ff, 0x264dd9),
            punctuation: hue(0xb3b8c2, 0x596070),
            note: hue(0x599af9, 0x1a59d9),
            tip: hue(0x4dc773, 0x1a8033),
            important: hue(0xa880f5, 0x8040cc),
            warning: hue(0xe6b333, 0xa66b00),
            caution: hue(0xf25959, 0xcc2626),
        }
    }
}

/// Every built-in theme. All of them are available to everyone.
pub fn builtin() -> Vec<Theme> {
    let mut all = vec![Theme::dark(), Theme::light(), Theme::midnight(), Theme::high_contrast(), Theme::catppuccin_latte(), Theme::catppuccin_frappe(), Theme::catppuccin_macchiato(), Theme::catppuccin_mocha()];
    all.extend(Theme::picker_gradients());
    all
}

/// The theme in use, shared by every thread. Reading gives a whole theme (an `Arc` cloned in a moment); switching is one atomic swap, so no
/// reader ever sees half of one theme and half of another, and a reader that already holds a theme keeps drawing with it until it looks again.
pub struct ThemeStore {
    current: RwLock<Arc<Theme>>,
    /// Counts switches, so a thread can tell cheaply that it should look again.
    generation: AtomicU64,
}

impl ThemeStore {
    pub fn new(theme: Theme) -> Self {
        Self { current: RwLock::new(Arc::new(theme)), generation: AtomicU64::new(0) }
    }

    pub fn get(&self) -> Arc<Theme> {
        self.current.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    /// Switches to `theme` for everyone, and returns the one it replaced.
    pub fn set(&self, theme: Theme) -> Arc<Theme> {
        let next = Arc::new(theme);
        let previous = std::mem::replace(&mut *self.current.write().unwrap_or_else(std::sync::PoisonError::into_inner), next);
        self.generation.fetch_add(1, Ordering::Release);
        previous
    }

    /// Switches to the built-in theme with this name. False (and nothing changes) when there is none.
    pub fn set_named(&self, name: &str) -> bool {
        match builtin().into_iter().find(|t| t.name == name) {
            Some(t) => {
                self.set(t);
                true
            }
            None => false,
        }
    }

    /// Changes the theme from what it is now, as one step: two threads doing this at once both get their change.
    pub fn update(&self, change: impl FnOnce(&Theme) -> Theme) {
        let mut guard = self.current.write().unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Arc::new(change(&guard));
        self.generation.fetch_add(1, Ordering::Release);
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
}

/// The one store the whole app shares. It starts as the dark theme.
pub fn store() -> &'static ThemeStore {
    static STORE: OnceLock<ThemeStore> = OnceLock::new();
    STORE.get_or_init(|| ThemeStore::new(Theme::dark()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_text_is_readable_on_every_surface() {
        for t in builtin() {
            // The original four hold themselves to AAA; Catppuccin keeps its published colors, which meet AA.
            let wanted = if t.name.starts_with("Catppuccin") { 4.5 } else { 7.0 };
            for bg in [t.rail, t.sidebar, t.surface, t.raised] {
                assert!(contrast(t.text, bg) >= wanted, "{}: text on a surface is under {wanted}", t.name);
            }
            assert!(contrast(t.accent_text, t.accent) >= 3.0, "{}: accent label unreadable", t.name);
        }
    }

    #[test]
    fn the_dot_and_tick_in_a_chosen_selector_are_easy_to_see_in_every_theme() {
        for t in builtin() {
            // A round choice is a ring on the page with a dot inside, both drawn straight on the background (the row's own, or the hover
            // color when the pointer is over it), so the dot must stand out from every background it can sit on. It is the ring's color.
            for (what, bg) in [("rail", t.rail), ("sidebar", t.sidebar), ("surface", t.surface), ("raised", t.raised), ("hover", t.hover)] {
                assert!(contrast(t.selector_dot, bg) >= 3.0, "{}: the dot of a round choice blends into the {what} ({:.2})", t.name, contrast(t.selector_dot, bg));
                assert!(contrast(t.selector_checked, bg) >= 3.0, "{}: a chosen selector blends into the {what} ({:.2})", t.name, contrast(t.selector_checked, bg));
            }
            // A checkbox is a filled box: its tick against the fill.
            assert!(contrast(t.selector_tick, t.selector_checked) >= 4.5, "{}: the tick hides on its fill ({:.2})", t.name, contrast(t.selector_tick, t.selector_checked));
            // An empty one can be found on the surface and on a raised panel.
            for bg in [t.surface, t.raised] {
                assert!(contrast(t.selector_idle, bg) >= 1.5, "{}: an empty selector disappears ({:.2})", t.name, contrast(t.selector_idle, bg));
            }
        }
    }

    #[test]
    fn every_theme_has_every_color_and_names_are_unique() {
        let all = builtin();
        let names: std::collections::HashSet<_> = all.iter().map(|t| t.name.clone()).collect();
        assert_eq!(names.len(), all.len());
        assert!(names.contains("Catppuccin Latte") && names.contains("Catppuccin Frappé") && names.contains("Catppuccin Macchiato") && names.contains("Catppuccin Mocha"));
        for t in &all {
            // The palette and the colors the interface reads agree.
            // (A gradient theme's panels are see-through, so only their colors are compared.)
            assert_eq!(t.rail[..3], t.palette.bg_dark.to_rgba()[..3]);
            assert_eq!(t.gradient.is_some(), t.rail[3] < 1.0, "{}: the panels are see-through only when there is a gradient to show", t.name);
            assert_eq!(t.accent, t.palette.primary.to_rgba());
            assert_eq!(t.divider, t.palette.border_muted.to_rgba());
        }
    }

    #[test]
    fn a_theme_round_trips_through_json_with_the_published_names() {
        for t in builtin() {
            let json = t.to_json();
            for name in ["bg-dark", "bg", "bg-light", "text", "text-muted", "highlight", "border", "border-muted", "primary", "secondary", "danger", "warning", "success", "info", "selector-dot", "selector-tick"] {
                assert!(json.contains(&format!("\"{name}\"")), "{}: no {name} in its JSON", t.name);
            }
            assert_eq!(Theme::from_json(&json).unwrap(), t);
        }
        assert!(Theme::from_json(r##"{"name":"x","palette":{"bg-dark":"nonsense"}}"##).is_err());
        assert_eq!(Color::from_hex("#1e1f22"), Some(Color::rgb(0x1e1f22)));
        assert_eq!(Color::from_hex("#1e1f2280").map(Color::to_hex), Some("#1e1f2280".to_owned()));
        assert_eq!(Color::from_hex("1e1f22"), None);
        assert_eq!(Color::from_hex("#é1f22"), None);
    }

    #[test]
    fn a_palette_slot_reads_and_writes_the_color_it_names() {
        let mut p = Theme::dark().palette;
        for (i, slot) in PaletteSlot::ALL.into_iter().enumerate() {
            let color = Color::rgb(0x010203 * (i as u32 + 1));
            slot.set(&mut p, color);
            // The accent also moves its on-color and selectors, so only a slot that is not the accent is read back after the rest are set.
            if slot != PaletteSlot::Primary {
                assert_eq!(slot.get(&p), color, "{slot:?}");
            }
        }
        assert_eq!(PaletteSlot::ALL.len(), 23);
    }

    #[test]
    fn colors_make_a_readable_palette_from_one_to_seven_colors_and_either_base() {
        for light in [false, true] {
            for colors in [vec![], vec![Color::rgb(0xff0000)], vec![Color::WHITE, Color::BLACK], vec![Color::rgb(0x00ff00), Color::rgb(0x0000ff), Color::rgb(0xffff00)], vec![Color::rgb(0x112233); 7]] {
                let t = Theme::custom("x", palette_from_colors(&colors, light), None);
                for bg in [t.rail, t.sidebar, t.surface, t.raised] {
                    assert!(contrast(t.text, bg) >= 7.0, "{colors:?} light={light}: text is unreadable");
                }
                assert!(contrast(t.accent_text, t.accent) >= 3.0);
                for bg in [t.rail, t.sidebar, t.surface, t.raised, t.hover] {
                    assert!(contrast(t.selector_dot, bg) >= 3.0, "{colors:?} light={light}: the accent blends into a panel");
                }
            }
        }
    }

    #[test]
    fn a_gradient_is_kept_in_range_and_comes_back_from_a_theme_file() {
        let wild = Gradient { colors: vec![Color::rgb(0x112233); 9], angle: -45, strength: 250 };
        let g = wild.clamped().unwrap();
        assert_eq!((g.colors.len(), g.angle, g.strength), (7, 315, 100));
        assert_eq!(Gradient { colors: vec![Color::BLACK], angle: 0, strength: 0 }.clamped().unwrap().colors.len(), 2);
        assert!(Gradient { colors: vec![], angle: 0, strength: 0 }.clamped().is_none());
        // A strength of 0 keeps the panels solid; a file can leave the angle and strength out.
        let solid = Theme::dark().with_gradient(&Gradient { colors: vec![Color::BLACK, Color::WHITE], angle: 90, strength: 0 });
        assert_eq!(solid.surface[3], 1.0);
        let json = r##"{"name":"mine","palette":{},"gradient":{"colors":["#112233","#445566"]}}"##;
        assert!(Theme::from_json(json).is_err(), "a palette still has to be whole");
        let mut t = Theme::from_gradient("x", &[0x112233, 0x445566], 135, false).spec();
        t.name = "mine".into();
        t.gradient = Some(Gradient { colors: vec![Color::rgb(0x112233), Color::rgb(0x445566)], angle: 135, strength: 70 });
        let back = Theme::from_json(&Theme::from_spec(&t).to_json()).unwrap();
        assert_eq!(back.gradient, t.gradient);
        assert!(Theme::dark().to_json().find("gradient").is_none(), "plain themes write no gradient");
        // An accent change keeps the gradient.
        assert!(Theme::from_gradient("x", &[0x112233, 0x445566], 135, false).with_accent("x", [1.0, 0.0, 0.0, 1.0]).gradient.is_some());
    }

    #[test]
    fn markdown_colors_can_be_read_on_every_panel_of_every_theme() {
        for theme in builtin() {
            let m = theme.markdown_colors();
            let p = &theme.palette;
            let opaque = |c: Rgba| Color::from_rgba([c[0], c[1], c[2], 1.0]);
            let code = opaque(m.code_background);
            let header = opaque(m.table_header);
            let zebra = p.bg_light.mix(opaque(m.table_zebra), m.table_zebra[3]);
            let panels = [p.bg_light, p.bg, p.raised, code, header, zebra];
            let colors = [("table header", m.table_header_text), ("text", m.text), ("muted", m.muted), ("link", m.link), ("visited", m.link_visited), ("hover", m.link_hover), ("keyword", m.keyword), ("string", m.string), ("comment", m.comment), ("number", m.number), ("type", m.ty), ("function", m.function), ("punctuation", m.punctuation), ("note", m.note), ("tip", m.tip), ("important", m.important), ("warning", m.warning), ("caution", m.caution)];
            for (name, button) in [("idle", m.button_idle), ("hover", m.button_hover), ("pressed", m.button_pressed)] {
                let seen = contrast(m.text, button);
                assert!(seen >= MARKDOWN_CONTRAST - 0.05, "{}: the copy button's text is {seen:.2}:1 on its {name} fill", theme.name);
            }
            for (name, color) in colors {
                for panel in panels {
                    let seen = contrast(color, panel.to_rgba());
                    assert!(seen >= MARKDOWN_CONTRAST - 0.05, "{}: {name} is {seen:.2}:1 on {}", theme.name, panel.to_hex());
                }
            }
        }
    }

    #[test]
    fn the_ui_opacity_only_thins_the_panels() {
        let solid = Theme::dark();
        assert_eq!(solid.clone().with_ui_opacity(100), solid);
        let thin = solid.clone().with_ui_opacity(50);
        assert_eq!((thin.rail[3], thin.sidebar[3], thin.surface[3]), (0.5, 0.5, 0.5));
        assert_eq!(thin.raised, solid.raised);
        assert_eq!(solid.with_ui_opacity(0).surface[3], 0.0);
    }

    #[test]
    fn a_custom_accent_picks_a_readable_label_and_dot() {
        for accent in [[1.0, 1.0, 0.0, 1.0], [0.0, 0.0, 0.4, 1.0], [0.9, 0.2, 0.2, 1.0]] {
            let t = Theme::dark().with_accent("mine", accent);
            assert!(contrast(t.accent_text, t.accent) >= 4.5);
            assert!(contrast(t.selector_tick, t.selector_checked) >= 4.5);
        }
    }

    #[test]
    fn switching_the_theme_is_atomic_across_threads() {
        let store = Arc::new(ThemeStore::new(Theme::dark()));
        let (a, b) = (Theme::dark(), Theme::catppuccin_mocha());
        let writer = {
            let (store, a, b) = (store.clone(), a.clone(), b.clone());
            std::thread::spawn(move || {
                for i in 0..2000 {
                    store.set(if i % 2 == 0 { b.clone() } else { a.clone() });
                }
            })
        };
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let (store, a, b) = (store.clone(), a.clone(), b.clone());
                std::thread::spawn(move || {
                    for _ in 0..2000 {
                        let seen = store.get();
                        // Always one theme whole: its name and its colors belong together.
                        assert!(*seen == a || *seen == b, "a half-switched theme was seen");
                    }
                })
            })
            .collect();
        writer.join().unwrap();
        for r in readers {
            r.join().unwrap();
        }
        assert_eq!(store.generation(), 2000);
        let before = store.generation();
        store.update(|t| Theme::from_palette(t.name.clone(), Palette { primary: Color::rgb(0x123456), ..t.palette }));
        assert_eq!((store.get().palette.primary, store.generation()), (Color::rgb(0x123456), before + 1));
        assert!(!store.set_named("No such theme") && store.set_named("Midnight"));
    }
}

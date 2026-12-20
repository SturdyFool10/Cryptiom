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
    /// Gold, silver and copper: the owner's crown, people with admin rights, and people with elevated rights that are not admin rights.
    pub gold: Rgba,
    pub silver: Rgba,
    pub copper: Rgba,
    /// A gradient behind the window, shown through `rail`, `sidebar` and `surface`, which are see-through when there is one.
    pub gradient: Option<Gradient>,
}

pub use cryptiom_constants::frontend::model::theme::MARKDOWN_CONTRAST;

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
            gold: f(p.gold),
            silver: f(p.silver),
            copper: f(p.copper),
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

    /// A theme from a whole palette and, if wanted, a gradient behind it: what the theme customizer builds.
    pub fn custom(name: impl Into<String>, palette: Palette, gradient: Option<Gradient>) -> Self {
        let theme = Self::from_palette(name, palette);
        match gradient {
            Some(g) => theme.with_gradient(&g),
            None => theme,
        }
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

mod builtin;
mod color;
mod gradient;
mod markdown;
mod palette;
mod store;

#[allow(unused_imports)]
pub use self::builtin::*;
#[allow(unused_imports)]
pub use self::color::*;
#[allow(unused_imports)]
pub use self::gradient::*;
#[allow(unused_imports)]
pub use self::markdown::*;
#[allow(unused_imports)]
pub use self::palette::*;
#[allow(unused_imports)]
pub use self::store::*;

#[cfg(test)]
mod tests;

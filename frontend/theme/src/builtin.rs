//! The themes that come with the app.

use super::*;

/// The published Catppuccin colors one flavour needs (as `0xRRGGBB`).
pub(super) struct Catppuccin {
    pub(super) crust: u32,
    pub(super) mantle: u32,
    pub(super) base: u32,
    pub(super) surface0: u32,
    pub(super) surface1: u32,
    pub(super) surface2: u32,
    pub(super) overlay0: u32,
    pub(super) text: u32,
    pub(super) subtext0: u32,
    pub(super) mauve: u32,
    pub(super) pink: u32,
    pub(super) red: u32,
    pub(super) yellow: u32,
    pub(super) green: u32,
    pub(super) blue: u32,
    /// What a chosen checkbox is filled with.
    pub(super) selector: u32,
}

/// Every built-in theme. All of them are available to everyone.
pub fn builtin() -> Vec<Theme> {
    let mut all = vec![Theme::dark(), Theme::light(), Theme::midnight(), Theme::high_contrast(), Theme::catppuccin_latte(), Theme::catppuccin_frappe(), Theme::catppuccin_macchiato(), Theme::catppuccin_mocha()];
    all.extend(Theme::picker_gradients());
    all
}

impl Theme {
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
            gold: GOLD,
            silver: SILVER,
            copper: COPPER,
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
            gold: GOLD,
            silver: SILVER,
            copper: COPPER,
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
            gold: GOLD,
            silver: SILVER,
            copper: COPPER,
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
            gold: GOLD,
            silver: SILVER,
            copper: COPPER,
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

    /// The gradient themes read off Discord's gradient picker (the swatches, matched by eye and by sampling each one: up to five colors and an angle
    /// each). The names are our own. The first eight are pale, so their panels are light.
    pub fn picker_gradients() -> Vec<Self> {
        PICKER_GRADIENTS.iter().map(|&(name, colors, angle, light)| Self::from_gradient(name, colors, angle, light)).collect()
    }

    /// One of the four Catppuccin flavours from its published colors (<https://catppuccin.com/palette>). The three backgrounds are crust,
    /// mantle and base; the accent is mauve, as the project's own default.
    pub(super) fn catppuccin(name: &str, c: Catppuccin) -> Self {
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
            gold: GOLD,
            silver: SILVER,
            copper: COPPER,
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
}

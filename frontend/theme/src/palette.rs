//! The colours a theme is made of, and how a palette is made from a few of them.

use super::*;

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
    // ---- metals: what marks a person's standing ----
    /// Gold: for gold metal places (the owner's crown). A theme file without it gets [`GOLD`].
    #[serde(default = "default_gold")]
    pub gold: Color,
    /// Silver: for people with admin rights.
    #[serde(default = "default_silver")]
    pub silver: Color,
    /// Copper: for people with elevated rights that are not admin rights.
    #[serde(default = "default_copper")]
    pub copper: Color,
}

/// The metals every built-in theme uses (they read well on dark and on light panels).
pub const GOLD: Color = Color::rgb(0xd4af37);
pub const SILVER: Color = Color::rgb(0xc0c0c8);
pub const COPPER: Color = Color::rgb(0xb87333);

fn default_gold() -> Color {
    GOLD
}

fn default_silver() -> Color {
    SILVER
}

fn default_copper() -> Color {
    COPPER
}

impl Palette {
    /// Sets the selector colors from the rest: the ring is the border, the hover the highlight, the fill (and the ring of a chosen round
    /// choice) `selector_fill`, the dot of a round choice the same color as its ring so it is as easy to see as the ring is against every
    /// background, and the tick of a checkbox whichever of black, white and the theme's own text and backgrounds stands out most from the fill.
    pub(super) fn with_selectors(mut self, selector_fill: Color) -> Self {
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
    // A panel that would leave the text under 7:1 (a dark base in a light palette) is moved toward `from` until it does not.
    let clear = |panel: Color| (0..=10).map(|i| panel.mix(from, i as f32 / 10.0)).find(|c| contrast(text.to_rgba(), c.to_rgba()) >= 7.0).unwrap_or(from);
    let [bg_dark, bg, bg_light, raised, hover, highlight] = steps.map(|t| avg.mix(from, t));
    let [bg_dark, bg, bg_light, raised] = [bg_dark, bg, bg_light, raised].map(clear);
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
        gold: GOLD,
        silver: SILVER,
        copper: COPPER,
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
    Gold,
    Silver,
    Copper,
}

impl PaletteSlot {
    pub const ALL: [PaletteSlot; 26] = [
        Self::BgDark, Self::Bg, Self::BgLight, Self::Raised, Self::Hover, Self::Highlight, Self::Text, Self::TextMuted, Self::Border, Self::BorderMuted, Self::Primary, Self::OnPrimary, Self::Secondary, Self::Danger, Self::Warning, Self::Success, Self::Info, Self::Badge, Self::SelectorIdle, Self::SelectorHover, Self::SelectorChecked, Self::SelectorDot, Self::SelectorTick, Self::Gold, Self::Silver, Self::Copper,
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
            Self::Gold => "Gold: the owner's crown",
            Self::Silver => "Silver: people with admin rights",
            Self::Copper => "Copper: people with elevated rights",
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
            Self::Gold => p.gold,
            Self::Silver => p.silver,
            Self::Copper => p.copper,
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
            Self::Gold => &mut p.gold,
            Self::Silver => &mut p.silver,
            Self::Copper => &mut p.copper,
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
pub(super) fn chroma(c: Color) -> i32 {
    i32::from(c.r.max(c.g).max(c.b)) - i32::from(c.r.min(c.g).min(c.b))
}

/// `c` with its colors pushed `k` further from gray.
pub(super) fn saturate(c: Color, k: f32) -> Color {
    let mean = (f32::from(c.r) + f32::from(c.g) + f32::from(c.b)) / 3.0;
    let push = |v: u8| (mean + (f32::from(v) - mean) * (1.0 + k)).clamp(0.0, 255.0).round() as u8;
    Color { r: push(c.r), g: push(c.g), b: push(c.b), a: c.a }
}

/// `color`, moved toward `toward` in tenths until it has at least `min` contrast against every one of `against` (or all the way there).
pub(super) fn push_toward(color: Color, toward: Color, against: &[Color], min: f32) -> Color {
    (0..=10)
        .map(|i| color.mix(toward, i as f32 / 10.0))
        .find(|c| against.iter().all(|b| contrast(c.to_rgba(), b.to_rgba()) >= min))
        .unwrap_or(toward)
}

pub(super) fn lin(c: f32) -> f32 {
    if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) }
}

/// WCAG relative-luminance contrast ratio between two colors.
pub fn contrast(a: Rgba, b: Rgba) -> f32 {
    let l = |c: Rgba| 0.2126 * lin(c[0]) + 0.7152 * lin(c[1]) + 0.0722 * lin(c[2]);
    let (x, y) = (l(a), l(b));
    (x.max(y) + 0.05) / (x.min(y) + 0.05)
}

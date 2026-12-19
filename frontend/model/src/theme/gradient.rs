//! Gradients behind the interface.

use super::*;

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

pub(super) fn default_angle() -> i32 {
    135
}

pub(super) fn default_strength() -> u8 {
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
    pub(super) fn panel_alpha(&self, at_full: f32) -> f32 {
        1.0 - (1.0 - at_full) * f32::from(self.strength) / 100.0
    }
}

/// Name, colors (two to five), angle (CSS degrees) and whether the panels are light, for each swatch of Discord's gradient picker, in its order.
pub(super) const PICKER_GRADIENTS: [(&str, &[u32], i32, bool); 22] = [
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

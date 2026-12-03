//! How see-through the window is, ported from the Vertex launcher: opaque, transparent, or blurred by the system; how much of the interface is
//! see-through; and each platform's own blur settings. Pure data: the UI crate turns it into engine calls.

use serde::{Deserialize, Serialize};

macro_rules! choice {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $label:expr),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            pub const fn label(self) -> &'static str {
                match self { $($name::$variant => $label),+ }
            }
        }
    };
}

choice! {
    /// Whether the window can be seen through.
    WindowTransparency {
        Opaque => "Opaque",
        Transparent => "Transparent",
        Blurred => "Blurred",
    }
}

impl WindowTransparency {
    /// Whether the window can be seen through at all.
    pub const fn is_translucent(self) -> bool {
        !matches!(self, Self::Opaque)
    }
}

choice! {
    /// The Linux compositor's way of blurring what is behind the window.
    LinuxBlur {
        Auto => "Auto",
        ExtBackgroundEffect => "ext_background_effect_v1",
        KdeBlur => "KDE Blur",
        BetterBlurDx => "Better Blur DX",
    }
}

choice! {
    /// The Windows backdrop under a blurred window.
    WindowsBackdrop {
        Auto => "Auto",
        None => "None",
        Mica => "Mica",
        Acrylic => "Acrylic",
        MicaAlt => "Mica Alt",
        LegacyBlur => "Legacy Blur",
        LegacyAcrylic => "Legacy Acrylic",
    }
}

impl WindowsBackdrop {
    /// Only the two legacy backdrops take a tint.
    pub const fn tintable(self) -> bool {
        matches!(self, Self::LegacyBlur | Self::LegacyAcrylic)
    }
}

choice! {
    /// The material of the macOS visual effect behind a blurred window.
    MacMaterial {
        AppearanceBased => "Appearance Based",
        Light => "Light",
        Dark => "Dark",
        Titlebar => "Titlebar",
        Selection => "Selection",
        Menu => "Menu",
        Popover => "Popover",
        Sidebar => "Sidebar",
        HeaderView => "Header View",
        Sheet => "Sheet",
        WindowBackground => "Window Background",
        HudWindow => "HUD Window",
        FullScreenUi => "Full Screen UI",
        Tooltip => "Tooltip",
        ContentBackground => "Content Background",
        UnderWindowBackground => "Under Window Background",
        UnderPageBackground => "Under Page Background",
    }
}

choice! {
    MacBlending {
        BehindWindow => "Behind Window",
        WithinWindow => "Within Window",
    }
}

choice! {
    MacEffectState {
        FollowsWindowActiveState => "Follows Window Active State",
        Active => "Active",
        Inactive => "Inactive",
    }
}

pub use cryptiom_constants::frontend::model::window::UI_OPACITY_PERCENT;
pub use cryptiom_constants::frontend::model::window::TINT_OPACITY_PERCENT;

/// Every setting of how the window is composed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowSettings {
    pub transparency: WindowTransparency,
    /// How opaque the interface's panels are while the window is transparent or blurred; 100 is solid.
    pub ui_opacity_percent: u8,
    pub linux_blur: LinuxBlur,
    pub windows_backdrop: WindowsBackdrop,
    /// The tint of the two legacy Windows backdrops, `0xRRGGBB`, and how strong it is.
    pub windows_tint_rgb: u32,
    pub windows_tint_opacity_percent: u8,
    pub mac_material: MacMaterial,
    pub mac_blending: MacBlending,
    pub mac_state: MacEffectState,
    pub mac_emphasized: bool,
}

impl Default for WindowSettings {
    fn default() -> Self {
        Self {
            transparency: WindowTransparency::Opaque,
            ui_opacity_percent: 100,
            linux_blur: LinuxBlur::Auto,
            windows_backdrop: WindowsBackdrop::Auto,
            windows_tint_rgb: 0,
            windows_tint_opacity_percent: 0,
            mac_material: MacMaterial::AppearanceBased,
            mac_blending: MacBlending::BehindWindow,
            mac_state: MacEffectState::FollowsWindowActiveState,
            mac_emphasized: false,
        }
    }
}

impl WindowSettings {
    /// This with every number kept in its range.
    #[must_use]
    pub fn clamped(mut self) -> Self {
        self.ui_opacity_percent = self.ui_opacity_percent.clamp(UI_OPACITY_PERCENT.0, UI_OPACITY_PERCENT.1);
        self.windows_tint_rgb &= 0x00ff_ffff;
        self.windows_tint_opacity_percent = self.windows_tint_opacity_percent.clamp(TINT_OPACITY_PERCENT.0, TINT_OPACITY_PERCENT.1);
        self
    }

    /// The opacity of the interface that is in effect: the setting only applies while the window is transparent or blurred.
    pub fn effective_ui_opacity_percent(&self) -> u8 {
        if self.transparency.is_translucent() { self.ui_opacity_percent } else { 100 }
    }

    /// Whether the window has to be able to show what is behind it.
    pub fn needs_alpha(&self) -> bool {
        self.transparency.is_translucent()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_opacity_only_counts_while_the_window_is_see_through() {
        let mut w = WindowSettings { ui_opacity_percent: 40, ..WindowSettings::default() };
        assert_eq!(w.effective_ui_opacity_percent(), 100);
        w.transparency = WindowTransparency::Blurred;
        assert_eq!(w.effective_ui_opacity_percent(), 40);
        assert!(w.needs_alpha());
    }

    #[test]
    fn only_a_see_through_window_needs_alpha() {
        assert!(!WindowSettings::default().needs_alpha());
        assert!(WindowSettings { transparency: WindowTransparency::Transparent, ..WindowSettings::default() }.needs_alpha());
    }

    #[test]
    fn a_file_may_leave_settings_out_and_say_anything_for_numbers() {
        let w: WindowSettings = serde_json::from_str(r#"{"transparency":"blurred","ui_opacity_percent":250,"corner_radius":12,"windows_tint_rgb":4294967295}"#).unwrap();
        let w = w.clamped();
        assert_eq!((w.ui_opacity_percent, w.windows_tint_rgb), (100, 0x00ff_ffff));
        assert_eq!(w.linux_blur, LinuxBlur::Auto);
    }
}

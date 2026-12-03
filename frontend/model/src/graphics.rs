//! Graphics and performance settings, ported from the Vertex launcher's: which graphics API and GPU the window draws with, the frame
//! limit, HDR output, how text and icons are rasterised. Pure data: the UI crate turns it into engine calls.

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
    /// The graphics API the window draws with. `Auto` is the platform's own (Vulkan, or DirectX 12 on Windows).
    GraphicsApi {
        Auto => "Auto",
        Vulkan => "Vulkan",
        Dx12 => "DirectX 12",
        WebGpu => "WebGPU",
    }
}

impl GraphicsApi {
    /// The choices this platform's engine build can run on: WebGPU is the way in where neither Vulkan nor DirectX 12 works; macOS has only it.
    pub fn offered() -> &'static [GraphicsApi] {
        if cfg!(target_os = "windows") {
            &[Self::Auto, Self::Vulkan, Self::Dx12, Self::WebGpu]
        } else if cfg!(target_os = "macos") {
            &[Self::Auto, Self::WebGpu]
        } else {
            &[Self::Auto, Self::Vulkan, Self::WebGpu]
        }
    }
}

choice! {
    /// How the GPU is chosen.
    AdapterChoice {
        Profile => "Performance profile",
        Explicit => "A specific GPU",
    }
}

choice! {
    /// What kind of GPU to prefer when none is named.
    AdapterProfile {
        Default => "Default",
        HighPerformance => "High performance",
        LowPower => "Low power",
        DiscreteOnly => "Discrete only",
        IntegratedOnly => "Integrated only",
    }
}

choice! {
    /// The signal sent to the display while HDR is on.
    HdrColorSpace {
        Hdr10St2084 => "HDR10 (PQ)",
        ScrgbLinear => "scRGB (linear)",
        Hdr10Hlg => "HDR10 (HLG)",
        DolbyVision => "Dolby Vision",
    }
}

choice! {
    /// How glyphs are rasterised.
    TextRaster {
        Auto => "Auto",
        AlphaMask => "Alpha mask",
        Sdf => "SDF",
        Msdf => "MSDF",
    }
}

choice! {
    /// Supersampling of icons (SVG).
    SvgAa {
        Balanced => "Balanced (SSAA 2x)",
        Crisp => "Crisp (SSAA 3x)",
        Ultra => "Ultra (SSAA 4x)",
        Off => "Off",
    }
}

impl SvgAa {
    pub const fn supersample(self) -> u32 {
        match self {
            Self::Off => 1,
            Self::Balanced => 2,
            Self::Crisp => 3,
            Self::Ultra => 4,
        }
    }
}

pub use cryptiom_constants::frontend::model::graphics::FRAME_LIMIT_FPS;
pub use cryptiom_constants::frontend::model::graphics::HDR_UI_WHITE_SCALE;
pub use cryptiom_constants::frontend::model::graphics::HDR_PAPER_WHITE_NITS;
pub use cryptiom_constants::frontend::model::graphics::HDR_LIGHT_LEVEL_NITS;

/// Every graphics and performance setting.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GraphicsSettings {
    pub api: GraphicsApi,
    pub adapter_choice: AdapterChoice,
    pub adapter_profile: AdapterProfile,
    /// The stable hash of the GPU chosen by name (see the UI crate's `adapter_hash`); none until one is picked.
    pub explicit_adapter: Option<u64>,
    pub frame_limiter: bool,
    pub frame_limit_fps: u32,
    /// Draw the interface through one shared texture table, where the driver allows.
    pub bindless_textures: bool,
    pub svg_aa: SvgAa,
    pub text_raster: TextRaster,
    pub hdr: bool,
    pub hdr_color_space: HdrColorSpace,
    pub hdr_ui_white_scale: f32,
    /// 0 is the display's own SDR white level.
    pub hdr_paper_white_nits: u32,
    pub hdr_max_cll_nits: u32,
    pub hdr_max_fall_nits: u32,
    /// How see-through the window is, and how round its corners are.
    pub window: crate::window::WindowSettings,
    /// Debug overlays drawn over the window: frames per second, and the engine's time for each pass of a frame; and Ctrl+Shift+D for the layout inspector.
    pub debug_fps_counter: bool,
    pub debug_framegraph: bool,
    pub layout_inspector_shortcut: bool,
}

impl Default for GraphicsSettings {
    fn default() -> Self {
        Self {
            api: GraphicsApi::Auto,
            adapter_choice: AdapterChoice::Profile,
            adapter_profile: AdapterProfile::Default,
            explicit_adapter: None,
            frame_limiter: false,
            frame_limit_fps: 60,
            bindless_textures: true,
            svg_aa: SvgAa::Balanced,
            text_raster: TextRaster::Auto,
            hdr: false,
            hdr_color_space: HdrColorSpace::Hdr10St2084,
            hdr_ui_white_scale: 1.0,
            hdr_paper_white_nits: 0,
            hdr_max_cll_nits: 1000,
            hdr_max_fall_nits: 400,
            window: crate::window::WindowSettings::default(),
            debug_fps_counter: false,
            debug_framegraph: false,
            layout_inspector_shortcut: false,
        }
    }
}

impl GraphicsSettings {
    /// This with every number kept in its range (a settings file can say anything).
    #[must_use]
    pub fn clamped(mut self) -> Self {
        self.frame_limit_fps = self.frame_limit_fps.clamp(FRAME_LIMIT_FPS.0, FRAME_LIMIT_FPS.1);
        self.hdr_ui_white_scale = if self.hdr_ui_white_scale.is_finite() { self.hdr_ui_white_scale.clamp(HDR_UI_WHITE_SCALE.0, HDR_UI_WHITE_SCALE.1) } else { 1.0 };
        self.hdr_paper_white_nits = self.hdr_paper_white_nits.clamp(HDR_PAPER_WHITE_NITS.0, HDR_PAPER_WHITE_NITS.1);
        self.hdr_max_cll_nits = self.hdr_max_cll_nits.clamp(HDR_LIGHT_LEVEL_NITS.0, HDR_LIGHT_LEVEL_NITS.1);
        self.hdr_max_fall_nits = self.hdr_max_fall_nits.clamp(HDR_LIGHT_LEVEL_NITS.0, HDR_LIGHT_LEVEL_NITS.1).min(self.hdr_max_cll_nits);
        self.window = self.window.clone().clamped();
        if !Self::offered_api(self.api) {
            self.api = GraphicsApi::Auto;
        }
        self
    }

    /// This without the debug overlays, which the engine has no part in: what the app compares to see whether it has anything to apply.
    #[must_use]
    pub fn for_engine(&self) -> Self {
        Self { debug_fps_counter: false, debug_framegraph: false, layout_inspector_shortcut: false, ..self.clone() }
    }

    fn offered_api(api: GraphicsApi) -> bool {
        GraphicsApi::offered().contains(&api)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_kept_in_range_and_an_unoffered_api_goes_back_to_auto() {
        let wild = GraphicsSettings { frame_limit_fps: 5000, hdr_ui_white_scale: f32::NAN, hdr_max_cll_nits: 100, hdr_max_fall_nits: 9000, hdr_paper_white_nits: 99_999, ..GraphicsSettings::default() }.clamped();
        assert_eq!(wild.frame_limit_fps, 240);
        assert_eq!(wild.hdr_ui_white_scale, 1.0);
        assert_eq!((wild.hdr_max_cll_nits, wild.hdr_max_fall_nits, wild.hdr_paper_white_nits), (100, 100, 1000));
    }

    #[test]
    fn an_old_file_without_graphics_settings_gets_the_defaults() {
        let g: GraphicsSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(g, GraphicsSettings::default());
        let g: GraphicsSettings = serde_json::from_str(r#"{"api":"vulkan","hdr":true}"#).unwrap();
        assert!(g.hdr && g.api == GraphicsApi::Vulkan);
    }
}

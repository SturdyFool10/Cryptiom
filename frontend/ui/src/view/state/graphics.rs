//! Graphics: the settings, what the computer can do, and what the window is drawn with.

use super::super::*;

/// Graphics: the settings, what the computer can do, and what the window is drawn with.
pub(in crate::view) struct GraphicsState {
    /// The graphics settings, the GPUs the engine found (name and the settings' hash of each, read once when the Graphics page first opens) and the one it runs on.
    pub(in crate::view) settings: client_model::graphics::GraphicsSettings,
    pub(in crate::view) adapters: Option<Vec<(String, u64)>>,
    /// The graphics APIs some card can draw to the window with, as far as the engine knows.
    pub(in crate::view) gpu_apis: Option<Vec<client_model::graphics::GraphicsApi>>,
    /// What the display says about HDR, and when it was asked (it is asked again every couple of seconds while the settings show it).
    pub(in crate::view) hdr_info: Option<(std::time::Instant, Option<sturdy::render::HdrCapabilities>)>,
    pub(in crate::view) active_gpu: Option<String>,
    /// The icon supersampling last given to the engine, so it is only given again when it changes.
    pub(in crate::view) svg_scale_applied: Option<u32>,
    /// Until when the graphics cards are read again (the engine switches a frame or two after the choice changes).
    pub(in crate::view) gpu_refresh_until: Option<std::time::Instant>,
    pub(in crate::view) debug: debug_overlay::DebugOverlay,
    pub(in crate::view) better_blur: crate::better_blur::BetterBlurWatch,
}

impl GraphicsState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            settings: Default::default(),
            adapters: None,
            gpu_apis: None,
            hdr_info: None,
            active_gpu: None,
            svg_scale_applied: None,
            gpu_refresh_until: None,
            debug: Default::default(),
            better_blur: Default::default(),
        }
    }

    pub(in crate::view) fn carry_over(&mut self, old: &Self) {
        self.settings = old.settings.clone();
    }

    /// The graphics settings as kept, held to what is allowed. (The next frame applies them, as when they are changed in the settings.)
    pub(in crate::view) fn apply_saved(&mut self, saved: &text_settings::Saved) {
        self.settings = saved.graphics.clone().clamped();
    }

    pub(in crate::view) fn save_into(&self, saved: &mut text_settings::Saved) {
        saved.graphics = self.settings.clone();
    }
}

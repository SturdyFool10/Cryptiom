//! How the window looks: the themes, the effects made for them, the crowns and the window chrome.

use super::super::*;

/// How the window looks: the themes, the effects made for them, the crowns and the window chrome.
pub(in crate::view) struct AppearanceState {
    /// Every theme the person can pick: the built-in ones, then their own from the themes folder.
    pub(in crate::view) themes: Vec<Theme>,
    /// The gradient behind the window, drawn by the engine, and the gradient it was made for.
    pub(in crate::view) backdrop: Option<(client_model::theme::Gradient, u8, sturdy::ui_effects::UiEffect)>,
    /// The gradient of each theme shown as a card in the theme list, by the theme's name, made the first time its card is drawn.
    pub(in crate::view) theme_effects: HashMap<String, (client_model::theme::Gradient, sturdy::ui_effects::UiEffect)>,
    pub(in crate::view) crown_facing: client_model::app::CrownFacing,
    /// Whether we draw the window frame ourselves (the OS decorations are off).
    pub(in crate::view) custom_chrome: bool,
    pub(in crate::view) last_regions: Option<sturdy::window::HitTestRegions>,
}

impl AppearanceState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new(custom_chrome: bool) -> Self {
        Self {
            themes: client_model::theme::builtin(),
            backdrop: None,
            theme_effects: HashMap::new(),
            crown_facing: client_model::app::CrownFacing::default(),
            custom_chrome,
            last_regions: None,
        }
    }

    pub(in crate::view) fn carry_over(&mut self, old: &mut Self) {
        self.themes = std::mem::take(&mut old.themes);
        self.crown_facing = old.crown_facing;
    }

    pub(in crate::view) fn apply_saved(&mut self, saved: &text_settings::Saved) {
        self.crown_facing = client_model::app::CrownFacing::from_key(&saved.crown_facing);
    }

    pub(in crate::view) fn save_into(&self, saved: &mut text_settings::Saved) {
        saved.crown_facing = self.crown_facing.key().to_owned();
    }
}

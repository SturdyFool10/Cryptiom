//! The settings pages: which groups are open, the menus, the theme editor and the explanations shown.

use super::super::*;

/// The settings pages: which groups are open, the menus, the theme editor and the explanations shown.
pub(in crate::view) struct SettingsPageState {
    /// Which settings groups are open (by id); a group not listed is in its first state.
    pub(in crate::view) open: HashMap<String, bool>,
    /// A text setting changed while the text settings were drawn this frame, so they are saved after.
    pub(in crate::view) dirty: bool,
    /// Animation state of each checkbox and radio button.
    pub(in crate::view) toggle_states: HashMap<String, ToggleState>,
    /// The id of the short-list dropdown that is open in the settings (date and time), if any.
    pub(in crate::view) choice_menu: Option<String>,
    /// Whether the theme dropdown is open.
    pub(in crate::view) theme_menu: bool,
    /// The theme being made in the customizer.
    pub(in crate::view) theme_editor: Option<theme_editor::ThemeEditor>,
    /// Themes being saved or read again, and whether the editor is waiting on it.
    pub(in crate::view) themes_job: Option<exec::Job<themes::ThemeWork>>,
    /// Where the pointer has rested on each (i) beside a setting, by its id.
    pub(in crate::view) info_tips: HashMap<String, f32>,
    /// What the next dropdown drawn is to say about itself (see `describe`).
    pub(in crate::view) info_next: Option<String>,
}

impl SettingsPageState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            open: HashMap::new(),
            dirty: false,
            toggle_states: HashMap::new(),
            choice_menu: None,
            theme_menu: false,
            theme_editor: None,
            themes_job: None,
            info_tips: HashMap::new(),
            info_next: None,
        }
    }
}

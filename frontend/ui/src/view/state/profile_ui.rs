//! The profile page and the team page: the card being edited and the colors chosen for it.

use super::super::*;

/// The profile page and the team page: the card being edited and the colors chosen for it.
pub(in crate::view) struct ProfileUiState {
    /// The profile color being edited, and the picker while it is open.
    pub(in crate::view) card_accent: u32,
    pub(in crate::view) color_dialog: Option<ColorDialog>,
    /// The profile fields have been filled in from the saved card.
    pub(in crate::view) card_loaded: bool,
    /// If profile editing was opened from a member card, the server whose persona is being edited.
    pub(in crate::view) profile_guild: Option<String>,
    /// What the identity-server team page is typing: code days and uses, role name, who.
    pub(in crate::view) team_edit: TeamEdit,
    /// On the setup screen: making this computer another device of an existing account.
    pub(in crate::view) joining: bool,
}

impl ProfileUiState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            card_accent: 0,
            color_dialog: None,
            card_loaded: false,
            profile_guild: None,
            team_edit: TeamEdit::default(),
            joining: false,
        }
    }
}

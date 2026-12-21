//! How the window is divided: the widths of the panels, which are open or folded, and menus of the channel list.

use super::super::*;

/// How the window is divided: the widths of the panels, which are open or folded, and menus of the channel list.
pub(in crate::view) struct PanelState {
    /// Widths of the two side panels (the user can drag their edges), and a drag in progress.
    pub(in crate::view) sidebar_w: f32,
    pub(in crate::view) members_w: f32,
    pub(in crate::view) resizing: Option<layout::Resize>,
    /// Whether the member list shows in a server (the top bar's toggle).
    pub(in crate::view) show_members: bool,
    /// Values that glide to their target (the rail buttons' corners).
    /// Which tab the home panel shows.
    pub(in crate::view) home_tab: layout::HomeTab,
    /// Categories shown folded, by id.
    pub(in crate::view) collapsed: HashSet<String>,
    pub(in crate::view) chan_menu: Option<channels::ChanMenu>,
    /// Where a drop would go, as of the last frame (only to highlight the category it goes into).
    pub(in crate::view) last_hint: Option<client_model::layout::DropAt>,
    /// Your own profile card stays open until this moment after the pointer leaves your picture.
    pub(in crate::view) account_card_until: Option<std::time::Instant>,
}

impl PanelState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            sidebar_w: SIDEBAR_W,
            members_w: 230.0,
            resizing: None,
            show_members: true,
            home_tab: layout::HomeTab::default(),
            collapsed: HashSet::new(),
            chan_menu: None,
            last_hint: None,
            account_card_until: None,
        }
    }
}

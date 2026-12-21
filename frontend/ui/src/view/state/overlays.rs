//! What is drawn over the page: menus, cards and the confirmation, and the modal host.

use super::super::*;

/// What is drawn over the page: menus, cards and the confirmation, and the modal host.
pub(in crate::view) struct OverlayState {
    /// The right-click menu that is open, where it was opened, a yes/no waiting, and the card of a person who was clicked.
    pub(in crate::view) menu: Option<menu::Menu>,
    pub(in crate::view) menu_origin: Vec2,
    pub(in crate::view) confirm: Option<menu::Confirm>,
    pub(in crate::view) person_card: Option<menu::PersonCard>,
    /// The card that edits who may do what in a channel or category.
    pub(in crate::view) perm_card: Option<permcard::PermCard>,
    /// How the next message goes out, per channel (absent: to everyone), the encryption manager, and an unencrypted message
    /// waiting for the warning to be answered.
    /// The open modals, and whether the one being drawn right now is a modal (its fields may take typing while others may not).
    pub(in crate::view) modal_host: modal::Host,
    pub(in crate::view) in_modal: bool,
    pub(in crate::view) report_draft: Option<manage::ReportDraft>,
    /// The tab open on the Home page, and the message being reported.
    pub(in crate::view) manage_tab: manage::Tab,
}

impl OverlayState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            menu: None,
            menu_origin: Vec2::ZERO,
            confirm: None,
            person_card: None,
            perm_card: None,
            modal_host: modal::Host::default(),
            in_modal: false,
            report_draft: None,
            manage_tab: manage::Tab::default(),
        }
    }
}

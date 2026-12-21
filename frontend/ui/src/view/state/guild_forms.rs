//! The dialogs and choices of a server: roles, emoji, events, polls, invites, webhooks, applications and its settings.

use super::super::*;

/// The dialogs and choices of a server: roles, emoji, events, polls, invites, webhooks, applications and its settings.
pub(in crate::view) struct GuildFormState {
    /// The emoji and sounds dialog: which kind is being added, which one is being renamed, and the page of each list.
    pub(in crate::view) expr_sound: bool,
    pub(in crate::view) expr_edit: Option<String>,
    pub(in crate::view) expr_page: (usize, usize),
    /// The event being changed in the events dialog, if any.
    pub(in crate::view) event_edit: Option<String>,
    /// The poll form: whether more than one answer is allowed, and which of `POLL_LENGTHS` it runs for.
    pub(in crate::view) poll_multi: bool,
    pub(in crate::view) poll_length: usize,
    /// Whether the next invite needs applications.
    pub(in crate::view) invite_approval: bool,
    /// Which of `EXPIRY_CHOICES` and `USE_CHOICES` the next invite uses.
    pub(in crate::view) invite_expiry: usize,
    pub(in crate::view) invite_uses: usize,
    /// Which role a new invite hands out: 0 is none, then the server's roles but @everyone.
    pub(in crate::view) invite_role: usize,
    /// Which text channel the next webhook posts into.
    pub(in crate::view) webhook_channel: usize,
    /// The questions the server asked before it would consider a new account (shown on the sign-up screen once it has said so).
    pub(in crate::view) application_questions: Vec<String>,
    /// Set when this account turned out to be the first on its identity server: the recovery screen says so.
    pub(in crate::view) owner_welcome: bool,
    /// The server settings page, when open.
    pub(in crate::view) server_settings: Option<serversettings::ServerSettings>,
    /// The server profile dialog: which notification level is chosen.
    pub(in crate::view) profile_notify: Option<client_model::app::NotifyLevel>,
    /// The role being made or edited in the roles dialog.
    pub(in crate::view) role_edit: Option<roles::Editing>,
    /// The member whose action buttons are showing.
    pub(in crate::view) member_open: Option<String>,
    /// The Members page of a server's moderation group is open in the place of its channel.
    pub(in crate::view) member_admin: Option<super::member_admin::MemberAdmin>,
}

impl GuildFormState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            expr_sound: false,
            expr_edit: None,
            expr_page: (0, 0),
            event_edit: None,
            poll_multi: false,
            poll_length: 0,
            invite_approval: false,
            invite_expiry: 5,
            invite_uses: 0,
            invite_role: 0,
            webhook_channel: 0,
            application_questions: vec![],
            owner_welcome: false,
            server_settings: None,
            profile_notify: None,
            role_edit: None,
            member_open: None,
            member_admin: None,
        }
    }
}

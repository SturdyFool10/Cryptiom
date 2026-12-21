//! The modal host: every dialog that takes over the window is drawn from here, one on top of another.
//!
//! The host follows the launcher's dialog host. Each modal sits on its own full-window scrim, so nothing behind it can be
//! hovered, clicked, dragged or typed into. Escape belongs to the topmost modal and does what its Cancel button does (nothing
//! is sent, nothing pending is applied); the key is not seen by anything behind it. A modal taller than the window scrolls.
//! Popups (menus, the emoji picker, cards) are not modals: they are closed when a modal opens and wait until it is gone.

use sturdy::ui_kit::{self, ModalStyle};

use super::*;

/// Every kind of modal. The order is the order they stack in when several open in the same frame (later is on top).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Modal {
    /// Choosing the font for a kind of text.
    Font,
    /// Asking before a link is opened.
    Link,
    /// Reporting a message to the moderators.
    Report,
    /// Create a server, join, new channel, roles, invite, webhooks, safety number, discover.
    Form,
    /// Adding another computer.
    Pairing,
    /// A passkey ceremony.
    Passkey,
    /// The profile color picker.
    Color,
    /// A yes/no before something that cannot be undone.
    Confirm,
    /// Who can read what you send in a channel.
    Encryption,
    /// The warning before an unencrypted message.
    PlainWarning,
    /// A picture over the whole window, to zoom and move.
    Viewer,
    /// A video over the whole window (or being fetched to play).
    Video,
}

const ALL: [Modal; 12] = [Modal::Font, Modal::Link, Modal::Report, Modal::Form, Modal::Pairing, Modal::Passkey, Modal::Color, Modal::Confirm, Modal::Encryption, Modal::PlainWarning, Modal::Viewer, Modal::Video];

/// The open modals, bottom first.
#[derive(Default)]
pub(super) struct Host {
    stack: Vec<Modal>,
}

impl Modal {
    fn id(self) -> &'static str {
        match self {
            Self::Font => "modal.font",
            Self::Link => "modal.link",
            Self::Report => "modal.report",
            Self::Form => "modal.form",
            Self::Pairing => "modal.pairing",
            Self::Passkey => "modal.passkey",
            Self::Color => "modal.color",
            Self::Confirm => "modal.confirm",
            Self::Encryption => "modal.encryption",
            Self::PlainWarning => "modal.plain",
            Self::Viewer => "modal.viewer",
            Self::Video => "modal.video",
        }
    }

    /// Its width, and whether a click on the dimmed area behind it closes it (not while something is happening on another
    /// device or a security key; Escape still does).
    fn shape(self) -> (f32, bool) {
        match self {
            Self::Form | Self::Pairing => (520.0, self == Self::Form),
            Self::Passkey => (420.0, false),
            Self::Font => (460.0, true),
            Self::Link => (440.0, true),
            Self::Report => (460.0, true),
            Self::Color => (300.0, true),
            Self::Confirm => (380.0, true),
            Self::Encryption => (460.0, true),
            Self::PlainWarning => (420.0, true),
            // Drawn by the viewer itself, over the whole window: only Escape and its own buttons close it.
            Self::Viewer | Self::Video => (0.0, false),
        }
    }
}

impl ClientView {
    fn is_open(&self, m: Modal) -> bool {
        match m {
            Modal::Font => self.text.font_picker.is_some(),
            Modal::Link => self.text.link_pending.is_some(),
            Modal::Report => self.overlays.report_draft.is_some(),
            Modal::Form => self.form.is_some(),
            Modal::Pairing => self.security.pairing.is_some(),
            Modal::Passkey => self.security.passkey.is_some(),
            Modal::Color => self.profile.color_dialog.is_some(),
            Modal::Confirm => self.overlays.confirm.is_some(),
            Modal::Encryption => self.enc_manager.is_some(),
            Modal::PlainWarning => self.composer.plain_pending.is_some(),
            Modal::Viewer => self.media.viewer.is_some(),
            Modal::Video => self.media.video.as_ref().is_some_and(|v| !v.mini),
        }
    }

    /// Whether any modal is open (or about to be drawn): what makes everything else inert.
    pub(super) fn modal_open(&self) -> bool {
        ALL.iter().any(|m| self.is_open(*m))
    }

    /// Escape (or a click outside, where allowed) on a modal: the same as its Cancel button. Nothing pending is applied.
    fn dismiss_modal(&mut self, m: Modal) {
        match m {
            Modal::Font => {
                self.clear("font.search");
                self.text.font_picker = None;
            }
            Modal::Link => self.text.link_pending = None,
            Modal::Report => {
                self.clear("report.note");
                self.overlays.report_draft = None;
            }
            Modal::Form => {
                self.form = None;
                self.error = None;
            }
            Modal::Pairing => self.security.pairing = None,
            Modal::Passkey => {
                self.security.passkey = None;
                self.security.qr_image = None;
            }
            Modal::Color => self.profile.color_dialog = None,
            Modal::Confirm => {
                self.overlays.confirm = None;
                self.security.confirm_duress = false;
            }
            Modal::Encryption => self.enc_manager = None,
            Modal::PlainWarning => self.composer.plain_pending = None,
            Modal::Viewer => self.media.viewer = None,
            Modal::Video => {
                self.media.video = None;
                self.media.video_wait = None;
            }
        }
    }

    /// Closes the popups that are not modals: a modal opening takes the screen, and they would otherwise sit under its dimming.
    pub(super) fn close_popups_for_modal(&mut self) {
        self.overlays.menu = None;
        self.overlays.person_card = None;
        self.composer.react_target = None;
        self.panels.chan_menu = None;
        self.panels.account_card_until = None;
        if self.shell.search.is_some() {
            self.act(Action::CloseSearch);
        }
    }

    /// Draws every open modal, bottom to top, and gives Escape to the top one.
    pub(super) fn modals(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let escape = self.inputs.escape;
        // Bring the stack in line with what is open: closed ones go, newly opened ones go on top.
        let open: Vec<Modal> = ALL.iter().copied().filter(|m| self.is_open(*m)).collect();
        self.overlays.modal_host.stack.retain(|m| open.contains(m));
        for m in open {
            if !self.overlays.modal_host.stack.contains(&m) {
                self.overlays.modal_host.stack.push(m);
            }
        }
        let stack = self.overlays.modal_host.stack.clone();
        let top = stack.len().saturating_sub(1);
        let mut dismissed = None;
        for (i, kind) in stack.iter().copied().enumerate() {
            let (width, scrim_closes) = kind.shape();
            // The player fills the window by itself too, and handles Escape itself (it leaves fullscreen first).
            if kind == Modal::Video {
                self.overlays.in_modal = true;
                self.video_player(ui, t, UiLayer::Modal.z(0) + 20 * i as i16);
                self.overlays.in_modal = false;
                continue;
            }
            // The viewer fills the window by itself instead of sitting in a panel.
            if kind == Modal::Viewer {
                self.overlays.in_modal = true;
                self.image_viewer(ui, t, UiLayer::Modal.z(0) + 20 * i as i16);
                self.overlays.in_modal = false;
                if i == top && escape {
                    dismissed = Some(kind);
                }
                continue;
            }
            let style = ModalStyle { scrim: Vec4::new(0.0, 0.0, 0.0, 0.55), background: c(t.raised), corner_radius: 12.0, padding: Padding::all(20), width: Sizing::Fixed(width), z_index: UiLayer::Modal.z(0) + 20 * i as i16 };
            // A click that opens a modal is also a click outside it: a modal only closes by a click once it has been drawn.
            let was_new = ui.is_new(kind.id());
            let was_dismissed = host_modal(ui, kind.id(), &style, i == top, |ui| {
                self.overlays.in_modal = true;
                match kind {
                    Modal::Font => self.font_body(ui, t),
                    Modal::Link => self.link_body(ui, t),
                    Modal::Report => self.report_body(ui, t),
                    Modal::Form => self.form_body(ui, t),
                    Modal::Pairing => self.pairing_body(ui, t),
                    Modal::Passkey => self.passkey_body(ui, t),
                    Modal::Color => self.color_body(ui, t),
                    Modal::Confirm => self.confirm_body(ui, t),
                    Modal::Encryption => self.encryption_body(ui, t),
                    Modal::PlainWarning => self.plain_body(ui, t),
                    Modal::Viewer | Modal::Video => {}
                }
                self.overlays.in_modal = false;
            });
            if i == top && (escape || (was_dismissed && scrim_closes && !was_new)) {
                // Said every time, with why: a dialog that closes by itself is told apart here from one that was told to close elsewhere.
                tracing::info!(dialog = kind.id(), escape_this_frame = escape, scrim_or_key_this_frame = was_dismissed, "a dialog is being closed by the dialog host");
                dismissed = Some(kind);
            }
        }
        if let Some(kind) = dismissed {
            self.dismiss_modal(kind);
        }
    }
}

/// One modal: a full-window scrim that swallows the pointer, and a centred panel of the given width holding `content`. The
/// panel shrinks to fit narrow windows, and scrolls when its content is taller than the window. Returns whether it was dismissed (Escape or a click outside) this frame; only the topmost passes `dismissible`.
fn host_modal(ui: &mut Ui<'_>, modal_id: &str, style: &ModalStyle, dismissible: bool, content: impl FnOnce(&mut Ui<'_>)) -> bool {
    let mut style = *style;
    let mut inner = None;
    if let Sizing::Fixed(width) = style.width {
        let width = width.min((ui.viewport_size().x - 32.0).max(240.0));
        style.width = Sizing::Fixed(width);
        inner = Some(width - f32::from(style.padding.left) - f32::from(style.padding.right));
    }
    ui_kit::modal(ui, modal_id, &style, dismissible, |ui| {
        let Some(inner) = inner else { return content(ui) };
        // As tall as its content, up to what the window has room for; beyond that it scrolls (the engine's `height_max`).
        let room = (ui.viewport_size().y - 2.0 * f32::from(style.padding.top) - 48.0).max(160.0);
        let _body = ui.element(&ElementDesc { height_max: room, ..ElementDesc::new().id(format!("{modal_id}::body")).width(Sizing::Fixed(inner)).height(Sizing::Fit).direction(Direction::TopToBottom).clip(Clip::vertical()) });
        let _inner = ui.element(&ElementDesc::new().id(format!("{modal_id}::content")).width(Sizing::Fixed(inner)).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(12));
        content(ui);
    })
    .dismissed
}

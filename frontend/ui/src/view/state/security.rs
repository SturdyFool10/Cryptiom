//! Locking, pairing, passkeys, recovery and the agreements: what keeps the account safe and what is open to do with it.

use super::super::*;

/// Locking, pairing, passkeys, recovery and the agreements: what keeps the account safe and what is open to do with it.
pub(in crate::view) struct SecurityState {
    /// Whether a duress password is set on this computer.
    pub(in crate::view) duress_set: bool,
    /// Minutes without interaction before the app locks (0: never), when the last interaction was, and whether the lock was already asked for.
    pub(in crate::view) autolock_minutes: u32,
    pub(in crate::view) last_input: std::time::Instant,
    pub(in crate::view) lock_asked: bool,
    /// The question being asked is the duress password one: its answers read "Yes" and a red "Oh no, go back".
    pub(in crate::view) confirm_duress: bool,
    /// Whether the list of who holds a channel's keys is expanded.
    /// The safety number last fetched: (person, number, state).
    pub(in crate::view) safety: Option<(String, String, client_model::app::SafetyState)>,
    /// Adding another computer, if in progress.
    pub(in crate::view) pairing: Option<PairingDialog>,
    /// The passkey ceremony in progress, if any, and the QR code image for it.
    pub(in crate::view) passkey: Option<PasskeyDialog>,
    /// How the account being joined reaches its passkey.
    pub(in crate::view) join_passkey: client_model::app::PasskeyChoice,
    pub(in crate::view) pending_qr: Option<Vec<u8>>,
    pub(in crate::view) qr_image: Option<AnimatedImage>,
    pub(in crate::view) recovering: bool,
    pub(in crate::view) eula_ok: bool,
    /// Whether the End User License Agreement is shown on the sign-up screen, and whether this person accepted it.
    pub(in crate::view) eula_open: bool,
    /// The save dialog for the recovery codes file, while it is open, and how saving went.
    pub(in crate::view) codes_dialog: Option<sturdy::desktop::PendingFileDialog>,
    pub(in crate::view) codes_saved: Option<Result<String, String>>,
}

impl SecurityState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            duress_set: false,
            autolock_minutes: 0,
            last_input: std::time::Instant::now(),
            lock_asked: false,
            confirm_duress: false,
            safety: None,
            pairing: None,
            passkey: None,
            join_passkey: Default::default(),
            pending_qr: None,
            qr_image: None,
            recovering: false,
            eula_ok: false,
            eula_open: false,
            codes_dialog: None,
            codes_saved: None,
        }
    }

    pub(in crate::view) fn carry_over(&mut self, old: &Self) {
        (self.duress_set, self.autolock_minutes) = (old.duress_set, old.autolock_minutes);
    }

    pub(in crate::view) fn apply_saved(&mut self, saved: &text_settings::Saved) {
        self.autolock_minutes = saved.autolock_minutes;
    }

    pub(in crate::view) fn save_into(&self, saved: &mut text_settings::Saved) {
        saved.autolock_minutes = self.autolock_minutes;
    }
}

impl ClientView {
    /// The auto-lock: a click, a key, typed text or scrolling counts as being there (a hover does not). With no call on and none of that for the chosen time, the window asks to
    /// go back to the passphrase. Nothing is deleted.
    pub(in crate::view) fn auto_lock(&mut self, ui: &mut Ui<'_>) {
        let touched = {
            let engine = ui.engine();
            let input = engine.input();
            [sturdy::MouseButton::Left, sturdy::MouseButton::Middle, sturdy::MouseButton::Right, sturdy::MouseButton::Extra1, sturdy::MouseButton::Extra2].into_iter().any(|b| input.mouse_just_pressed(b) || input.mouse_down(b)) || !input.text().is_empty() || input.wheel_delta() != sturdy::glam::Vec2::ZERO || [Key::Enter, Key::Backspace, Key::Tab, Key::Escape, Key::Up, Key::Down, Key::Left, Key::Right, Key::Delete, Key::PageUp, Key::PageDown].into_iter().any(|k| input.key_just_pressed(k))
        };
        if touched || self.calls.call.is_some() || !matches!(self.screen, Screen::Main) {
            self.security.last_input = std::time::Instant::now();
            self.security.lock_asked = false;
            return;
        }
        if self.security.autolock_minutes > 0 && !self.security.lock_asked && self.security.last_input.elapsed() >= std::time::Duration::from_secs(u64::from(self.security.autolock_minutes) * 60) {
            self.security.lock_asked = true;
            self.cmd(Command::Lock);
        }
    }
}

//! The window's session: what it forgets when another account is opened, and how the settings it keeps are taken up and written down. Each part of the state says for itself
//! (`carry_over`, `apply_saved`, `save_into`) what of it belongs to the person and the computer; this puts them together.

use super::super::*;

impl ClientView {
    /// A view with nothing open that keeps this one's connections to the app.
    fn blank_like(&mut self) -> Self {
        let events = std::mem::replace(&mut self.events, crate::exec::event_channel().1);
        Self::blank(self.commands.clone(), events, self.theme.clone(), self.appearance.custom_chrome, self.settings.clone())
    }

    /// Forgets everything of the account that was open (its messages, pictures, open dialogs and typed text), keeping only the window itself and what belongs to the person
    /// and the computer. Used when you switch to another account.
    pub(in crate::view) fn forget_session(&mut self) {
        let fresh = self.blank_like();
        let mut old = std::mem::replace(self, fresh);
        self.carry_over(&mut old);
    }

    /// Takes over from `old` what is not an account's: the window's own, and the settings.
    fn carry_over(&mut self, old: &mut Self) {
        self.icons = std::mem::take(&mut old.icons);
        self.accounts = std::mem::take(&mut old.accounts);
        self.current_account = std::mem::take(&mut old.current_account);
        self.composer.carry_over(&mut old.composer);
        self.appearance.carry_over(&mut old.appearance);
        self.censor.carry_over(&old.censor);
        self.security.carry_over(&old.security);
        self.time.carry_over(&old.time);
        self.sound.carry_over(&old.sound);
        self.camera.carry_over(&old.camera);
        self.gfx.carry_over(&old.gfx);
    }

    /// Takes up a set of settings as the window's own: the theme, how text looks, what is hidden and how, the time zone and format, the auto-lock, the graphics and the sound.
    /// (The graphics and fonts are applied by the next frame, as when they are changed in the settings.)
    pub(in crate::view) fn apply_saved(&mut self, saved: text_settings::Saved) {
        self.apply_saved_theme(&saved.theme);
        self.settings = saved.text.clone();
        self.text.fonts_dirty = true;
        self.composer.apply_saved(&saved);
        self.censor.apply_saved(&saved);
        self.time.apply_saved(&saved);
        self.sound.apply_saved(&saved);
        self.camera.apply_saved(&saved);
        self.gfx.apply_saved(&saved);
        self.security.apply_saved(&saved);
        self.appearance.apply_saved(&saved);
        self.send_censor();
    }

    /// Switches to the theme with this name. A theme that is not on this computer (the account's settings came from elsewhere, or the file was removed) leaves the one that is shown.
    fn apply_saved_theme(&mut self, name: &str) {
        if let Some(chosen) = self.appearance.themes.iter().find(|t| t.name == name).cloned() {
            client_model::theme::store().set(chosen.clone());
            self.theme = std::sync::Arc::new(chosen);
        }
    }

    /// Every setting as it is now, in the form it is kept.
    pub(in crate::view) fn current_saved(&self) -> text_settings::Saved {
        let mut saved = text_settings::Saved { theme: self.theme.name.clone(), text: self.settings.clone(), ..text_settings::Saved::default() };
        self.composer.save_into(&mut saved);
        self.censor.save_into(&mut saved);
        self.time.save_into(&mut saved);
        self.sound.save_into(&mut saved);
        self.camera.save_into(&mut saved);
        self.gfx.save_into(&mut saved);
        self.security.save_into(&mut saved);
        self.appearance.save_into(&mut saved);
        saved
    }
}

//! Signing in, setting up and the forms the first screens use.

use super::*;

mod body;

impl ClientView {
    /// Adding another computer: the code to type there, and how it went.
    pub(super) fn pairing_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(d) = &self.security.pairing else { return };
        let (code, outcome) = (d.code.clone(), d.outcome.clone());
        ui.text("Add another computer", &text(t, 20, false));
        match &outcome {
            Some(Ok(m)) => ui.text(m, &TextStyle { color: c(t.success), font_size: 14, ..TextStyle::default() }),
            Some(Err(m)) => ui.text(m, &TextStyle { color: c(t.danger), font_size: 14, ..TextStyle::default() }),
            None => match &code {
                None => ui.text("Opening a pairing session...", &text(t, 14, true)),
                Some(code) => {
                    ui.text("On the other computer, open Cryptiom, choose \"I already have an account\", and type this code. It works once, for a few minutes.", &text(t, 13, true));
                    let st = self.inputs.fields.entry("pairing.code".into()).or_default();
                    if st.text() != *code {
                        st.set_text(code);
                    }
                    let style = TextInputStyle { idle: c(t.surface), hovered: c(t.surface), focused: c(t.surface), text_color: c(t.text), border_idle: c(t.divider), border_focused: c(t.accent), read_only: true, ..TextInputStyle::default() };
                    ui.text_field(&ElementDesc::new().id("pairing.code".into()).width(Sizing::Grow).height(Sizing::Fixed(36.0)).padding(Padding::symmetric(10, 6)), &style, st, "", true);
                    ui.text("Waiting for the other computer...", &text(t, 13, true));
                }
            },
        }
        if button(ui, t, "pairing.close", if outcome.is_some() { "Done" } else { "Hide" }, outcome.is_some()) {
            self.security.pairing = None;
        }
    }

    /// The passkey ceremony, over whatever screen is showing (it can start while unlocking).
    pub(super) fn passkey_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(d) = &self.security.passkey else { return };
        let (message, qr, need_pin, outcome) = (d.message.clone(), d.qr, d.need_pin, d.outcome.clone());
        ui.text("Passkey", &text(t, 20, false));
        match &outcome {
            Some(Ok(m)) => ui.text(m, &TextStyle { color: c(t.success), font_size: 14, ..TextStyle::default() }),
            Some(Err(m)) => ui.text(m, &TextStyle { color: c(t.danger), font_size: 14, ..TextStyle::default() }),
            None => ui.text(&message, &text(t, 14, true)),
        }
        if qr && outcome.is_none() {
            if let Some(img) = &self.security.qr_image {
                ui.image(&ElementDesc::new().id("passkey.qr".into()).width(Sizing::Fixed(300.0)).height(Sizing::Fixed(300.0)), img.texture());
            }
            ui.text("Open your phone's camera, point it at the code, and choose the passkey option that appears.", &text(t, 12, true));
        }
        if need_pin && outcome.is_none() {
            let go = self.field(ui, t, "passkey.pin", "PIN", true);
            if button(ui, t, "passkey.pin.send", "Send PIN", true) || go {
                let pin = self.value("passkey.pin");
                self.cmd(Command::PasskeyPin { pin });
                self.clear("passkey.pin");
                if let Some(d) = &mut self.security.passkey {
                    d.need_pin = false;
                    d.message = "Touch your security key.".into();
                }
            }
        }
        if button(ui, t, "passkey.close", if outcome.is_some() { "Done" } else { "Hide" }, outcome.is_some()) {
            self.security.passkey = None;
            self.security.qr_image = None;
        }
    }

    pub(super) fn field(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, placeholder: &str, secret: bool) -> bool {
        self.field_in(ui, t, id, placeholder, secret, false)
    }

    /// A text field; `bare` draws it without its own border or fill, for one that sits inside a box of its own (the message box).
    pub(super) fn field_in(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, placeholder: &str, secret: bool, bare: bool) -> bool {
        // Behind a modal nothing takes typing: a field that is not part of the modal gives up the focus before it can read keys.
        let blocked = !self.overlays.in_modal && self.modal_open();
        if blocked {
            ui.clear_focus(id);
        }
        let show = secret && self.inputs.shown_secrets.contains(id);
        let st = self.inputs.fields.entry(id.to_owned()).or_default();
        if blocked {
            st.set_focused(false);
        }
        let style = TextInputStyle { idle: c(t.raised), hovered: c(t.raised), focused: c(t.raised), text_color: c(t.text), placeholder_color: c(t.text_muted), border_idle: if bare { c(t.raised) } else { c(t.divider) }, border_focused: if bare { c(t.raised) } else { c(t.accent) }, mask_characters: secret && !show, caret_color: c(t.text), ..TextInputStyle::default() };
        // A password box has an eye on its right that shows what was typed, or hides it again.
        let eyed = secret && !bare;
        let _row = if eyed { Some(ui.element(&ElementDesc::new().id(format!("{id}.row")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).align(ChildAlignment::new(AlignX::Left, AlignY::Center)))) } else { None };
        let res = ui.text_field(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(38.0)).padding(Padding::symmetric(10, 8)), &style, st, placeholder, true);
        if eyed {
            let eye = format!("{id}.eye");
            let hot = ui.hovered(&eye);
            {
                let _button = ui.element(&ElementDesc::new().id(eye.clone()).width(Sizing::Fixed(38.0)).height(Sizing::Fixed(38.0)).background(c(if hot { t.hover } else { t.raised })).border(Border::all(c(t.divider), 1)).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
                self.icons.draw(ui, &format!("{eye}.icon"), if show { Icon::EyeOff } else { Icon::Eye }, t.text_muted, 18.0);
            }
            if ui.clicked(&eye) {
                if show {
                    self.inputs.shown_secrets.remove(id);
                } else {
                    self.inputs.shown_secrets.insert(id.to_owned());
                }
            }
        }
        res.submitted
    }

    pub(super) fn value(&self, id: &str) -> String {
        self.inputs.fields.get(id).map(|f| f.text()).unwrap_or_default()
    }

    pub(super) fn clear(&mut self, id: &str) {
        // A password box that is emptied goes back to dots.
        self.inputs.shown_secrets.remove(id);
        if let Some(f) = self.inputs.fields.get_mut(id) {
            f.set_text("");
        }
    }

    pub(super) fn status(&self, ui: &mut Ui<'_>, t: &Theme) {
        if let Some(b) = &self.busy {
            ui.text(b, &text(t, 14, true));
        }
        if let Some(e) = &self.error {
            ui.text(e, &TextStyle { color: c(t.danger), font_size: 14, ..TextStyle::default() });
        }
    }

    pub(super) fn setup(&mut self, ui: &mut Ui<'_>, t: &Theme, create: bool) {
        self.centered(ui, t, |me, ui, t| {
            ui.text("Cryptiom", &text(t, 28, false));
            ui.text(if create { "Create your account. Everything stays encrypted on this device." } else { "Welcome back." }, &text(t, 14, true));
            let mut go = false;
            me.account_choices(ui, t, create);
            if create && me.profile.joining && me.security.recovering {
                me.field(ui, t, "setup.server", "Your server's link (cryptiom://server/...)", false);
                me.field(ui, t, "setup.code", "One of your recovery codes", false);
                me.field(ui, t, "setup.handle", "Your username", false);
                me.field(ui, t, "setup.password", "Choose a new password (8 or more characters)", true);
                me.field(ui, t, "setup.password2", "Type the new password again", true);
                ui.text("This replaces your password, removes your passkeys, and signs out every computer that was on the account.", &text(t, 12, true));
                go |= me.field(ui, t, "setup.pass", "Choose a passphrase for this computer", true);
            } else if create && me.profile.joining {
                me.field(ui, t, "setup.server", "Your server's link (cryptiom://server/...)", false);
                me.field(ui, t, "setup.handle", "Your username (empty: choose it from your passkey)", false);
                me.field(ui, t, "setup.password", "Your account password", true);
                me.field(ui, t, "setup.pairing", "Pairing code (leave empty to sign in with just your password)", false);
                ui.text("Your username and password are enough, even if none of your other computers are on. A pairing code (Settings, Add another computer, on a computer that has the account) is only needed for accounts made before password sign-in existed.", &text(t, 12, true));
                {
                    use client_model::app::PasskeyChoice;
                    let label = match me.security.join_passkey {
                        PasskeyChoice::None => "My account has no passkey",
                        PasskeyChoice::Key => "My account uses a security key",
                        PasskeyChoice::Phone => "My account uses a passkey on my phone",
                    };
                    if button(ui, t, "setup.passkey", label, false) {
                        me.security.join_passkey = match me.security.join_passkey {
                            PasskeyChoice::None => PasskeyChoice::Key,
                            PasskeyChoice::Key => PasskeyChoice::Phone,
                            PasskeyChoice::Phone => PasskeyChoice::None,
                        };
                    }
                }
                go |= me.field(ui, t, "setup.pass", "Choose a passphrase for this computer", true);
                ui.text("The passphrase encrypts your keys and messages on this computer.", &text(t, 12, true));
            } else if create {
                me.field(ui, t, "setup.server", "An invite (chat.example.org/XXXXXXX-XXXXXXX-XXXXXXX), or your server's link", false);
                me.field(ui, t, "setup.handle", "Choose a username", false);
                me.field(ui, t, "setup.password", "Choose a password for your account (8 or more characters)", true);
                me.field(ui, t, "setup.password2", "Type the password again", true);
                ui.text("The password signs you in to your server. Your server only ever receives a scrambled form of it, never the password itself.", &text(t, 12, true));
                me.field(ui, t, "setup.invite", "Registration code (only if the server asks for one; a brand-new server asks for its setup code)", false);
                if !me.forms.application_questions.is_empty() {
                    ui.text("This server looks at new accounts before letting them in. Answer its questions (the server's team can read your answers):", &text(t, 12, true));
                    for (i, q) in me.forms.application_questions.clone().iter().enumerate() {
                        me.field(ui, t, &format!("setup.application.{i}"), q, false);
                    }
                }
                go |= me.field(ui, t, "setup.pass", "Choose a passphrase for this device", true);
                ui.text("The passphrase encrypts your keys and messages on this computer. If you forget it they cannot be recovered from here.", &text(t, 12, true));
                me.eula_choice(ui, t);
            } else {
                go |= me.field(ui, t, "setup.pass", "Passphrase", true);
            }
            me.status(ui, t);
            let busy = me.busy.is_some();
            if create && me.profile.joining && button(ui, t, "setup.recover", if me.security.recovering { "I do still have another computer" } else { "I lost all my computers: use a recovery code" }, false) {
                me.security.recovering = !me.security.recovering;
                me.error = None;
            }
            if create && button(ui, t, "setup.toggle", if me.profile.joining { "I want to make a new account instead" } else { "I already have an account" }, false) {
                me.profile.joining = !me.profile.joining;
                me.error = None;
            }
            if (button(ui, t, "setup.go", if create && me.profile.joining && me.security.recovering { "Recover my account" } else if create && me.profile.joining { "Add this computer" } else if create { "Create account" } else { "Unlock" }, true) || go) && !busy {
                let passphrase = me.value("setup.pass");
                if create && me.profile.joining && me.security.recovering {
                    let new_password = me.value("setup.password");
                    if new_password.chars().count() < 8 {
                        me.error = Some("Choose a password of at least 8 characters.".into());
                    } else if new_password != me.value("setup.password2") {
                        me.error = Some("The two passwords are not the same.".into());
                    } else {
                        me.error = None;
                        me.cmd(Command::RecoverAccount { home_link: me.value("setup.server"), handle: me.value("setup.handle").trim().to_owned(), recovery_code: me.value("setup.code").trim().to_owned(), new_password, passphrase });
                    }
                } else if create && me.profile.joining {
                    me.cmd(Command::JoinAccount { home_link: me.value("setup.server"), handle: me.value("setup.handle").trim().to_owned(), password: me.value("setup.password"), pairing: me.value("setup.pairing"), passphrase, passkey: me.security.join_passkey });
                } else if create {
                    let password = me.value("setup.password");
                    if !me.security.eula_ok {
                        me.error = Some("Read and accept the End User License Agreement to make an account.".into());
                    } else if password.chars().count() < 8 {
                        me.error = Some("Choose a password of at least 8 characters.".into());
                    } else if password != me.value("setup.password2") {
                        me.error = Some("The two passwords are not the same.".into());
                    } else {
                        me.error = None;
                        me.cmd(Command::CreateAccount { home_link: me.value("setup.server"), handle: me.value("setup.handle").trim().to_owned(), password, realm_invite: Some(me.value("setup.invite")), application: (0..me.forms.application_questions.len()).map(|i| me.value(&format!("setup.application.{i}")).trim().to_owned()).collect(), passphrase });
                    }
                } else {
                    me.cmd(Command::Unlock { passphrase });
                }
            }
        });
    }

    /// The agreement a new account has to accept: a button to read it, and the box that says it was accepted.
    pub(super) fn eula_choice(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        if button(ui, t, "setup.eula.read", if self.security.eula_open { "Hide the End User License Agreement" } else { "Read the End User License Agreement" }, false) {
            self.security.eula_open = !self.security.eula_open;
        }
        if self.security.eula_open {
            let style = self.markdown_style(t);
            let resources = self.markdown_resources();
            let _box = ui.element(&ElementDesc::new().id("eula.text".into()).width(Sizing::Grow).height(Sizing::Fixed(240.0)).direction(Direction::TopToBottom).padding(Padding::all(10)).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).clip(Clip::vertical()));
            for event in self.text.md_views.show(ui, "eula.md", eula::TEXT, &style, &resources) {
                if let sturdy::markdown::MarkdownEvent::CopyCode(text) | sturdy::markdown::MarkdownEvent::CopySelection(text) = event {
                    typography::copy_text(ui, &text);
                }
            }
        }
        let label = if self.security.eula_ok { "[x] I have read and accept the End User License Agreement" } else { "[ ] I have read and accept the End User License Agreement" };
        if button(ui, t, "setup.eula.accept", label, false) {
            self.security.eula_ok = !self.security.eula_ok;
        }
    }

    /// Which account this is, and the way to the others kept on this computer (or to a new one).
    pub(super) fn account_choices(&mut self, ui: &mut Ui<'_>, t: &Theme, create: bool) {
        let me_entry = self.accounts.iter().find(|a| a.id == self.current_account).cloned();
        let others: Vec<AccountEntry> = self.accounts.iter().filter(|a| a.id != self.current_account).cloned().collect();
        if !create && let Some(me) = me_entry {
            if me.named {
                ui.text(&format!("Unlocking {}", me.label), &text(t, 18, false));
            } else {
                ui.text("Unlocking your account on this computer", &text(t, 18, false));
                ui.text("Its username is shown here from the next time, once it has been unlocked.", &text(t, 12, true));
            }
        }
        if !others.is_empty() {
            ui.text(if create { "Or go back to an account on this computer:" } else { "Other accounts on this computer:" }, &text(t, 12, true));
            for a in &others {
                if button(ui, t, &format!("setup.account.{}", a.id), &account_label(a), false) && self.busy.is_none() {
                    self.cmd(Command::SwitchAccount { id: a.id.clone() });
                }
            }
        }
        if !create && button(ui, t, "setup.add_account", "Add another account", false) && self.busy.is_none() {
            self.cmd(Command::AddAccount);
        }
        if !create && let Some(me) = self.accounts.iter().find(|a| a.id == self.current_account).cloned() {
            let at = |ui: &mut Ui<'_>| button(ui, t, "setup.remove_account", "Remove this account from this computer", false);
            if at(ui) && self.busy.is_none() {
                self.overlays.confirm = Some(menu::remove_confirm(&me));
            }
        }
    }

    pub(super) fn recovery(&mut self, ui: &mut Ui<'_>, t: &Theme, codes: &[String]) {
        self.centered(ui, t, |me, ui, t| {
            if me.forms.owner_welcome {
                ui.text("You are the admin of this server", &text(t, 20, false));
                ui.text("As the first user on this identity server you have been given admin rights over it. You can make registration codes, approve or turn away new accounts, suspend accounts, and give others roles so a team can help you run it. Find it under Settings, Identity Server.", &text(t, 14, true));
            }
            ui.text("Save your recovery codes", &text(t, 24, false));
            ui.text("If you lose every device, these are the only way back into your account. Nobody, including the server operator, can reset them. Write them down and keep them somewhere safe. They will not be shown again.", &text(t, 14, true));
            for code in codes {
                ui.text(code, &text(t, 16, false));
            }
            // The save dialog is the system's own; the file is written only where the person says.
            if let Some(pending) = &me.security.codes_dialog
                && let Some(result) = pending.poll()
            {
                me.security.codes_dialog = None;
                me.security.codes_saved = Some(match result {
                    sturdy::desktop::FileDialogResult::Chosen { paths, .. } => match paths.first() {
                        Some(path) => save_private_file(path, &client_model::app::recovery_file_text(codes)).map(|()| format!("Saved to {}", path.display())),
                        None => Err("No place was chosen.".to_owned()),
                    },
                    sturdy::desktop::FileDialogResult::Cancelled => Err("Not saved: the dialog was closed.".to_owned()),
                    sturdy::desktop::FileDialogResult::Failed(why) => Err(format!("The save dialog failed: {why}")),
                });
            }
            if button(ui, t, "recovery.download", "Download recovery codes", false) && me.security.codes_dialog.is_none() {
                let start = std::env::var("HOME").map(|h| format!("{h}/cryptiom-recovery-codes.txt")).unwrap_or_else(|_| "cryptiom-recovery-codes.txt".into());
                let dialog = sturdy::desktop::FileDialog { kind: sturdy::desktop::FileDialogKind::SaveFile, title: "Save your recovery codes".into(), accept_label: "Save".into(), cancel_label: "Cancel".into(), default_location: start, filters: vec![sturdy::desktop::FileFilter { name: "Text file".into(), pattern: "txt".into() }], allow_multiple: false };
                match dialog.open() {
                    Ok(pending) => me.security.codes_dialog = Some(pending),
                    Err(e) => me.security.codes_saved = Some(Err(format!("Could not open the save dialog: {e}"))),
                }
            }
            match &me.security.codes_saved {
                Some(Ok(done)) => ui.text(done, &TextStyle { color: c(t.success), font_size: 13, ..TextStyle::default() }),
                Some(Err(why)) => ui.text(why, &TextStyle { color: c(t.danger), font_size: 13, ..TextStyle::default() }),
                None => ui.text("The file has one code per line. Anyone who has it can use your codes, so keep it somewhere private, such as a password manager or an encrypted drive.", &text(t, 12, true)),
            }
            if button(ui, t, "recovery.done", "I have saved them", true) {
                if let Some(s) = me.ready_after_recovery.take() {
                    me.adopt(s);
                }
                me.screen = Screen::Main;
            }
        });
    }
}

/// What was typed for how long a channel's messages live, in seconds: nothing (or "never", "off", "0") is for ever, otherwise a length of time as people write it, a bare number
/// being minutes, from a minute up to less than six months.
pub(super) fn parse_expiry(text: &str) -> Result<u32, String> {
    use client_model::humantime::{DurationUnit, parse_duration};
    use constants::shared::guild_state::channel::{EXPIRE_LIMIT_SECS, EXPIRE_MIN_SECS};
    let trimmed = text.trim();
    if trimmed.is_empty() || matches!(trimmed.to_lowercase().as_str(), "never" | "off" | "none" | "0" | "forever" | "for ever") {
        return Ok(0);
    }
    let secs = parse_duration(trimmed, DurationUnit::Minutes).map_err(|e| format!("That is not a length of time ({e}). Try 2 days, 90 min or 5 months."))?.as_secs();
    if secs < u64::from(EXPIRE_MIN_SECS) {
        return Err("A message has to live at least a minute.".into());
    }
    if secs >= u64::from(EXPIRE_LIMIT_SECS) {
        return Err("A message has to live less than six months.".into());
    }
    u32::try_from(secs).map_err(|_| "That is too long.".to_owned())
}

#[cfg(test)]
mod expiry_tests {
    use super::parse_expiry;

    #[test]
    fn expiry_is_written_the_way_people_say_it_from_a_minute_to_under_six_months() {
        assert_eq!(parse_expiry(""), Ok(0));
        assert_eq!(parse_expiry(" Never "), Ok(0));
        assert_eq!(parse_expiry("2 days"), Ok(172_800));
        assert_eq!(parse_expiry("90"), Ok(5_400), "a bare number is minutes");
        assert_eq!(parse_expiry("1h 30m"), Ok(5_400));
        assert_eq!(parse_expiry("1 minute"), Ok(60));
        assert_eq!(parse_expiry("5 months"), Ok(5 * 30 * 86_400));
        assert!(parse_expiry("59 seconds").is_err());
        assert!(parse_expiry("6 months").is_err(), "six months is not less than six months");
        assert!(parse_expiry("a year").is_err());
        assert!(parse_expiry("soon").is_err());
    }
}

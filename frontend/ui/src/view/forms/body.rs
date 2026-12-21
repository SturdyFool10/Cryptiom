//! The body of whichever form is open (drawn inside the modal host's panel): what it shows, and what its button does.

use super::*;

/// Which form is open, without what it holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FormKind {
    CreateGuild,
    Join,
    NewChannel,
    Discover,
    Invite,
    Safety,
    Apply,
    Thread,
    Threads,
    NewThread,
    Events,
    NewPoll,
    MoveGuild,
    MoveAccount,
    DeleteAccount,
    Reconnect,
    Expiry,
}

impl Form {
    fn kind(&self) -> FormKind {
        match self {
            Self::CreateGuild => FormKind::CreateGuild,
            Self::Join => FormKind::Join,
            Self::NewChannel(..) => FormKind::NewChannel,
            Self::Discover => FormKind::Discover,
            Self::Invite(_) => FormKind::Invite,
            Self::Safety(_) => FormKind::Safety,
            Self::Apply { .. } => FormKind::Apply,
            Self::Thread { .. } => FormKind::Thread,
            Self::Threads { .. } => FormKind::Threads,
            Self::NewThread { .. } => FormKind::NewThread,
            Self::Events(_) => FormKind::Events,
            Self::NewPoll { .. } => FormKind::NewPoll,
            Self::MoveGuild(_) => FormKind::MoveGuild,
            Self::MoveAccount => FormKind::MoveAccount,
            Self::DeleteAccount => FormKind::DeleteAccount,
            Self::Reconnect(_) => FormKind::Reconnect,
            Self::Expiry { .. } => FormKind::Expiry,
        }
    }

    /// What the form is called at the top of it.
    fn title(&self) -> &'static str {
        match self {
            Self::CreateGuild => "Create a server",
            Self::Join => "Join with an invite",
            Self::NewChannel(_, kind, parent) => channels::new_entry_title(*kind, parent.is_some()),
            Self::Discover => "Discover servers",
            Self::Invite(_) => "Invite link",
            Self::Safety(_) => "Safety number",
            Self::Apply { .. } => "Apply to join",
            Self::Thread { .. } => "Thread",
            Self::Threads { .. } => "Threads",
            Self::NewThread { .. } => "Create thread",
            Self::Events(_) => "Events",
            Self::NewPoll { .. } => "Ask a question",
            Self::MoveGuild(_) => "Move this server",
            Self::MoveAccount => "Move this account",
            Self::DeleteAccount => "Delete my account",
            Self::Reconnect(_) => "Find this server where it went",
            Self::Expiry { .. } => "Message expiry",
        }
    }

    /// The guild a form is about, for the forms that are about one.
    fn guild(&self) -> Option<String> {
        if let Self::NewChannel(g, ..) | Self::Invite(g) | Self::Safety(g) | Self::Events(g) = self { Some(g.clone()) } else { None }
    }
}

impl FormKind {
    /// The words on the button that does what the form is for.
    fn primary_label(self) -> &'static str {
        match self {
            Self::DeleteAccount => "Delete my account",
            Self::Invite | Self::Discover | Self::Safety | Self::Thread | Self::Events | Self::Threads => "Done",
            Self::Apply => "Send application",
            Self::NewPoll => "Ask",
            Self::NewThread => "Start thread",
            Self::Expiry => "Set",
            _ => "Go",
        }
    }

    /// Whether the form can be left without doing anything (the ones that only show something have no way to cancel).
    fn can_cancel(self) -> bool {
        !matches!(self, Self::Invite | Self::Discover | Self::Safety | Self::Thread | Self::Events | Self::Threads)
    }
}

impl ClientView {
    /// The body of whichever form is open.
    pub(in crate::view) fn form_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(form) = &self.form else { return };
        let (kind, title, guild) = (form.kind(), form.title(), form.guild());
        ui.text(title, &text(t, 20, false));
        let Some(go) = self.form_content(ui, t, kind, guild.as_ref()) else { return };
        self.status(ui, t);
        let close = self.form_buttons(ui, t, kind, guild, go);
        if close {
            self.form = None;
            self.error = None;
        }
    }

    /// What the form shows and asks. Says whether one of its fields was sent (Enter), or nothing when the form has nothing to show yet.
    fn form_content(&mut self, ui: &mut Ui<'_>, t: &Theme, kind: FormKind, channel_guild: Option<&String>) -> Option<bool> {
        let channel_guild = channel_guild.cloned();
        let mut go = false;
        match kind {
        FormKind::CreateGuild => {
            self.field(ui, t, "form.server", "Guild server link (cryptiom://server/...)", false);
            go |= self.field(ui, t, "form.name", "Server name", false);
        }
        FormKind::Join => go |= self.field(ui, t, "form.link", "Type or paste the invite (chat.example.org/XXXXXXX-XXXXXXX-XXXXXXX)", false),
        FormKind::Discover => {
            ui.text("No server directory is configured here.", &text(t, 15, false));
            ui.text("Servers are joined with an invite link from someone already in them. When a server you belong to publishes a public directory of communities that chose to be listed, they will appear here.", &text(t, 13, true));
        }
        FormKind::NewChannel => {
            let placeholder = match &self.form {
                Some(Form::NewChannel(_, client_model::app::LayoutKind::Category, _)) => "Category name",
                _ => "Channel name",
            };
            go |= self.field(ui, t, "form.channel", placeholder, false)
        }
        FormKind::Safety => {
            use client_model::app::SafetyState;
            let peer = channel_guild.clone().unwrap_or_default();
            let Some((p, number, state)) = self.security.safety.clone().filter(|(p, ..)| *p == peer) else {
                ui.text("Looking up the keys...", &text(t, 13, true));
                self.status(ui, t);
                if button(ui, t, "form.cancel", "Close", false) {
                    self.form = None;
                }
                return None;
            };
            let name = self.snapshot.dm(&p).map_or_else(|| short(&p), |d| if d.name.is_empty() { short(&p) } else { d.name.clone() });
            ui.text(&format!("Compare this number with {name} in person, on a call, or over any channel you trust other than this one. If it matches on both screens, nobody is sitting between you."), &text(t, 13, true));
            let groups: Vec<&str> = number.split(' ').collect();
            for row in groups.chunks(4) {
                ui.text(&row.join("   "), &TextStyle { color: c(t.text), font_size: 22, ..TextStyle::default() });
            }
            match state {
                SafetyState::Verified => ui.text("You marked this number as matching.", &TextStyle { color: c(t.success), font_size: 13, ..TextStyle::default() }),
                SafetyState::Changed => ui.text("WARNING: this is NOT the number you verified before. This may be a different account or someone in between. Do not trust this conversation until you have compared again.", &TextStyle { color: c(t.danger), font_size: 13, ..TextStyle::default() }),
                SafetyState::Unverified => ui.text("Not verified yet.", &text(t, 13, true)),
            }
            let _row = ui.element(&ElementDesc::new().id("safety.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if button(ui, t, "safety.match", "It matches", true) {
                self.cmd(Command::Safety { peer: p.clone(), verified: Some(true) });
            }
            if state != SafetyState::Unverified && button(ui, t, "safety.clear", "Forget verification", false) {
                self.cmd(Command::Safety { peer: p.clone(), verified: Some(false) });
            }
        }
        FormKind::Apply => self.apply_body(ui, t),
        FormKind::Thread => self.thread_body(ui, t),
        FormKind::Threads => self.threads_body(ui, t),
        FormKind::NewThread => self.new_thread_body(ui, t),
        FormKind::Events => {
            let guild = channel_guild.clone().unwrap_or_default();
            let Some(g) = self.snapshot.guild_arc(&guild) else { return None };
            self.events_body(ui, t, &g);
        }
        FormKind::NewPoll => self.poll_form_body(ui, t),
        FormKind::MoveGuild => {
            ui.text("Moves this server, with its channels, roles, members, messages and files, to another guild server (give its link below). Everyone in it follows by themselves, and keeps their keys and their history. Invites made before the move stop working: make new ones afterwards. Only people with the Administrator permission can do this.", &text(t, 13, true));
            go |= self.field(ui, t, "form.moveto", "The new server's link (cryptiom://server/...)", false);
        }
        FormKind::MoveAccount => {
            ui.text("Moves this account to another identity server, keeping its keys, its servers and its conversations. The people you talk to are told, and old mentions of you still find you. Your other computers sign in to the new server and pair again. You get new recovery codes; the old ones stop working.", &text(t, 13, true));
            self.field(ui, t, "form.moveacct.link", "The new identity server's link (cryptiom://server/...)", false);
            self.field(ui, t, "form.moveacct.invite", "Its invite code, if it asks for one", false);
            go |= self.field(ui, t, "form.moveacct.password", "Your password (the new server needs it)", true);
        }
        FormKind::Expiry => {
            ui.text("The server deletes each message in this channel this long after it was sent: anything from a minute to under six months, written the way you would say it (2 days, 90 min, 1h 30m, 5 months). Leave it empty for messages that stay. A pinned message is never deleted, and reporting a message starts its time over and doubles it. The server looks now and then (at most once a minute, less as the channel is quiet), so a message may last a little past its time.", &text(t, 13, true));
            go |= self.field(ui, t, "form.expiry", "How long a message lives (empty: for ever)", false);
            match parse_expiry(&self.value("form.expiry")) {
                Ok(0) => ui.text("Messages stay.", &text(t, 13, true)),
                Ok(secs) => ui.text(&format!("Messages are deleted {} after they are sent.", client_model::humantime::format_duration(std::time::Duration::from_secs(u64::from(secs)))), &text(t, 13, true)),
                Err(why) => ui.text(&why, &TextStyle { color: c(t.danger), font_size: 13, ..TextStyle::default() }),
            }
        }
        FormKind::Reconnect => {
            ui.text("Paste the address of the server the community is on now (a server link). This computer checks that it is the same community, carrying on from what it knows and saying it is the community's home, before it goes there.", &text(t, 13, true));
            go |= self.field(ui, t, "form.reconnect.link", "The server's link (cryptiom://server/...)", false);
        }
        FormKind::DeleteAccount => {
            ui.text("This ends your account for good and cannot be undone. Type your password and the word DELETE to go on.", &TextStyle { color: c(t.danger), font_size: 13, ..TextStyle::default() });
            self.field(ui, t, "form.delete.password", "Your password", true);
            go |= self.field(ui, t, "form.delete.confirm", "Type DELETE", false);
        }
        FormKind::Invite => {
            let guild = channel_guild.clone().unwrap_or_default();
            let Some(g) = self.snapshot.guild_arc(&guild) else { return None };
            self.invite_body(ui, t, &g);
        }

        }
        Some(go)
    }



    /// The buttons under a form: the one that does what the form is for (or `go`, when a field was sent), and cancel. Says whether the form is done.
    fn form_buttons(&mut self, ui: &mut Ui<'_>, t: &Theme, kind: FormKind, channel_guild: Option<String>, go: bool) -> bool {
        let mut close = false;
        let _row = ui.element(&ElementDesc::new().id("form.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
        if (button(ui, t, "form.go", kind.primary_label(), true) || go) && self.busy.is_none() {
            close = self.submit_form(kind, channel_guild);
        }
        if kind.can_cancel() && button(ui, t, "form.cancel", "Cancel", false) {
            close = true;
        }
        close
    }

    /// Does what the form is for with what was typed, or says what is missing. True when the form is done and closes.
    fn submit_form(&mut self, kind: FormKind, channel_guild: Option<String>) -> bool {
        match kind {
            FormKind::CreateGuild => self.submit_create_guild(),
            FormKind::Join => self.submit_join(),
            FormKind::MoveGuild => self.submit_move_guild(),
            FormKind::Expiry => self.submit_expiry(),
            FormKind::Reconnect => self.submit_reconnect(),
            FormKind::DeleteAccount => self.submit_delete_account(),
            FormKind::MoveAccount => self.submit_move_account(),
            FormKind::Apply => self.submit_apply(),
            FormKind::NewChannel => self.submit_new_channel(channel_guild),
            FormKind::NewThread => self.submit_new_thread(),
            FormKind::NewPoll => self.submit_new_poll(),
            _ => true,
        }
    }

    /// What the create guild form does with what was typed; true when it is done.
    fn submit_create_guild(&mut self) -> bool {
        self.cmd(Command::CreateGuild { server_link: self.value("form.server"), name: self.value("form.name") });
        self.busy = Some("Creating the server...".into());
        false
    }

    /// What the join form does with what was typed; true when it is done.
    fn submit_join(&mut self) -> bool {
        self.cmd(Command::Join { link: self.value("form.link") });
        self.busy = Some("Joining...".into());
        false
    }

    /// What the move guild form does with what was typed; true when it is done.
    fn submit_move_guild(&mut self) -> bool {
        if let Some(Form::MoveGuild(guild)) = &self.form {
            let (guild, to_link) = (guild.clone(), self.value("form.moveto"));
            if to_link.trim().is_empty() {
                self.error = Some("Paste the new server's link.".into());
            } else {
                self.cmd(Command::MoveGuild { guild, to_link });
                self.busy = Some("Moving the server...".into());
            }
        }
        false
    }

    /// What the expiry form does with what was typed; true when it is done.
    fn submit_expiry(&mut self) -> bool {
        let mut close = false;
        if let Some(Form::Expiry { guild, channel }) = &self.form {
            let (guild, channel) = (guild.clone(), channel.clone());
            match parse_expiry(&self.value("form.expiry")) {
                Ok(secs) => {
                    self.cmd(Command::SetExpiry { guild, channel, secs });
                    close = true;
                }
                Err(why) => self.error = Some(why),
            }
        }
        close
    }

    /// What the reconnect form does with what was typed; true when it is done.
    fn submit_reconnect(&mut self) -> bool {
        if let Some(Form::Reconnect(guild)) = &self.form {
            let (guild, link) = (guild.clone(), self.value("form.reconnect.link"));
            if link.trim().is_empty() {
                self.error = Some("Paste the server's link.".into());
            } else {
                self.cmd(Command::ReconnectGuild { guild, link });
                self.busy = Some("Looking for the community there...".into());
            }
        }
        false
    }

    /// What the delete account form does with what was typed; true when it is done.
    fn submit_delete_account(&mut self) -> bool {
        let (password, confirm) = (self.value("form.delete.password"), self.value("form.delete.confirm"));
        if password.is_empty() || confirm.trim() != "DELETE" {
            self.error = Some("Type your password, and the word DELETE exactly.".into());
        } else {
            self.cmd(Command::DeleteMyAccount { password });
            self.busy = Some("Ending your account...".into());
        }
        false
    }

    /// What the move account form does with what was typed; true when it is done.
    fn submit_move_account(&mut self) -> bool {
        let (to_link, password, invite) = (self.value("form.moveacct.link"), self.value("form.moveacct.password"), self.value("form.moveacct.invite"));
        if to_link.trim().is_empty() || password.is_empty() {
            self.error = Some("Paste the new server's link and type your password.".into());
        } else {
            self.cmd(Command::MoveAccount { to_link, password, invite });
            self.busy = Some("Moving your account...".into());
        }
        false
    }

    /// What the apply form does with what was typed; true when it is done.
    fn submit_apply(&mut self) -> bool {
        if let Some(Form::Apply { link, questions, .. }) = &self.form {
            let answers: Vec<String> = (0..questions.len()).map(|i| self.value(&format!("form.answer.{i}"))).collect();
            if answers.iter().any(|a| a.trim().is_empty()) {
                self.error = Some("Answer every question.".into());
            } else {
                let link = link.clone();
                self.cmd(Command::Apply { link, answers });
                self.busy = Some("Sending your application...".into());
            }
        }
        false
    }

    /// What the new channel form does with what was typed; true when it is done.
    fn submit_new_channel(&mut self, channel_guild: Option<String>) -> bool {
        if let (Some(g), Some(Form::NewChannel(_, what, parent))) = (channel_guild.clone(), &self.form) {
            let (what, parent) = (*what, parent.clone());
            let name = self.value("form.channel").trim().to_owned();
            if name.is_empty() {
                self.error = Some("Give it a name.".into());
            } else {
                self.cmd(Command::CreateChannel { guild: g, name, kind: what, parent });
                self.busy = Some("Creating...".into());
            }
        }
        false
    }

    /// What the new thread form does with what was typed; true when it is done.
    fn submit_new_thread(&mut self) -> bool {
        let mut close = false;
        if let Some(Form::NewThread { guild, channel }) = &self.form {
            let (guild, channel) = (guild.clone(), channel.clone());
            close = self.create_private_thread(guild, channel);
        }
        close
    }

    /// What the new poll form does with what was typed; true when it is done.
    fn submit_new_poll(&mut self) -> bool {
        let mut close = false;
        if let Some(Form::NewPoll { guild, channel }) = &self.form {
            let (guild, channel) = (guild.clone(), channel.clone());
            close = self.send_poll_form(guild, channel);
        }
        close
    }


}

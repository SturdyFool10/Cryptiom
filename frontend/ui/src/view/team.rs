//! The page for running the identity server this account is on: registration codes, people waiting for approval, accounts, and the
//! team's roles. Only people with a role there see it, and the server checks every action again, so hiding a button is a courtesy and
//! not the lock.

use client_model::SettingsPage;
use client_model::app::{Command, TeamCommand, TeamSnap, team_rights};

use super::typography::OptionKind;
use super::*;

/// What is being typed on the page that is not a text field of its own.
#[derive(Default)]
pub(super) struct TeamEdit {
    /// The role being changed (its id), or None for a new one.
    role: Option<String>,
    rights: u64,
    /// An account about to be deleted: asked a second time first.
    confirm_delete: bool,
    /// Something about to be done to someone in the list (account, `delete` or `owner`): asked a second time first.
    confirm: Option<(String, String)>,
    /// The code about to be made: no end date, and no limit on how many people may use it.
    code_forever: bool,
    code_unlimited: bool,
    /// How people may register, as being edited (`None` until the page has read it from the server), and how many question fields show.
    mode: Option<String>,
    questions: usize,
    /// The passkey settings as being edited: read from the server once (`passkeys_loaded`), whether they are on, and how many origin fields show.
    passkeys_loaded: bool,
    passkeys_on: bool,
    origins: usize,
}

use constants::frontend::ui::view::team::MAX_QUESTIONS;
use constants::frontend::ui::view::team::MAX_ORIGINS;

impl ClientView {
    /// Whether this account has any part in running its identity server.
    pub(super) fn has_team_page(&self) -> bool {
        self.snapshot.team.as_ref().is_some_and(|t| t.owner || t.rights != 0)
    }

    pub(super) fn open_team_page(&mut self) {
        self.act(Action::Go(Destination::Settings(SettingsPage::Team)));
        self.cmd(Command::Team(TeamCommand::Refresh));
        self.set_field("team.days", "7");
        self.set_field("team.uses", "10");
        self.profile.team_edit.mode = None;
        self.profile.team_edit.passkeys_loaded = false;
    }

    pub(super) fn team_page(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Identity Server", &text(t, 26, false));
        let Some(team) = self.snapshot.team.clone() else {
            ui.text("You have no role on this identity server.", &text(t, 14, true));
            return;
        };
        ui.text(if team.owner { "As the first user on this identity server you were given admin rights over it: you can do everything here, and nobody can act on you." } else { "You are on the team that runs this identity server. What you can do here depends on your role." }, &text(t, 14, true));
        ui.text("People here can suspend or delete accounts, approve new ones, make registration codes and set how people sign in. Nobody here can read anyone's messages, change a password, or touch an account's keys.", &text(t, 13, true));
        // Joining: who may make an account, the codes that let people in, and the people waiting.
        let joining = team.can(team_rights::CODES) || team.can(team_rights::APPROVE);
        if joining {
            self.group(ui, t, ("team.joining", "Joining"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| {
                if team.can(team_rights::CODES) {
                    this.group(ui, t, ("team.registration", "Who can join"), 2, true, |this: &mut Self, ui: &mut Ui<'_>| this.team_registration(ui, t, &team));
                    this.group(ui, t, ("team.codes", "Registration codes"), 2, true, |this: &mut Self, ui: &mut Ui<'_>| this.team_codes(ui, t, &team));
                }
                if team.can(team_rights::APPROVE) {
                    this.group(ui, t, ("team.pending", &format!("Waiting for approval ({})", team.pending.len())), 2, true, |this: &mut Self, ui: &mut Ui<'_>| this.team_pending(ui, t, &team));
                }
            });
        }
        // Signing in: what people may use besides their password.
        if team.can(team_rights::TEAM) {
            self.group(ui, t, ("team.signin", "Signing in"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| {
                this.group(ui, t, ("team.passkeys", "Passkeys"), 2, true, |this: &mut Self, ui: &mut Ui<'_>| this.team_passkeys(ui, t, &team));
            });
        }
        // People: the accounts on the server, and the team itself.
        if team.can(team_rights::ACCOUNTS) || team.can(team_rights::TEAM) {
            self.group(ui, t, ("team.people.all", "People"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| {
                if team.can(team_rights::ACCOUNTS) {
                    this.group(ui, t, ("team.accounts", "Accounts"), 2, true, |this: &mut Self, ui: &mut Ui<'_>| this.team_accounts(ui, t, &team));
                }
                if team.can(team_rights::TEAM) {
                    this.group(ui, t, ("team.people", "Team members"), 2, true, |this: &mut Self, ui: &mut Ui<'_>| this.team_people(ui, t, &team));
                }
            });
        }
        if team.can(team_rights::TEAM) {
            self.group(ui, t, ("team.roles", "Roles"), 1, true, |this: &mut Self, ui: &mut Ui<'_>| this.team_roles(ui, t, &team));
        }
        self.status(ui, t);
    }

    /// Passkeys for this server: whether people may use them, for which domain, and which origins are accepted. Changes apply at once and are kept.
    fn team_passkeys(&mut self, ui: &mut Ui<'_>, t: &Theme, team: &TeamSnap) {
        let Some(current) = team.passkeys.clone() else {
            ui.text("Loading...", &text(t, 13, true));
            return;
        };
        if !self.profile.team_edit.passkeys_loaded {
            self.profile.team_edit.passkeys_loaded = true;
            self.profile.team_edit.passkeys_on = current.enabled;
            // Off, the fields start from what this server's own address suggests, so turning them on is one click.
            let id = if current.enabled { current.rp_id.clone() } else { current.suggested_id.clone() };
            let origins = if current.enabled { current.origins.clone() } else { vec![current.suggested_origin.clone()] };
            self.set_field("team.pk.rp", &id);
            self.profile.team_edit.origins = origins.len().clamp(1, MAX_ORIGINS);
            for i in 0..MAX_ORIGINS {
                self.set_field(&format!("team.pk.o.{i}"), origins.get(i).map_or("", String::as_str));
            }
        }
        let may_change = team.can(team_rights::TEAM);
        ui.text("A passkey is a security key or a phone that people add to their account. Once an account has one, signing in needs it as well as the password. People add theirs in Settings, Computers and sign-in.", &text(t, 13, true));
        let on = self.profile.team_edit.passkeys_on;
        if self.option_row(ui, t, "team.pk.on", ("Let people use passkeys", Some("When this is off, nobody can add a passkey, and an account that already has one cannot sign in until passkeys are turned on again for the same domain.")), on, OptionKind::Checkbox) && may_change {
            self.profile.team_edit.passkeys_on = !on;
        }
        if self.profile.team_edit.passkeys_on {
            {
                let _line = ui.element(&ElementDesc::new().id("team.pk.rp.line".into()).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                ui.text("Domain (relying-party id)", &text(t, 14, false));
                self.info_icon(ui, t, "team.pk.rp", "The domain passkeys belong to, like chat.example.com: the name people reach this server by, with no https:// and no port. Changing it later makes every passkey made under the old one useless.");
            }
            self.field(ui, t, "team.pk.rp", &current.suggested_id, false);
            if !current.suggested_id.is_empty() && self.value("team.pk.rp").trim() != current.suggested_id && button(ui, t, "team.pk.rp.suggest", &format!("Use {}", current.suggested_id), false) {
                self.set_field("team.pk.rp", &current.suggested_id);
            }
            {
                let _line = ui.element(&ElementDesc::new().id("team.pk.origins.line".into()).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                ui.text("Accepted origins", &text(t, 14, false));
                self.info_icon(ui, t, "team.pk.origins", "Where a passkey may be made and used from: https:// and the domain above (or a subdomain of it), or an app's own identity such as android:apk-key-hash:... for a phone app. Up to 8.");
            }
            for i in 0..self.profile.team_edit.origins {
                self.field(ui, t, &format!("team.pk.o.{i}"), &current.suggested_origin, false);
            }
            if may_change {
                if self.profile.team_edit.origins < MAX_ORIGINS && button(ui, t, "team.pk.o.add", "Add an origin", false) {
                    self.profile.team_edit.origins += 1;
                }
                if self.profile.team_edit.origins > 1 && button(ui, t, "team.pk.o.remove", "Remove the last origin", false) {
                    self.profile.team_edit.origins -= 1;
                    self.set_field(&format!("team.pk.o.{}", self.profile.team_edit.origins), "");
                }
            }
        }
        let rp_id = if self.profile.team_edit.passkeys_on { self.value("team.pk.rp").trim().to_owned() } else { String::new() };
        let origins: Vec<String> = if self.profile.team_edit.passkeys_on { (0..self.profile.team_edit.origins).map(|i| self.value(&format!("team.pk.o.{i}")).trim().to_owned()).filter(|o| !o.is_empty()).collect() } else { Vec::new() };
        let (enabled, saved_origins): (bool, Vec<String>) = (current.enabled, current.origins.iter().map(|o| o.trim().to_owned()).collect());
        let changed = self.profile.team_edit.passkeys_on != enabled || (self.profile.team_edit.passkeys_on && (!rp_id.eq_ignore_ascii_case(&current.rp_id) || origins != saved_origins));
        // Say what a change costs before it is made.
        if enabled && !self.profile.team_edit.passkeys_on {
            ui.text("Turning passkeys off locks out every account that has one, until they are turned on again with the same domain.", &text(t, 12, true));
        } else if enabled && self.profile.team_edit.passkeys_on && !rp_id.eq_ignore_ascii_case(&current.rp_id) {
            ui.text("A different domain makes every passkey made under the old one useless.", &text(t, 12, true));
        }
        if may_change {
            let label = if !changed { "Saved" } else if !self.profile.team_edit.passkeys_on { "Turn passkeys off" } else if enabled { "Save passkey settings" } else { "Turn passkeys on" };
            if button(ui, t, "team.passkeys.save", label, changed) && changed {
                self.error = None;
                self.cmd(Command::Team(TeamCommand::SetPasskeys { enabled: self.profile.team_edit.passkeys_on, rp_id, origins }));
            }
        } else {
            ui.text("Only the people who run the team can change this.", &text(t, 12, true));
        }
    }

    fn team_codes(&mut self, ui: &mut Ui<'_>, t: &Theme, team: &TeamSnap) {
        ui.text("A code lets people register on this server when it is invite-only. Pick how long it works and how many people may use it, or leave either one open.", &text(t, 13, true));
        if self.option_row(ui, t, "team.forever", ("Never expires", None), self.profile.team_edit.code_forever, OptionKind::Checkbox) {
            self.profile.team_edit.code_forever = !self.profile.team_edit.code_forever;
        }
        if !self.profile.team_edit.code_forever {
            self.field(ui, t, "team.days", "Days it works (1 to 365)", false);
        }
        if self.option_row(ui, t, "team.unlimited", ("Any number of people may use it", None), self.profile.team_edit.code_unlimited, OptionKind::Checkbox) {
            self.profile.team_edit.code_unlimited = !self.profile.team_edit.code_unlimited;
        }
        if !self.profile.team_edit.code_unlimited {
            self.field(ui, t, "team.uses", "How many people may use it (1 to 10000)", false);
        }
        if button(ui, t, "team.make_code", "Make a code", true) {
            let days = if self.profile.team_edit.code_forever { Ok(0) } else { self.value("team.days").trim().parse::<u32>().ok().filter(|d| *d > 0).ok_or(()) };
            let uses = if self.profile.team_edit.code_unlimited { Ok(0) } else { self.value("team.uses").trim().parse::<u32>().ok().filter(|u| *u > 0).ok_or(()) };
            match (days, uses) {
                (Ok(days), Ok(uses)) => {
                    self.error = None;
                    self.cmd(Command::Team(TeamCommand::MakeCode { days, uses }));
                }
                _ => self.error = Some("Days and uses are whole numbers of at least 1.".into()),
            }
        }
        if let Some(code) = &team.code {
            ui.text("Your new code (it is shown only now; the server keeps only a scrambled copy):", &text(t, 12, true));
            ui.text(code, &text(t, 18, false));
            if button(ui, t, "team.copy_code", "Copy the code", false) {
                super::typography::copy_text(ui, code);
            }
        }
    }

    fn team_registration(&mut self, ui: &mut Ui<'_>, t: &Theme, team: &TeamSnap) {
        let Some(current) = team.registration.clone() else {
            ui.text("Loading...", &text(t, 13, true));
            return;
        };
        if self.profile.team_edit.mode.is_none() {
            self.profile.team_edit.mode = Some(current.mode.clone());
            self.profile.team_edit.questions = current.questions.len();
            for i in 0..MAX_QUESTIONS {
                self.set_field(&format!("team.q.{i}"), current.questions.get(i).map_or("", String::as_str));
            }
        }
        let mode = self.profile.team_edit.mode.clone().unwrap_or_default();
        let may_change = team.can(team_rights::TEAM);
        ui.text("Who can make an account on this identity server.", &text(t, 13, true));
        for (id, label, hint) in [
            ("invite-only", "Invite only", "People need a registration code you made."),
            ("public", "Public Identity", "Anyone can join, with no code and no approval. A little proof of work and a daily cap per network keep bots out."),
            ("approval", "Approval", "Anyone can ask to join, and someone on the team lets them in."),
        ] {
            if self.option_row(ui, t, &format!("team.mode.{id}"), (label, Some(hint)), mode == id, OptionKind::Radio) && may_change {
                self.profile.team_edit.mode = Some(id.to_owned());
            }
        }
        if mode == "approval" {
            ui.text("Application form (optional). Leave it empty and people just ask. Otherwise they answer these questions, and you read the answers next to the request. The server can read the answers.", &text(t, 13, true));
            for i in 0..self.profile.team_edit.questions {
                self.field(ui, t, &format!("team.q.{i}"), &format!("Question {}", i + 1), false);
            }
            if may_change {
                if self.profile.team_edit.questions < MAX_QUESTIONS && button(ui, t, "team.q.add", "Add a question", false) {
                    self.profile.team_edit.questions += 1;
                }
                if self.profile.team_edit.questions > 0 && button(ui, t, "team.q.remove", "Remove the last question", false) {
                    self.profile.team_edit.questions -= 1;
                    self.set_field(&format!("team.q.{}", self.profile.team_edit.questions), "");
                }
            }
        }
        let questions: Vec<String> = if mode == "approval" { (0..self.profile.team_edit.questions).map(|i| self.value(&format!("team.q.{i}")).trim().to_owned()).filter(|q| !q.is_empty()).collect() } else { current.questions.clone() };
        let changed = mode != current.mode || questions != current.questions;
        if may_change {
            if button(ui, t, "team.registration.save", if changed { "Save how people join" } else { "Saved" }, changed) && changed {
                self.error = None;
                self.cmd(Command::Team(TeamCommand::SetRegistration { mode, questions }));
            }
        } else {
            ui.text("Only the people who run the team can change this.", &text(t, 12, true));
        }
    }

    fn team_pending(&mut self, ui: &mut Ui<'_>, t: &Theme, team: &TeamSnap) {
        if team.pending.is_empty() {
            ui.text("Nobody is waiting.", &text(t, 13, true));
        }
        for p in &team.pending {
            // What they answered on the application form, if the server asks one (the questions as they are now, when this account can see them).
            let questions = team.registration.as_ref().map(|r| r.questions.as_slice()).unwrap_or_default();
            for (i, answer) in p.answers.iter().enumerate() {
                let question = questions.get(i).map_or(format!("Question {}", i + 1), Clone::clone);
                ui.text(&format!("{}: {question}", p.name), &text(t, 12, true));
                ui.text(answer, &text(t, 14, false));
            }
            let _row = ui.element(&ElementDesc::new().id(format!("team.pending.{}", p.account)).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            ui.text(&p.name, &text(t, 14, false));
            if button(ui, t, &format!("team.approve.{}", p.account), "Approve", true) {
                self.cmd(Command::Team(TeamCommand::Act { who: p.account.clone(), action: "approve".into() }));
            }
            if button(ui, t, &format!("team.reject.{}", p.account), "Turn away", false) {
                self.cmd(Command::Team(TeamCommand::Act { who: p.account.clone(), action: "reject".into() }));
            }
        }
    }

    /// Everyone registered on the server, searched and paged, with what the team may do to each; and the same by name for someone not in view.
    fn team_accounts(&mut self, ui: &mut Ui<'_>, t: &Theme, team: &TeamSnap) {
        use client_model::app::USERS_PAGE;
        ui.text("Everyone registered on this server, newest first. You can only act on people who rank below you, never the owner.", &text(t, 13, true));
        {
            let _row = ui.element(&ElementDesc::new().id("team.users.search".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            let mut go = self.field(ui, t, "team.users.q", "Search by username", false);
            go |= button(ui, t, "team.users.go", "Search", true);
            if go {
                let query = self.value("team.users.q");
                self.profile.team_edit.confirm = None;
                self.cmd(Command::Team(TeamCommand::Users { query, offset: 0 }));
            }
        }
        let (from, to) = (team.users_offset + u64::from(!team.users.is_empty()), team.users_offset + team.users.len() as u64);
        ui.text(&if team.users_total == 0 { "Nobody matches.".to_owned() } else { format!("{from} to {to} of {}", team.users_total) }, &text(t, 12, true));
        let now = now_micros();
        for u in &team.users {
            let _row = ui.element(&ElementDesc::new().id(format!("team.user.{}", u.account)).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            {
                let _name = ui.element(&ElementDesc::new().id(format!("team.user.{}.name", u.account)).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
                let mut label = if u.status == "deleted" { "(deleted account)".to_owned() } else { u.name.clone() };
                if u.is_owner {
                    label.push_str("  OWNER");
                }
                if u.is_me {
                    label.push_str("  (you)");
                }
                ui.text(&label, &text(t, 14, u.status == "deleted"));
            }
            let days = (now.saturating_sub(u.created_micros) / 86_400_000_000).max(0);
            ui.text(&format!("{}, {}", u.status, if days == 0 { "joined today".to_owned() } else { format!("joined {days} day{} ago", if days == 1 { "" } else { "s" }) }), &text(t, 12, true));
            if u.status == "deleted" || u.is_owner || u.is_me {
                continue;
            }
            let account = u.account.clone();
            let (to_do, label) = if u.status == "suspended" { ("unsuspend", "Restore") } else { ("suspend", "Suspend") };
            if u.status != "pending" && button(ui, t, &format!("team.user.{account}.{to_do}"), label, false) {
                self.profile.team_edit.confirm = None;
                self.cmd(Command::Team(TeamCommand::Act { who: account.clone(), action: to_do.into() }));
            }
            for (action, ask, sure, danger) in [("delete", "Delete", "Delete for good: yes", false), ("owner", "Make owner", "Hand the server over: yes", team.owner && u.status == "active")] {
                if action == "owner" && !danger {
                    continue;
                }
                if self.profile.team_edit.confirm.as_ref().is_some_and(|(a, w)| *a == account && w == action) {
                    if button(ui, t, &format!("team.user.{account}.{action}.sure"), sure, true) {
                        self.profile.team_edit.confirm = None;
                        self.cmd(Command::Team(if action == "delete" { TeamCommand::Act { who: account.clone(), action: "delete".into() } } else { TeamCommand::TransferOwner { who: account.clone() } }));
                    }
                } else if button(ui, t, &format!("team.user.{account}.{action}"), ask, false) {
                    self.profile.team_edit.confirm = Some((account.clone(), action.to_owned()));
                }
            }
        }
        {
            let _row = ui.element(&ElementDesc::new().id("team.users.pages".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if team.users_offset > 0 && button(ui, t, "team.users.prev", "Previous", false) {
                self.profile.team_edit.confirm = None;
                self.cmd(Command::Team(TeamCommand::Users { query: team.users_query.clone(), offset: team.users_offset.saturating_sub(USERS_PAGE) }));
            }
            if to < team.users_total && button(ui, t, "team.users.next", "Next", false) {
                self.profile.team_edit.confirm = None;
                self.cmd(Command::Team(TeamCommand::Users { query: team.users_query.clone(), offset: team.users_offset + USERS_PAGE }));
            }
        }
        ui.text("By username, for someone who is not in view:", &text(t, 12, true));
        self.field(ui, t, "team.who", "Username", false);
        let _row = ui.element(&ElementDesc::new().id("team.account.row".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
        let who = self.value("team.who").trim().to_owned();
        for (id, label, action) in [("suspend", "Suspend", "suspend"), ("restore", "Restore", "unsuspend")] {
            if button(ui, t, &format!("team.account.{id}"), label, false) && !who.is_empty() {
                self.profile.team_edit.confirm_delete = false;
                self.cmd(Command::Team(TeamCommand::Act { who: who.clone(), action: action.into() }));
            }
        }
        if self.profile.team_edit.confirm_delete {
            if button(ui, t, "team.account.delete_sure", "Delete for good: yes", true) && !who.is_empty() {
                self.profile.team_edit.confirm_delete = false;
                self.cmd(Command::Team(TeamCommand::Act { who, action: "delete".into() }));
            }
        } else if button(ui, t, "team.account.delete", "Delete", false) {
            self.profile.team_edit.confirm_delete = true;
        }
    }

    fn team_roles(&mut self, ui: &mut Ui<'_>, t: &Theme, team: &TeamSnap) {
        if team.roles.is_empty() {
            ui.text("No roles yet. Make one below and give it to people.", &text(t, 13, true));
        }
        for r in &team.roles {
            let _row = ui.element(&ElementDesc::new().id(format!("team.role.{}", r.id)).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            ui.text(&format!("{} (rank {})", r.name, r.rank), &text(t, 14, false));
            if button(ui, t, &format!("team.role.edit.{}", r.id), "Edit", false) {
                self.profile.team_edit.role = Some(r.id.clone());
                self.profile.team_edit.rights = r.rights;
                self.set_field("team.role.name", &r.name);
                self.set_field("team.role.rank", &r.rank.to_string());
            }
            if button(ui, t, &format!("team.role.remove.{}", r.id), "Remove", false) {
                self.cmd(Command::Team(TeamCommand::RemoveRole { id: r.id.clone() }));
            }
        }
        ui.text(if self.profile.team_edit.role.is_some() { "Change this role" } else { "Make a role" }, &text(t, 14, false));
        self.field(ui, t, "team.role.name", "Role name", false);
        self.field(ui, t, "team.role.rank", "Rank (higher is above; it must be below your own)", false);
        for (bit, label) in team_rights::LIST {
            let held = team.can(bit);
            let on = self.profile.team_edit.rights & bit != 0;
            if self.option_row(ui, t, &format!("team.right.{bit}"), (label, if held { None } else { Some("You do not hold this, so you cannot give it") }), on, OptionKind::Checkbox) && held {
                self.profile.team_edit.rights ^= bit;
            }
        }
        if button(ui, t, "team.role.save", if self.profile.team_edit.role.is_some() { "Save the role" } else { "Make the role" }, true) {
            match self.value("team.role.rank").trim().parse::<u32>() {
                Ok(rank) => {
                    self.error = None;
                    let id = self.profile.team_edit.role.take();
                    self.cmd(Command::Team(TeamCommand::SaveRole { id, name: self.value("team.role.name"), rights: self.profile.team_edit.rights, rank }));
                    self.profile.team_edit.rights = 0;
                    self.set_field("team.role.name", "");
                    self.set_field("team.role.rank", "");
                }
                Err(_) => self.error = Some("A rank is a whole number.".into()),
            }
        }
        if self.profile.team_edit.role.is_some() && button(ui, t, "team.role.cancel", "Cancel", false) {
            self.profile.team_edit.role = None;
            self.profile.team_edit.rights = 0;
        }
        self.status(ui, t);
    }

    fn team_people(&mut self, ui: &mut Ui<'_>, t: &Theme, team: &TeamSnap) {
        let name_of = |id: &str| team.roles.iter().find(|r| r.id == id).map_or("a role", |r| r.name.as_str()).to_owned();
        if team.members.is_empty() {
            ui.text("Nobody holds a role yet.", &text(t, 13, true));
        }
        for m in &team.members {
            let held: Vec<String> = m.roles.iter().map(|r| name_of(r)).collect();
            ui.text(&format!("{}: {}", m.name, held.join(", ")), &text(t, 14, false));
        }
        ui.text("Give someone a role, or take it away", &text(t, 14, false));
        self.field(ui, t, "team.assign.who", "Username", false);
        for r in &team.roles {
            let _row = ui.element(&ElementDesc::new().id(format!("team.assign.{}", r.id)).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            ui.text(&r.name, &text(t, 13, true));
            for (on, label) in [(true, "Give"), (false, "Take away")] {
                let who = self.value("team.assign.who").trim().to_owned();
                if button(ui, t, &format!("team.assign.{}.{on}", r.id), label, on) && !who.is_empty() {
                    self.cmd(Command::Team(TeamCommand::Assign { who, role: r.id.clone(), on }));
                }
            }
        }
    }
}

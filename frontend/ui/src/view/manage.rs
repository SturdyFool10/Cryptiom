//! The Home page when no conversation is open: the people you ignore and block, and reports (the ones you sent, and for
//! moderators the ones sent to you, with every check that was made on what they show). Also the dialog for reporting a message.

use cryptiom_client_model::app::{Command, REPORT_REASONS, ReportItemSnap, ReportSnap, date_time};

use super::*;

/// The three tabs at the top of the Home page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Tab {
    #[default]
    Ignored,
    Blocked,
    Reports,
}

/// A message being reported: which one, and what the person has chosen so far.
pub(super) struct ReportDraft {
    pub(super) guild: String,
    pub(super) channel: String,
    pub(super) message: String,
    pub(super) who: String,
    pub(super) preview: String,
    pub(super) reason: usize,
}

impl ClientView {
    /// The Home page's content when there is no conversation to show.
    pub(super) fn home_manage(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let _page = ui.element(&ElementDesc::new().id("manage".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding::all(24)).child_gap(14));
        {
            let _row = ui.element(&ElementDesc::new().id("manage.tabs".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6));
            for (tab, id, label) in [(Tab::Ignored, "manage.tab.ignored", "Ignored"), (Tab::Blocked, "manage.tab.blocked", "Blocked"), (Tab::Reports, "manage.tab.reports", "Reports")] {
                let active = self.manage_tab == tab;
                let hot = ui.hovered(id);
                {
                    let _b = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(34.0)).background(c(if active { t.accent } else if hot { t.hover } else { t.raised })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
                    ui.text(label, &TextStyle { color: c(if active { t.accent_text } else { t.text }), font_size: 14, ..TextStyle::default() });
                }
                if ui.clicked(id) {
                    self.manage_tab = tab;
                    if tab == Tab::Reports {
                        self.cmd(Command::RefreshReports);
                    }
                }
            }
        }
        let _body = ui.element(&ElementDesc::new().id("manage.body".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).child_gap(10).clip(Clip::vertical()));
        match self.manage_tab {
            Tab::Ignored => self.people_tab(ui, t, false),
            Tab::Blocked => self.people_tab(ui, t, true),
            Tab::Reports => self.reports_tab(ui, t),
        }
        if let Some(n) = self.notice.clone() {
            ui.text(&n, &text(t, 13, true));
        }
    }

    /// People you ignore (or block), each with the way to undo it.
    fn people_tab(&mut self, ui: &mut Ui<'_>, t: &Theme, blocked: bool) {
        let people = if blocked { self.snapshot.blocked_people.clone() } else { self.snapshot.ignored_people.clone() };
        if blocked {
            ui.text("People you have blocked", &text(t, 20, false));
            ui.text("Their messages are hidden from you, they cannot send you direct messages (and are told why), and your own messages are sealed so they cannot read them in shared servers.", &text(t, 13, true));
        } else {
            ui.text("People you ignore", &text(t, 20, false));
            ui.text("Their messages are hidden from you, and your own messages are sealed so they cannot read them in shared servers. They are not told. They can still send you direct messages.", &text(t, 13, true));
        }
        if people.is_empty() {
            ui.text(if blocked { "You have not blocked anyone." } else { "You are not ignoring anyone." }, &text(t, 14, true));
        }
        for (i, p) in people.iter().enumerate() {
            let shown = if p.name.is_empty() { short(&p.account) } else { p.name.clone() };
            let _row = ui.element(&ElementDesc::new().id(format!("manage.person.{i}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::symmetric(12, 8)).child_gap(12).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            self.avatar(ui, &format!("manage.person.{i}.avatar"), &p.account, &shown, None, 32.0);
            {
                let _col = ui.element(&ElementDesc::new().id(format!("manage.person.{i}.text")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom));
                ui.text(&shown, &text(t, 15, false));
                ui.text(&short(&p.account), &text(t, 11, true));
            }
            if button(ui, t, &format!("manage.undo.{i}"), if blocked { "Unblock" } else { "Unignore" }, false) {
                self.cmd(if blocked { Command::Block { account: p.account.clone(), on: false } } else { Command::Ignore { account: p.account.clone(), on: false } });
            }
        }
    }

    /// Reports to review (for moderators), and the ones you sent.
    fn reports_tab(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let moderator = self.snapshot.guilds.iter().any(|g| g.can(cryptiom_client_model::app::perm::MODERATE_REPORTS));
        if moderator {
            ui.text("Reports to review", &text(t, 20, false));
            ui.text("Each report shows the message with every check made on it by this computer, not on the reporter's word. A message nobody here could read is also shown in place in its channel, with a lock that says it was shown by a report.", &text(t, 13, true));
            let reports = self.snapshot.reports.clone();
            if reports.is_empty() {
                ui.text("No reports.", &text(t, 14, true));
            }
            for (i, r) in reports.iter().enumerate() {
                self.report_card(ui, t, i, r);
            }
        }
        ui.text("Reports you sent", &text(t, 20, false));
        ui.text("To report a message, right-click it and choose Report message. Moderators can then read that message, and see that you reported it.", &text(t, 13, true));
        let sent = self.snapshot.sent_reports.clone();
        if sent.is_empty() {
            ui.text("You have not sent any reports.", &text(t, 14, true));
        }
        for (i, r) in sent.iter().enumerate() {
            let _card = ui.element(&ElementDesc::new().id(format!("sentreport.{i}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(12)).child_gap(4).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)));
            ui.text(&format!("{} - {} in #{} of {}", r.reason, r.sender_name, r.channel_name, r.guild_name), &text(t, 14, false));
            ui.text(&date_time(r.at), &text(t, 12, true));
            ui.text(&format!("\"{}\"", r.preview), &text(t, 13, true));
            if !r.note.is_empty() {
                ui.text(&format!("Your note: {}", r.note), &text(t, 13, true));
            }
            ui.text(&format!("Message ID {}", r.message), &text(t, 11, true));
        }
    }

    /// One report in full.
    fn report_card(&mut self, ui: &mut Ui<'_>, t: &Theme, index: usize, r: &ReportSnap) {
        let _card = ui.element(&ElementDesc::new().id(format!("report.{index}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(14)).child_gap(6).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)));
        ui.text(&format!("{} - {}", r.reason, r.guild_name), &text(t, 16, false));
        ui.text(&format!("Sent {} by {}", date_time(r.at), r.reporter_name), &text(t, 12, true));
        if !r.openable {
            ui.text("This report was sealed for other moderators' devices, so this computer cannot open it. A moderator who was handling reports when it was sent can.", &text(t, 13, true));
        } else {
            let (label, color) = if r.reporter_verified { ("The reporter's signature on this report is valid.", t.success) } else { ("The reporter's signature could not be verified: this report may not be from who it says.", t.danger) };
            ui.text(label, &TextStyle { color: c(color), font_size: 12, ..TextStyle::default() });
            if let Some(n) = &r.note {
                ui.text(&format!("Their note: {n}"), &text(t, 13, false));
            }
            ui.text(&format!("Reporter ID {}", r.reporter), &text(t, 11, true));
            for (k, item) in r.reported.iter().enumerate() {
                self.report_item(ui, t, &format!("report.{index}.item.{k}"), item, "Reported message");
            }
            for (k, item) in r.context.iter().enumerate() {
                self.report_item(ui, t, &format!("report.{index}.ctx.{k}"), item, "Context");
            }
        }
        {
            let _row = ui.element(&ElementDesc::new().id(format!("report.{index}.buttons")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if button(ui, t, &format!("report.{index}.dismiss"), "Dismiss report", false) {
                self.confirm = Some(menu::ask("Dismiss this report? It is removed for every moderator. Messages it made visible go back to being unreadable for those who could not read them.".to_owned(), Command::DismissReport { guild: r.guild.clone(), report: r.id.clone() }));
            }
        }
    }

    fn report_item(&self, ui: &mut Ui<'_>, t: &Theme, id: &str, item: &ReportItemSnap, kind: &str) {
        let _box = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(10)).child_gap(3).background(c(t.surface)).corner_radius(CornerRadius::all(6.0)));
        ui.text(&format!("{kind}: {} in #{}, {}", item.sender_name, item.channel_name, date_time(item.at)), &text(t, 13, true));
        match &item.text {
            Some(body) => ui.text(body, &text(t, 15, false)),
            None => ui.text("(The key the reporter shared does not open the original message.)", &TextStyle { color: c(t.danger), font_size: 14, ..TextStyle::default() }),
        }
        let (label, color) = if item.verified { ("Chain of trust: verified", t.success) } else { ("Chain of trust: this may not be original, please verify", t.danger) };
        ui.text(label, &TextStyle { color: c(color), font_size: 13, ..TextStyle::default() });
        if let Some(statement) = &item.statement {
            ui.text(statement, &text(t, 12, true));
        }
        for (name, ok, why) in &item.checks {
            let line = match why {
                Some(w) if !*ok => format!("x  {name}: {w}"),
                _ => format!("{}  {name}", if *ok { "ok" } else { "x" }),
            };
            ui.text(&line, &TextStyle { color: c(if *ok { t.text_muted } else { t.danger }), font_size: 11, ..TextStyle::default() });
        }
        ui.text(&format!("Message ID {}   Sender ID {}", item.message, item.sender), &text(t, 11, true));
    }

    /// The report dialog's body: what will be shared, the reason, an optional note.
    pub(super) fn report_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(d) = &self.report_draft else { return };
        let (guild, channel, message, who, preview, mut reason) = (d.guild.clone(), d.channel.clone(), d.message.clone(), d.who.clone(), d.preview.clone(), d.reason);
        ui.text("Report this message", &text(t, 20, false));
        ui.text("The moderators of this server will be able to read this message, even though it was not encrypted for them, and they will see that you reported it. They can check that it is really what the sender sent. Nothing else of yours is shared.", &text(t, 13, true));
        {
            let _quote = ui.element(&ElementDesc::new().id("report.quote".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(10)).child_gap(2).background(c(t.surface)).corner_radius(CornerRadius::all(6.0)));
            ui.text(&who, &text(t, 13, true));
            ui.text(&preview, &text(t, 14, false));
        }
        ui.text("Why are you reporting it?", &text(t, 13, true));
        for (i, label) in REPORT_REASONS.iter().enumerate() {
            let id = format!("report.reason.{i}");
            let on = reason == i;
            let hot = ui.hovered(&id);
            {
                let _row = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fixed(30.0)).padding(Padding::symmetric(10, 0)).background(c(if on { t.selected } else if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).border(Border::all(c(if on { t.accent } else { t.divider }), 1)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
                ui.text(label, &text(t, 14, false));
            }
            if ui.clicked(&id) {
                reason = i;
            }
        }
        self.field(ui, t, "report.note", "Add a note for the moderators (optional)", false);
        let mut done = None;
        {
            let _buttons = ui.element(&ElementDesc::new().id("report.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if button(ui, t, "report.send", "Send report", true) {
                done = Some(true);
            }
            if button(ui, t, "report.cancel", "Cancel", false) {
                done = Some(false);
            }
        }
        match done {
            Some(true) => {
                let note = self.value("report.note");
                self.cmd(Command::ReportMessage { guild, channel, message, reason: REPORT_REASONS.get(reason).copied().unwrap_or("Something else").to_owned(), note });
                self.clear("report.note");
                self.report_draft = None;
            }
            Some(false) => {
                self.clear("report.note");
                self.report_draft = None;
            }
            None => {
                if let Some(d) = &mut self.report_draft {
                    d.reason = reason;
                }
            }
        }
    }
}

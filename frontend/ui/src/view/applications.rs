//! Applying to join a server, and reviewing applications to one: the form an applicant fills in, and the queue and questions of a server.

use cryptiom_client_model::app::{GuildSnap, perm};

use super::*;

/// Most questions the server can ask (the same limit the guild enforces).
const MAX_QUESTIONS: usize = 5;

impl ClientView {
    /// The form an applicant fills in before their application is sent.
    pub(super) fn apply_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(Form::Apply { guild, about, questions, .. }) = &self.form else { return };
        let (guild, about, questions) = (guild.clone(), about.clone(), questions.clone());
        if !about.is_empty() {
            ui.text(&about, &text(t, 13, true));
        }
        ui.text(&format!("{guild} lets people in after someone accepts them."), &text(t, 14, false));
        ui.text("Your answers are kept in the server's record, so the server and the people who review applications can read them. They are not hidden by encryption.", &text(t, 12, true));
        for (i, q) in questions.iter().enumerate() {
            ui.text(q, &text(t, 14, false));
            self.field(ui, t, &format!("form.answer.{i}"), "Your answer", false);
        }
        if questions.is_empty() {
            ui.text("There is nothing to answer. Send your application and wait to be accepted.", &text(t, 13, true));
        }
    }

    /// A server's application questions and the people waiting to be let in.
    pub(super) fn applications_body(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap) {
        if g.can(perm::MANAGE_GUILD) {
            ui.text("Questions for people who apply (up to five). Applying needs an invite that asks people to apply, made in the invite dialog.", &text(t, 13, true));
            for i in 0..MAX_QUESTIONS {
                self.field(ui, t, &format!("form.question.{i}"), &format!("Question {}", i + 1), false);
            }
            if button(ui, t, "applications.save", "Save questions", false) {
                let questions: Vec<String> = (0..MAX_QUESTIONS).map(|i| self.value(&format!("form.question.{i}")).trim().to_owned()).filter(|q| !q.is_empty()).collect();
                self.cmd(Command::SetQuestions { guild: g.id.clone(), questions });
            }
        }
        ui.text(&format!("Waiting - {}", g.applications.len()), &text(t, 15, false));
        if g.applications.is_empty() {
            ui.text("Nobody is waiting.", &text(t, 13, true));
        }
        for a in &g.applications {
            let _card = ui.element(&ElementDesc::new().id(format!("application.{}", a.account)).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(10)).child_gap(4).background(c(t.surface)).corner_radius(CornerRadius::all(8.0)));
            ui.text(&if a.name.is_empty() { short(&a.account) } else { a.name.clone() }, &text(t, 14, false));
            for (i, answer) in a.answers.iter().enumerate() {
                if let Some(q) = g.questions.get(i) {
                    ui.text(q, &text(t, 12, true));
                }
                ui.text(answer, &text(t, 13, false));
            }
            if g.can(perm::ADMIT_MEMBERS) {
                let _row = ui.element(&ElementDesc::new().id(format!("application.{}.buttons", a.account)).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
                if button(ui, t, &format!("application.accept.{}", a.account), "Accept", true) {
                    self.cmd(Command::AcceptApplication { guild: g.id.clone(), member: a.account.clone() });
                }
                if button(ui, t, &format!("application.reject.{}", a.account), "Turn down", false) {
                    self.cmd(Command::RejectApplication { guild: g.id.clone(), member: a.account.clone() });
                }
            }
        }
    }
}

//! What a server says about itself: its name, a description, up to five tags, and how much its members are pinged until they choose.

use cryptiom_client_model::app::{GuildSnap, NotifyLevel};

use super::typography::OptionKind;
use super::*;

const TRAIT_FIELDS: usize = 5;
/// The longest description the server accepts (the same limit the client enforces).
const MAX_DESCRIPTION: usize = 300;

impl ClientView {
    /// Fills the dialog's fields from the server's current profile.
    pub(super) fn load_server_profile(&mut self, g: &GuildSnap) {
        self.set_field("form.sp.name", &g.name);
        self.set_field("form.sp.description", &g.description);
        for i in 0..TRAIT_FIELDS {
            self.set_field(&format!("form.sp.trait.{i}"), g.traits.get(i).map_or("", String::as_str));
        }
        self.profile_notify = g.default_notify;
    }

    pub(super) fn server_profile_body(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap) {
        ui.text("This is what people see about the server, including those applying to join, so the server can read it. It is not end-to-end encrypted.", &text(t, 12, true));
        ui.text("Name", &text(t, 12, true));
        self.field(ui, t, "form.sp.name", "Server name", false);
        ui.text("Description", &text(t, 12, true));
        self.field(ui, t, "form.sp.description", "What is this server about? Why should people join?", false);
        let used = self.value("form.sp.description").chars().count();
        ui.text(&format!("{used}/{}", MAX_DESCRIPTION), &text(t, 11, true));
        ui.text("Traits: up to five short tags", &text(t, 12, true));
        for i in 0..TRAIT_FIELDS {
            self.field(ui, t, &format!("form.sp.trait.{i}"), &format!("Trait {}", i + 1), false);
        }
        ui.text("Default notifications", &text(t, 12, true));
        ui.text("What members get until they choose for themselves. Each member can still change it for this server.", &text(t, 12, true));
        for (level, label) in [(NotifyLevel::All, "All messages"), (NotifyLevel::Mentions, "Only @mentions")] {
            let chosen = self.profile_notify.unwrap_or(NotifyLevel::Mentions) == level;
            if self.option_row(ui, t, &format!("sp.notify.{label}"), (label, None), chosen, OptionKind::Radio) {
                self.profile_notify = Some(level);
            }
        }
        let _ = g;
    }

    pub(super) fn save_server_profile(&mut self, guild: String) -> bool {
        let name = self.value("form.sp.name");
        if name.trim().chars().count() < 2 {
            self.error = Some("A server's name is at least 2 characters.".into());
            return false;
        }
        let traits: Vec<String> = (0..TRAIT_FIELDS).map(|i| self.value(&format!("form.sp.trait.{i}"))).filter(|t| !t.trim().is_empty()).collect();
        let description = self.value("form.sp.description");
        self.cmd(Command::SaveServerProfile { guild, name, description, traits, default_notify: self.profile_notify });
        true
    }
}

//! The roles dialog: the list of roles, and an editor for one with its name, color, whether newcomers get it, and every permission.

use cryptiom_client_model::app::{GuildSnap, RoleSnap, perm};

use super::typography::OptionKind;
use super::*;

/// The role being made or changed.
pub(super) struct Editing {
    /// `None` is a role that does not exist yet.
    role: Option<String>,
    permissions: u64,
    default: bool,
}

/// `3ba55d` or `#3ba55d` as a color; empty means none.
fn parse_color(words: &str) -> Option<u32> {
    let hex = words.trim().trim_start_matches('#');
    if hex.is_empty() {
        return Some(0);
    }
    (hex.len() == 6).then(|| u32::from_str_radix(hex, 16).ok()).flatten()
}

impl ClientView {
    pub(super) fn role_manager(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap) {
        ui.text("Roles give people permissions and a name color. A person's name takes the color of their highest role that has one. Everyone starts with @everyone's permissions.", &text(t, 13, true));
        for r in &g.roles {
            self.role_row(ui, t, g, r);
        }
        if self.role_edit.is_none() && button(ui, t, "role.new", "New role", true) {
            self.role_edit = Some(Editing { role: None, permissions: perm::BASIC, default: false });
            self.set_field("form.rolename", "");
            self.set_field("form.rolecolor", "");
        }
        if self.role_edit.is_some() {
            self.role_editor(ui, t, g);
        }
    }

    fn role_row(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, r: &RoleSnap) {
        let _row = ui.element(&ElementDesc::new().id(format!("role.row.{}", r.id)).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        let holders = g.members.iter().filter(|m| m.roles.contains(&r.name)).count();
        let mut style = text(t, 14, false);
        if r.color != 0 {
            style.color = c(profile::rgb(r.color));
        }
        {
            let _name = ui.element(&ElementDesc::new().id(format!("role.name.{}", r.id)).width(Sizing::Grow).height(Sizing::Fit));
            let mut words = format!("{}  ({} {})", r.name, holders, if holders == 1 { "member" } else { "members" });
            if r.default {
                words.push_str("  - given to newcomers");
            }
            ui.text(&words, &style);
        }
        if button(ui, t, &format!("role.edit.{}", r.id), "Edit", self.role_edit.as_ref().is_some_and(|e| e.role.as_deref() == Some(&r.id))) {
            self.role_edit = Some(Editing { role: Some(r.id.clone()), permissions: r.permissions, default: r.default });
            self.set_field("form.rolename", if r.is_everyone { "" } else { &r.name });
            self.set_field("form.rolecolor", &if r.color == 0 { String::new() } else { format!("{:06x}", r.color) });
        }
        if !r.is_everyone && button(ui, t, &format!("role.del.{}", r.id), "Delete", false) {
            self.cmd(Command::DeleteRole { guild: g.id.clone(), role: r.id.clone() });
            if self.role_edit.as_ref().is_some_and(|e| e.role.as_deref() == Some(&r.id)) {
                self.role_edit = None;
            }
        }
    }

    fn role_editor(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap) {
        let Some(mut edit) = self.role_edit.take() else { return };
        let everyone = edit.role.as_deref().is_some_and(|id| g.roles.iter().any(|r| r.id == id && r.is_everyone));
        ui.text(&if edit.role.is_none() { "New role".to_owned() } else if everyone { "@everyone".to_owned() } else { "Edit role".to_owned() }, &text(t, 16, false));
        if !everyone {
            self.field(ui, t, "form.rolename", "Role name (for example Moderators)", false);
            self.field(ui, t, "form.rolecolor", "Name color as hex, like 3ba55d (empty for none)", false);
            let words = self.value("form.rolecolor");
            match parse_color(&words) {
                Some(0) => {}
                Some(v) => {
                    let _swatch = ui.element(&ElementDesc::new().id("role.swatch".into()).width(Sizing::Fixed(120.0)).height(Sizing::Fixed(22.0)).background(c(profile::rgb(v))).corner_radius(CornerRadius::all(6.0)));
                }
                None => ui.text("A color is six hex digits, like 3ba55d.", &TextStyle { color: c(t.danger), font_size: 12, ..TextStyle::default() }),
            }
            if self.option_row(ui, t, "role.default", ("Give to everyone who joins", Some("So newcomers have this role (and its color) from the start")), edit.default, OptionKind::Checkbox) {
                edit.default = !edit.default;
            }
        }
        for (title, items) in perm::GROUPS {
            // Only what you hold yourself can be given away.
            self.group(ui, t, (&format!("role.perm.group.{title}"), title), 2, title == "Text", |this: &mut Self, ui: &mut Ui<'_>| {
                for (bit, label, hint) in items {
                    let held = g.my_permissions & perm::ADMINISTRATOR != 0 || g.my_permissions & bit != 0;
                    let on = edit.permissions & bit != 0;
                    let hint = if held { *hint } else { "You do not hold this yourself, so you cannot give it" };
                    if this.option_row(ui, t, &format!("role.perm.{bit}"), (label, Some(hint)), on, OptionKind::Checkbox) && held {
                        edit.permissions ^= bit;
                    }
                }
            });
        }
        let name = self.value("form.rolename");
        let color = parse_color(&self.value("form.rolecolor"));
        let ready = everyone || (!name.trim().is_empty() && color.is_some());
        let _row = ui.element(&ElementDesc::new().id("role.save.row".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
        let mut keep = true;
        if button(ui, t, "role.save", if edit.role.is_none() { "Create role" } else { "Save role" }, ready) && ready {
            self.cmd(Command::SaveRole { guild: g.id.clone(), role: edit.role.clone(), name, color: color.unwrap_or(0), permissions: edit.permissions, default: edit.default });
            keep = false;
        }
        if button(ui, t, "role.cancel", "Close editor", false) {
            keep = false;
        }
        if keep {
            self.role_edit = Some(edit);
        }
    }

    pub(super) fn set_field(&mut self, id: &str, words: &str) {
        self.fields.entry(id.to_owned()).or_default().set_text(words);
    }
}

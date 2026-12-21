//! The rows of a server's channel list: a category, a voice channel with the people in it, a text channel.

use super::*;

/// How far a channel inside a category is indented.
const NESTED: u16 = 12;

fn indent(l: &LayoutSnap) -> u16 {
    if l.parent.is_some() { NESTED } else { 0 }
}

/// What a text channel's row says: its name, and how many messages are new and how many were for you. Pings are what a server said was for you while you were not looking; the
/// number of new messages is only what this device has fetched.
pub(super) fn text_row_label(name: &str, new: usize, pinged: u32) -> String {
    match (new > 0, pinged > 0) {
        (true, true) => format!("{name}   ({new} new, {pinged} for you)"),
        (true, false) => format!("{name}   ({new} new)"),
        (false, true) => format!("{name}   ({pinged} for you)"),
        (false, false) => name.to_owned(),
    }
}

impl ClientView {
    /// A category: its name, an arrow that folds it, and for those who may manage it a "+" that makes things in it.
    pub(super) fn category_row(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, l: &LayoutSnap, element: &str, drop_into: bool, dragging: bool) {
        let open = !self.panels.collapsed.contains(&l.id);
        let trailing = l.can_manage.then(|| (format!("cat.add.{}", l.id), Icon::Plus));
        let arrow = if open { Icon::ChevronDown } else { Icon::ChevronRight };
        let (row, extra) = tree_row(ui, t, &mut self.icons, element, Some(arrow), &l.name.to_uppercase(), false, drop_into, 0, true, trailing.as_ref().map(|(i, ic)| (i.as_str(), *ic)));
        if extra && !dragging {
            self.toggle_chan_menu(&g.id, Some(l.id.clone()), &format!("cat.add.{}", l.id));
        } else if row && !dragging {
            self.fold_category(&l.id, open);
        }
    }

    /// Folds an open category, or opens a folded one.
    fn fold_category(&mut self, id: &str, open: bool) {
        if open {
            self.panels.collapsed.insert(id.to_owned());
        } else {
            self.panels.collapsed.remove(id);
        }
    }

    /// A voice channel (a click joins it, or opens the voice screen of the call you are in) and the people in it.
    pub(super) fn voice_row(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, l: &LayoutSnap, element: &str, dragging: bool) {
        let here = self.calls.call.as_ref().is_some_and(|c| c.channel == l.id);
        let label = if here { format!("{}   connected", l.name) } else { l.name.clone() };
        let lock_id = format!("ch.{}.lock", l.id);
        let (row, extra) = tree_row(ui, t, &mut self.icons, element, Some(Icon::Volume), &label, here, false, indent(l), false, here.then_some((lock_id.as_str(), Icon::LockKey)));
        if here {
            self.call_lock_tip(ui, t, &lock_id);
        }
        if row && !extra && !dragging {
            if here {
                self.open_voice_screen(g.id.clone(), l.id.clone());
            } else {
                self.busy = Some("Connecting to voice...".into());
                self.cmd(Command::JoinCall { guild: g.id.clone(), channel: l.id.clone() });
            }
        }
        for p in g.channels.iter().find(|c| c.id == l.id).map(|c| c.participants.as_slice()).unwrap_or_default() {
            self.voice_participant_row(ui, t, g, l, p);
        }
    }

    /// The lock beside a call you are in says what protects it, while the pointer is on it.
    fn call_lock_tip(&mut self, ui: &mut Ui<'_>, t: &Theme, lock_id: &str) {
        if !ui.hovered(lock_id) {
            return;
        }
        let words = self.calls.call.as_ref().map(|c| client_model::app::call_protection(c.epoch, &c.quality)).unwrap_or_default();
        crate::view::layout::tooltip(ui, t, lock_id, "End-to-end encrypted", &words);
        // The numbers change as the call goes, so the box is redrawn while it is open.
        ui.engine().request_redraw_after(std::time::Duration::from_millis(500));
    }

    /// One person in a voice channel, and what a right click on them offers.
    fn voice_participant_row(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, l: &LayoutSnap, p: &client_model::app::ParticipantSnap) {
        let row_id = format!("part.{}.{}", l.id, p.account);
        let is_me = self.is_me(&p.account);
        // Why this person (or the call, or this computer) may not come through well, when there is a reason.
        let in_this_call = self.calls.call.as_ref().filter(|c| c.channel == l.id);
        let reasons = in_this_call.map(|c| c.quality.reasons(&p.account, is_me)).unwrap_or_default();
        let talking = in_this_call.is_some_and(|c| c.speaking.contains(&p.account));
        self.call_person(ui, t, &row_id, if l.parent.is_some() { 28 } else { 16 }, p, &reasons, talking);
        if let Some(at) = self.right_click(ui, &row_id) {
            let mut entries = self.person_entries(&p.account);
            // Everyone else in the call has a volume and an output of their own here.
            if !is_me {
                entries.push(crate::view::menu::Entry::new("Volume and output", Some(Icon::Volume), crate::view::menu::Act::VoiceAudio(p.account.clone())).after_line());
            }
            entries.extend(self.voice_entries(g, &l.id, p));
            self.open_menu(at, entries);
        }
    }

    /// A text channel: its name with how much is new or for you, and a click that opens it.
    pub(super) fn text_row(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, l: &LayoutSnap, element: &str, dragging: bool) {
        let ch = g.channels.iter().find(|c| c.id == l.id);
        let selected = self.selected.as_ref().is_some_and(|(_, c)| *c == l.id);
        let (new, pinged) = match ch {
            Some(ch) if !selected => (unread(&ch.messages, self.history.seen.get(&l.id).copied().unwrap_or(ch.messages.len())), ch.pings),
            _ => (0, 0),
        };
        let (row, _) = tree_row(ui, t, &mut self.icons, element, Some(Icon::Hash), &text_row_label(&l.name, new, pinged), selected, false, indent(l), false, None);
        if row && !dragging {
            self.act(Action::Go(Destination::Channel { server: g.id.clone(), channel: l.id.clone() }));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_channels_row_says_what_is_new_and_what_was_for_you() {
        assert_eq!(text_row_label("general", 0, 0), "general");
        assert_eq!(text_row_label("general", 3, 0), "general   (3 new)");
        assert_eq!(text_row_label("general", 0, 2), "general   (2 for you)");
        assert_eq!(text_row_label("general", 3, 2), "general   (3 new, 2 for you)");
    }
}

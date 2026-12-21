//! The permissions of a channel, voice channel or category: what it allows and denies everyone, each role and each person.
//!
//! One card, in two columns: who it is for on the left, and on the right every permission that means something in this kind of channel, each set to Deny,
//! Default (the server's roles decide) or Allow. A voice channel's text chat has the same permissions (it follows the voice channel), so a voice channel shows
//! the text ones too, and a category shows both: it is the template for the channels made in it. A category's own View channels decides whether anyone can
//! see it, and so anything in it.

use client_model::app::{GuildSnap, LayoutKind, LayoutSnap, OverwriteSnap, OverwriteWho, perm, same_overwrites};

use super::layout::root_float;
use super::*;

/// The card open on one channel: the guild and channel, the permissions as they are being edited (nothing is sent until Save), and whom the right column shows.
pub(super) struct PermCard {
    pub(super) guild: String,
    pub(super) channel: String,
    pub(super) draft: Vec<OverwriteSnap>,
    pub(super) who: OverwriteWho,
}

/// What applies in a channel of this kind: (heading, [(bit, label, what it means)]).
fn groups_for(kind: LayoutKind) -> Vec<(&'static str, Vec<(u64, &'static str, &'static str)>)> {
    let voice = kind != LayoutKind::Text;
    let mut out: Vec<(&'static str, Vec<(u64, &'static str, &'static str)>)> = Vec::new();
    for (title, items) in perm::GROUPS {
        let keep: Vec<(u64, &'static str, &'static str)> = match title {
            // Of the server-wide rights only these are about one channel.
            "General" => items.iter().copied().filter(|(bit, _, _)| [1u64 << 0, 1 << 14, 1 << 19].contains(bit)).collect(),
            "Membership" => items.iter().copied().filter(|(bit, _, _)| *bit == 1 << 10).collect(),
            "Text" => items.to_vec(),
            "Voice" if voice => items.to_vec(),
            "Stage" if voice => items.to_vec(),
            _ => Vec::new(),
        };
        if keep.is_empty() {
            continue;
        }
        let heading = if title == "Membership" { "General" } else { title };
        match out.iter_mut().find(|entry| entry.0 == heading) {
            Some((_, list)) => list.extend(keep),
            None => out.push((heading, keep)),
        }
    }
    out
}

/// The state of one permission for one party: 0 deny, 1 default, 2 allow.
fn state_of(draft: &[OverwriteSnap], who: &OverwriteWho, bit: u64) -> u8 {
    match draft.iter().find(|o| o.who == *who) {
        Some(o) if o.deny & bit != 0 => 0,
        Some(o) if o.allow & bit != 0 => 2,
        _ => 1,
    }
}

fn set_state(draft: &mut Vec<OverwriteSnap>, who: &OverwriteWho, bit: u64, state: u8) {
    let at = match draft.iter().position(|o| o.who == *who) {
        Some(i) => i,
        None => {
            draft.push(OverwriteSnap { who: who.clone(), allow: 0, deny: 0 });
            draft.len() - 1
        }
    };
    if let Some(o) = draft.get_mut(at) {
        o.allow &= !bit;
        o.deny &= !bit;
        match state {
            0 => o.deny |= bit,
            2 => o.allow |= bit,
            _ => {}
        }
    }
    draft.retain(|o| o.allow != 0 || o.deny != 0);
}

impl ClientView {
    /// Opens the card on a channel or category, with its permissions as they are now.
    pub(super) fn open_permissions(&mut self, guild: &str, channel: &str) {
        let Some(l) = self.snapshot.guild(guild).and_then(|g| g.layout.iter().find(|l| l.id == channel)) else { return };
        self.overlays.perm_card = Some(PermCard { guild: guild.to_owned(), channel: channel.to_owned(), draft: l.overwrites.clone(), who: OverwriteWho::Everyone });
    }

    pub(super) fn permission_card(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(mut card) = self.overlays.perm_card.take() else { return };
        // The channel or the server went away under it: it closes.
        let Some(g) = self.snapshot.guild_arc(&card.guild) else { return };
        let Some(l) = g.layout.iter().find(|l| l.id == card.channel).cloned() else { return };
        let viewport = ui.viewport_size();
        let (width, height) = (680.0_f32.min(viewport.x - 32.0).max(320.0), (viewport.y - 80.0).clamp(320.0, 700.0));
        let at = Vec2::new(((viewport.x - width) / 2.0).max(8.0), ((viewport.y - height) / 2.0).max(8.0));
        let mut keep = true;
        let save;
        let mut sync = false;
        {
            let mut f = root_float(at, UiLayer::Popover.z(100));
            f.capture_pointer = true;
            let _card = ui.element(&ElementDesc::new().id("permcard".into()).width(Sizing::Fixed(width)).height(Sizing::Fixed(height)).direction(Direction::TopToBottom).padding(Padding::all(16)).child_gap(10).background(c(t.raised)).corner_radius(CornerRadius::all(10.0)).border(Border::all(c(t.divider), 1)).floating(Some(f)));
            ui.text(&format!("Permissions of {}", l.name), &text(t, 18, false));
            let note = match l.kind {
                LayoutKind::Category => "The template for the channels in it: new ones start with these, and any can be synced back to them. View channels here decides who can see the category and everything in it.",
                LayoutKind::Voice => "Its text chat has the same permissions. Default leaves it to the server's roles; Deny wins over what a role gives; Allow gives it here.",
                LayoutKind::Text => "Default leaves it to the server's roles; Deny wins over what a role gives; Allow gives it here.",
            };
            ui.text(note, &text(t, 12, true));
            {
                let _body = ui.element(&ElementDesc::new().id("permcard.body".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::LeftToRight).child_gap(12));
                self.perm_parties(ui, t, &g, &mut card);
                self.perm_rows(ui, t, &g, &l, &mut card);
            }
            let _row = ui.element(&ElementDesc::new().id("permcard.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            save = button(ui, t, "permcard.save", "Save", true);
            let category = l.parent.as_ref().and_then(|p| g.layout.iter().find(|x| x.id == *p));
            if let Some(category) = category
                && !same_overwrites(&l.overwrites, &category.overwrites)
            {
                sync = button(ui, t, "permcard.sync", "Sync permissions with category", false);
            }
            if button(ui, t, "permcard.close", "Close", false) {
                keep = false;
            }
        }
        if save {
            self.cmd(Command::SetChannelPermissions { guild: card.guild.clone(), channel: card.channel.clone(), overwrites: card.draft.clone() });
            keep = false;
        } else if sync {
            self.cmd(Command::SyncChannelPermissions { guild: card.guild.clone(), channel: card.channel.clone() });
            keep = false;
        }
        if keep {
            self.overlays.perm_card = Some(card);
        }
    }

    /// The left column: everyone, each role, each person; the one whose permissions are shown is marked, and a dot says which have anything set.
    fn perm_parties(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, card: &mut PermCard) {
        let _col = ui.element(&ElementDesc::new().id("permcard.who".into()).width(Sizing::Fixed(190.0)).height(Sizing::Grow).direction(Direction::TopToBottom).child_gap(2).clip(Clip::vertical()));
        let mut parties: Vec<(OverwriteWho, String)> = vec![(OverwriteWho::Everyone, "@everyone".to_owned())];
        let roles: Vec<(OverwriteWho, String)> = g.roles.iter().filter(|r| !r.is_everyone).map(|r| (OverwriteWho::Role(r.id.clone()), r.name.clone())).collect();
        let people: Vec<(OverwriteWho, String)> = g.members.iter().map(|m| (OverwriteWho::Member(m.account.clone()), if m.name.is_empty() { short(&m.account) } else { m.name.clone() })).collect();
        let mut headings = (usize::MAX, usize::MAX);
        if !roles.is_empty() {
            headings.0 = parties.len();
            parties.extend(roles);
        }
        if !people.is_empty() {
            headings.1 = parties.len();
            parties.extend(people);
        }
        for (i, (who, name)) in parties.iter().enumerate() {
            if i == headings.0 {
                ui.text("ROLES", &text(t, 11, true));
            } else if i == headings.1 {
                ui.text("PEOPLE", &text(t, 11, true));
            }
            let id = format!("permcard.who.{i}");
            let (on, over) = (card.who == *who, ui.hovered(&id));
            let set = card.draft.iter().any(|o| o.who == *who && (o.allow != 0 || o.deny != 0));
            {
                let _row = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fixed(28.0)).padding(Padding::symmetric(8, 0)).background(c(if on { t.selected } else if over { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND).clip(Clip::horizontal()));
                ui.text(&format!("{name}{}", if set { "  *" } else { "" }), &text(t, 13, !on && !set));
            }
            if ui.clicked(&id) {
                card.who = who.clone();
            }
        }
    }

    /// The right column: each permission that applies here, as Deny / Default / Allow for the party chosen on the left.
    fn perm_rows(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, l: &LayoutSnap, card: &mut PermCard) {
        let _col = ui.element(&ElementDesc::new().id("permcard.rows".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).child_gap(2).clip(Clip::vertical()));
        for (title, items) in groups_for(l.kind) {
            ui.text(&title.to_uppercase(), &text(t, 11, true));
            for (bit, label, hint) in items {
                let id = format!("permcard.p.{bit}");
                let held = g.my_permissions & perm::ADMINISTRATOR != 0 || g.my_permissions & bit != 0;
                let now = state_of(&card.draft, &card.who, bit);
                let mut chosen = None;
                {
                    let _row = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fixed(30.0)).direction(Direction::LeftToRight).child_gap(2).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                    {
                        let _name = ui.element(&ElementDesc::new().id(format!("{id}.name")).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
                        ui.text(label, &text(t, 13, false));
                    }
                    for (n, (words, on_color)) in [("Deny", t.danger), ("Default", t.hover), ("Allow", t.success)].into_iter().enumerate() {
                        let button_id = format!("{id}.{n}");
                        let hot = ui.hovered(&button_id);
                        {
                            let _b = ui.element(&ElementDesc::new().id(button_id.clone()).width(Sizing::Fixed(54.0)).height(Sizing::Fixed(24.0)).background(c(if usize::from(now) == n { on_color } else if hot { t.hover } else { t.surface })).corner_radius(CornerRadius::all(5.0)).align(ChildAlignment::center()).cursor(HAND));
                            let on = usize::from(now) == n;
                            ui.text(words, &TextStyle { color: c(if on && n != 1 { [1.0, 1.0, 1.0, 1.0] } else { t.text }), font_size: 11, ..TextStyle::default() });
                        }
                        // What you do not hold yourself you cannot give.
                        if ui.clicked(&button_id) && (n != 2 || held) {
                            chosen = u8::try_from(n).ok();
                        }
                    }
                }
                if let Some(state) = chosen {
                    set_state(&mut card.draft, &card.who, bit, state);
                }
                if ui.hovered(&format!("{id}.name")) || ui.hovered(&id) {
                    super::layout::tooltip(ui, t, &id, label, if held { hint } else { "You do not hold this yourself, so you cannot allow it" });
                }
            }
        }
    }
}

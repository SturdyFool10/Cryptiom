//! The channel list of one server: categories with their channels, the "+" menu that makes things, and drag and drop.
//!
//! What is shown comes from the guild's signed state (`GuildSnap::layout`). Which controls appear follows what the signed
//! log lets you do (`can_manage` per entry and `can_make_channels` for the top level). That only decides what to *offer*: the
//! guild's server checks every change against the log again, so a modified app gains nothing.

use cryptiom_client_model::app::{GuildSnap, LayoutKind, LayoutSnap};
use sturdy::interaction::UiLayer;
use cryptiom_client_model::layout::{self, DropAt};

use super::layout::root_float;
use super::*;

const ROW_H: f32 = 30.0;

/// The open "Text Channel / Voice Channel / Category" menu.
pub(super) struct ChanMenu {
    guild: String,
    /// Where the new thing goes: inside this category (hex id), or at the top level.
    parent: Option<String>,
    /// The id of the "+" that opened it.
    anchor: String,
}

impl ClientView {
    pub(super) fn channel_sidebar(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap) {
        {
            // The server's name on its own line; the invite and add buttons on the next, as one container (so they keep their
            // spacing) centred under it.
            let _head = ui.element(&ElementDesc::new().id("side.head".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(6));
            {
                // The name is a button: it opens the server's menu (invite, emoji and sounds, events, roles and the rest), as in Discord.
                let hot = ui.hovered("side.name");
                let _name = ui.element(&ElementDesc::new().id("side.name".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::symmetric(6, 4)).child_gap(6).corner_radius(CornerRadius::all(6.0)).background(c(if hot { t.hover } else { Rgba::default() })).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND).clip(Clip::horizontal()));
                ui.text(&g.name, &text(t, 18, false));
                self.icons.draw(ui, "side.name.chevron", Icon::ChevronDown, t.text_muted, 16.0);
            }
            if ui.clicked("side.name") {
                let at = ui.element_bounds("side.name").map_or_else(|| ui.pointer_position(), |(pos, size)| Vec2::new(pos.x, pos.y + size.y + 4.0));
                let entries = menu::server_entries(g, !self.reply_ping_off.contains(&g.id));
                self.open_menu(at, entries);
            }
            let _line = ui.element(&ElementDesc::new().id("side.actions.line".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).align(ChildAlignment::new(AlignX::Center, AlignY::Center)));
            let _buttons = ui.element(&ElementDesc::new().id("side.actions".into()).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(4));
            if icon_button(ui, t, &mut self.icons, "side.invite", Icon::UserPlus, "Invite", false) {
                self.form = Some(Form::Invite(g.id.clone()));
            }
            if g.can_make_channels() && icon_button(ui, t, &mut self.icons, "side.add", Icon::Plus, "Add", self.chan_menu.as_ref().is_some_and(|m| m.anchor == "side.add")) {
                self.toggle_chan_menu(&g.id, None, "side.add");
            }
        }

        let entries = layout::ordered(&g.layout);
        // The engine runs the drag: a press on a row that may be moved arms it, the drop target under the pointer says where it would land.
        let drag = ui.drag();
        let dragging = drag.is_some();
        let dragged = drag.and_then(|d| entries.get(d.payload as usize)).map(|l| (*l).clone());
        let (mut hint, mut dropped): (Option<DropAt>, Option<DropAt>) = (None, None);
        let mut rows_now: Vec<(String, String)> = Vec::new();
        let shown_hint = self.last_hint.clone();
        for (index, l) in entries.iter().enumerate() {
            if let Some(parent) = &l.parent
                && self.collapsed.contains(parent)
            {
                continue;
            }
            let element = if l.kind == LayoutKind::Category { format!("cat.{}", l.id) } else { format!("ch.{}", l.id) };
            rows_now.push((l.id.clone(), element.clone()));
            let into = matches!(&shown_hint, Some(DropAt::Into(c)) if *c == l.id);
            match l.kind {
                LayoutKind::Category => {
                    let open = !self.collapsed.contains(&l.id);
                    let trailing = l.can_manage.then(|| (format!("cat.add.{}", l.id), Icon::Plus));
                    let label = l.name.to_uppercase();
                    let (row, extra) = tree_row(ui, t, &mut self.icons, &element, Some(if open { Icon::ChevronDown } else { Icon::ChevronRight }), &label, false, into, 0, true, trailing.as_ref().map(|(i, ic)| (i.as_str(), *ic)));
                    if extra && !dragging {
                        let anchor = format!("cat.add.{}", l.id);
                        self.toggle_chan_menu(&g.id, Some(l.id.clone()), &anchor);
                    } else if row && !dragging {
                        if open {
                            self.collapsed.insert(l.id.clone());
                        } else {
                            self.collapsed.remove(&l.id);
                        }
                    }
                }
                LayoutKind::Voice => {
                    let ch = g.channels.iter().find(|c| c.id == l.id);
                    let here = self.call.as_ref().is_some_and(|c| c.channel == l.id);
                    let label = if here { format!("{}   connected", l.name) } else { l.name.clone() };
                    let lock_id = format!("ch.{}.lock", l.id);
                    let (row, extra) = tree_row(ui, t, &mut self.icons, &element, Some(Icon::Volume), &label, here, false, if l.parent.is_some() { 12 } else { 0 }, false, here.then_some((lock_id.as_str(), Icon::LockKey)));
                    if here && ui.hovered(&lock_id) {
                        let epoch = self.call.as_ref().map_or(0, |c| c.epoch);
                        super::layout::tooltip(ui, t, &lock_id, "End-to-end encrypted", &cryptiom_client_model::app::call_protection(epoch));
                    }
                    if row && !extra && !here && !dragging {
                        self.busy = Some("Connecting to voice...".into());
                        self.cmd(Command::JoinCall { guild: g.id.clone(), channel: l.id.clone() });
                    }
                    for p in ch.map(|c| c.participants.as_slice()).unwrap_or_default() {
                        let talking = self.call.as_ref().is_some_and(|c| c.channel == l.id && c.speaking.contains(&p.account));
                        let mark = if p.server_deafened { " (deafened by a moderator)" } else if p.server_muted { " (muted by a moderator)" } else if p.deafened { " (deafened)" } else if p.muted { " (muted)" } else { "" };
                        let name = if p.name.is_empty() { short(&p.account) } else { p.name.clone() };
                        // What this computer does for them, when it is not the default.
                        let mine = self.audio.person(&p.account);
                        let heard = if mine.silenced { " (silenced by you)".to_owned() } else if mine.percent() != 100.0 { format!(" ({}%)", cryptiom_client_model::audio::percent_text(mine.percent())) } else { String::new() };
                        let mark = format!("{mark}{heard}{}", if p.live { " (LIVE)" } else { "" });
                        let row_id = format!("part.{}.{}", l.id, p.account);
                        // Why this person (or the call, or this computer) may not come through well, when there is a reason.
                        let is_me = self.find_member(&p.account).is_some_and(|m| m.is_me) || p.account == "me";
                        let reasons = self.call.as_ref().filter(|c| c.channel == l.id).map(|c| c.quality.reasons(&p.account, is_me)).unwrap_or_default();
                        let warn = format!("part.{}.{}.warn", l.id, p.account);
                        {
                            let _row = ui.element(&ElementDesc::new().id(row_id.clone()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(4).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                            ui.text(&format!("        {}{name}{}{mark}", if talking { "> " } else { "  " }, if p.priority { " (priority)" } else { "" }), &text(t, 13, talking));
                            if !reasons.is_empty() {
                                let _icon = ui.element(&ElementDesc::new().id(warn.clone()).width(Sizing::Fixed(18.0)).height(Sizing::Fixed(18.0)).align(ChildAlignment::center()).cursor(sturdy::ui::Cursor::Default));
                                self.icons.draw(ui, &format!("{warn}.icon"), Icon::AlertTriangle, [0.98, 0.80, 0.18, 1.0], 15.0);
                            }
                        }
                        if !reasons.is_empty() && ui.hovered(&warn) {
                            super::layout::tooltip(ui, t, &warn, "This call may not come through well", &reasons.join("\n\n"));
                        }
                        if let Some(at) = self.right_click(ui, &row_id) {
                            let mut entries = self.person_entries(&p.account);
                            // Everyone else in the call has a volume and an output of their own here.
                            if !self.find_member(&p.account).is_some_and(|m| m.is_me) && p.account != "me" {
                                entries.push(super::menu::Entry::new("Volume and output", Some(Icon::Volume), super::menu::Act::VoiceAudio(p.account.clone())).after_line());
                            }
                            entries.extend(self.voice_entries(g, &l.id, p));
                            self.open_menu(at, entries);
                        }
                    }
                }
                LayoutKind::Text => {
                    let ch = g.channels.iter().find(|c| c.id == l.id);
                    let sel = self.selected.as_ref().is_some_and(|(_, c)| *c == l.id);
                    let n = match ch {
                        Some(ch) if !sel => unread(&ch.messages, self.seen.get(&l.id).copied().unwrap_or(ch.messages.len())),
                        _ => 0,
                    };
                    // Pings are what a server said was for you while you were not looking; the number of new messages is only what this
                    // device has fetched. Both are shown for a channel you are not in.
                    let pinged = if sel { 0 } else { ch.map_or(0, |c| c.pings) };
                    let label = match (n > 0, pinged > 0) {
                        (true, true) => format!("{}   ({n} new, {pinged} for you)", l.name),
                        (true, false) => format!("{}   ({n} new)", l.name),
                        (false, true) => format!("{}   ({pinged} for you)", l.name),
                        (false, false) => l.name.clone(),
                    };
                    let (row, _) = tree_row(ui, t, &mut self.icons, &element, Some(Icon::Hash), &label, sel, false, if l.parent.is_some() { 12 } else { 0 }, false, None);
                    if row && !dragging {
                        self.act(Action::Go(Destination::Channel { server: g.id.clone(), channel: l.id.clone() }));
                    }
                }
            }
            if l.can_manage {
                ui.drag_source(&element, index as u64);
            }
            let over = ui.drop_target(&element);
            if let Some(from) = dragged.as_ref().filter(|_| over.over) {
                let upper_half = over.fraction.y < 0.5;
                let at = match (l.kind, from.kind) {
                    (LayoutKind::Category, LayoutKind::Category) => if upper_half { DropAt::Before(l.id.clone()) } else { DropAt::After(l.id.clone()) },
                    (LayoutKind::Category, _) => DropAt::Into(l.id.clone()),
                    (_, _) => if upper_half { DropAt::Before(l.id.clone()) } else { DropAt::After(l.id.clone()) },
                };
                if let Some(at) = self.allowed_drop(g, &from.id, at) {
                    if over.dropped {
                        dropped = Some(at.clone());
                    }
                    hint = Some(at);
                }
            }
        }
        for l in &entries {
            let element = if l.kind == LayoutKind::Category { format!("cat.{}", l.id) } else { format!("ch.{}", l.id) };
            if let Some(at) = self.right_click(ui, &element) {
                let count = g.channels.iter().find(|c| c.id == l.id).map_or(0, |c| c.messages.len());
                let in_call = self.call.as_ref().is_some_and(|c| c.channel == l.id);
                let collapsed = self.collapsed.contains(&l.id);
                self.open_menu(at, super::menu::channel_entries(g, l, count, collapsed, in_call));
            }
        }
        if let Some(at) = self.right_click(ui, "side.name") {
            let replies_ping = !self.reply_ping_off.contains(&g.id);
            self.open_menu(at, super::menu::server_entries(g, replies_ping));
        }
        // Below the last row is the end of the list.
        {
            let _tail = ui.element(&ElementDesc::new().id("side.tail".into()).width(Sizing::Grow).height(Sizing::Grow));
        }
        let tail = ui.drop_target("side.tail");
        if let Some(from) = dragged.as_ref().filter(|_| tail.over)
            && let Some(at) = self.allowed_drop(g, &from.id, DropAt::End)
        {
            if tail.dropped {
                dropped = Some(at.clone());
            }
            hint = Some(at);
        }
        if let (Some(at), Some(from)) = (dropped, &dragged)
            && let Some(moves) = layout::plan_move(&g.layout, &from.id, &at)
        {
            self.cmd(Command::MoveChannels { guild: g.id.clone(), moves });
        }
        self.last_hint = hint.clone();
        if let (Some(d), Some(from)) = (ui.drag().filter(|d| !d.dropped), &dragged) {
            self.drop_markers(ui, t, hint.as_ref(), (from, d.position), &rows_now);
        }
        self.chan_menu_popup(ui, t);
    }

    fn toggle_chan_menu(&mut self, guild: &str, parent: Option<String>, anchor: &str) {
        let same = self.chan_menu.as_ref().is_some_and(|m| m.anchor == anchor);
        self.chan_menu = if same { None } else { Some(ChanMenu { guild: guild.to_owned(), parent, anchor: anchor.to_owned() }) };
    }

    /// "Text Channel", "Voice Channel" and, at the top level only, "Category", under the "+" that was clicked.
    fn chan_menu_popup(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(menu) = &self.chan_menu else { return };
        let (guild, parent, anchor) = (menu.guild.clone(), menu.parent.clone(), menu.anchor.clone());
        if ui.clicked_outside("chmenu") && !ui.hovered(&anchor) {
            tracing::info!("the channel menu was closed by a press outside it");
            self.chan_menu = None;
            return;
        }
        let mut floating = Floating::new(FloatTarget::Element(anchor.clone()));
        floating.element_attach_point = AttachPoint::RightTop;
        floating.parent_attach_point = AttachPoint::RightBottom;
        floating.offset = Vec2::new(0.0, 4.0);
        floating.z_index = UiLayer::Popover.z(200);
        let mut chosen = None;
        {
            let _card = ui.element(&ElementDesc::new().id("chmenu".into()).width(Sizing::Fixed(210.0)).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(6)).child_gap(2).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).border(Border::all(c(t.divider), 1)).floating(Some(floating)));
            let mut choices = vec![(LayoutKind::Text, Icon::Hash, "Text Channel"), (LayoutKind::Voice, Icon::Volume, "Voice Channel")];
            if parent.is_none() {
                choices.push((LayoutKind::Category, Icon::Folder, "Category"));
            }
            for (kind, icon, label) in choices {
                let id = format!("chmenu.{label}");
                let (clicked, _) = tree_row(ui, t, &mut self.icons, &id, Some(icon), label, false, false, 0, false, None);
                if clicked {
                    chosen = Some(kind);
                }
            }
        }
        if let Some(kind) = chosen {
            self.chan_menu = None;
            self.form = Some(Form::NewChannel(guild, kind, parent));
        }
    }

    // ---- drag and drop (the engine tracks the drag; this decides what a drop means and draws it) ----

    /// Whether this drop does anything and is one you are allowed to make (the server re-checks, but there is no point offering it).
    fn allowed_drop(&self, g: &GuildSnap, dragged: &str, at: DropAt) -> Option<DropAt> {
        let plan = layout::plan_move(&g.layout, dragged, &at)?;
        let (_, parent, _) = plan.iter().find(|(id, _, _)| id == dragged)?;
        let may = match parent {
            Some(p) => g.layout.iter().find(|l| l.id == *p).is_some_and(|l| l.can_manage),
            None => g.can_make_channels(),
        };
        may.then_some(at)
    }

    /// The insertion line or highlighted category, and the name following the pointer.
    fn drop_markers(&mut self, ui: &mut Ui<'_>, t: &Theme, hint: Option<&DropAt>, (drag, pointer): (&LayoutSnap, Vec2), rows: &[(String, String)]) {
        let row_element = |id: &str| rows.iter().find(|(r, _)| r == id).map(|(_, e)| e.clone());
        let bar = |ui: &mut Ui<'_>, x: f32, y: f32, w: f32| {
            let floating = Floating { offset: Vec2::new(x, y), capture_pointer: false, ..root_float(Vec2::ZERO, UiLayer::Drag.z(0)) };
            let _b = ui.element(&ElementDesc::new().id("drop.bar".into()).width(Sizing::Fixed(w)).height(Sizing::Fixed(3.0)).background(c(t.accent)).corner_radius(CornerRadius::all(2.0)).floating(Some(floating)));
        };
        match hint {
            Some(DropAt::Before(id) | DropAt::After(id)) => {
                if let Some((p, s)) = row_element(id).and_then(|e| ui.element_bounds(&e)) {
                    let y = if matches!(hint, Some(DropAt::Before(_))) { p.y - 1.0 } else { p.y + s.y - 1.0 };
                    bar(ui, p.x, y, s.x);
                }
            }
            Some(DropAt::End) => {
                if let Some((p, s)) = rows.last().and_then(|(_, e)| ui.element_bounds(e)) {
                    bar(ui, p.x, p.y + s.y + 1.0, s.x);
                }
            }
            _ => {}
        }
        let floating = Floating { offset: pointer + Vec2::new(14.0, 10.0), capture_pointer: false, ..root_float(Vec2::ZERO, UiLayer::Drag.z(1)) };
        let _ghost = ui.element(&ElementDesc::new().id("drag.ghost".into()).width(Sizing::Fit).height(Sizing::Fixed(28.0)).padding(Padding::symmetric(10, 0)).background(c(t.raised)).corner_radius(CornerRadius::all(6.0)).border(Border::all(c(t.accent), 1)).align(ChildAlignment::center()).floating(Some(floating)));
        let label = match drag.kind {
            LayoutKind::Category => drag.name.to_uppercase(),
            LayoutKind::Voice | LayoutKind::Text => drag.name.clone(),
        };
        ui.text(&label, &text(t, 13, false));
    }
}


/// One row of the list: an icon, a label, and optionally a small icon button at the right. Returns whether the row was clicked
/// and whether the small button was.
#[allow(clippy::too_many_arguments)] // one call site per kind of row; a struct would only move the arguments
fn tree_row(ui: &mut Ui<'_>, t: &Theme, icons: &mut Icons, id: &str, icon: Option<Icon>, label: &str, selected: bool, highlighted: bool, indent: u16, muted: bool, trailing: Option<(&str, Icon)>) -> (bool, bool) {
    let hot = ui.hovered(id);
    let bg = if highlighted { t.accent } else if selected { t.selected } else if hot { t.hover } else { Rgba::default() };
    let fg = if highlighted { t.accent_text } else if muted && !hot { t.text_muted } else { t.text };
    let mut extra = false;
    {
        let _r = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(ROW_H)).padding(Padding { left: 8 + indent, right: 4, top: 0, bottom: 0 }).child_gap(6).direction(Direction::LeftToRight).background(c(bg)).corner_radius(CornerRadius::all(4.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
        if let Some(icon) = icon {
            icons.draw(ui, &format!("{id}.icon"), icon, fg, 16.0);
        }
        {
            let _label = ui.element(&ElementDesc::new().id(format!("{id}.label")).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
            ui.text(label, &TextStyle { color: c(fg), font_size: if muted { 12 } else { 15 }, ..TextStyle::default() });
        }
        if let Some((button_id, button_icon)) = trailing {
            let hot_button = ui.hovered(button_id);
            {
                let _b = ui.element(&ElementDesc::new().id(button_id.to_owned()).width(Sizing::Fixed(22.0)).height(Sizing::Fixed(22.0)).background(c(if hot_button { t.raised } else { Rgba::default() })).corner_radius(CornerRadius::all(4.0)).align(ChildAlignment::center()).cursor(HAND));
                icons.draw(ui, &format!("{button_id}.icon"), button_icon, t.text, 14.0);
            }
            extra = ui.clicked(button_id);
        }
    }
    (ui.clicked(id) && !extra, extra)
}

/// Used by tests and by the form: what the form for a new entry is called.
pub(super) fn new_entry_title(kind: LayoutKind, parent: bool) -> &'static str {
    match (kind, parent) {
        (LayoutKind::Text, true) => "New text channel in this category",
        (LayoutKind::Voice, true) => "New voice channel in this category",
        (LayoutKind::Text, false) => "New text channel",
        (LayoutKind::Voice, false) => "New voice channel",
        (LayoutKind::Category, _) => "New category",
    }
}


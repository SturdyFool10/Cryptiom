//! The channel list of one server: categories with their channels, the "+" menu that makes things, and drag and drop.
//!
//! What is shown comes from the guild's signed state (`GuildSnap::layout`). Which controls appear follows what the signed
//! log lets you do (`can_manage` per entry and `can_make_channels` for the top level). That only decides what to *offer*: the
//! guild's server checks every change against the log again, so a modified app gains nothing.

use client_model::app::{GuildSnap, LayoutKind, LayoutSnap};
use sturdy::interaction::UiLayer;
use client_model::layout::{self, DropAt};

use super::layout::root_float;
use super::*;

mod dragging;
mod header;
mod rows;

use self::dragging::ChannelDrag;

use constants::frontend::ui::view::channels::ROW_H;

/// The element of a row of the list: categories and channels have their own kinds of names.
fn row_element(l: &LayoutSnap) -> String {
    if l.kind == LayoutKind::Category { format!("cat.{}", l.id) } else { format!("ch.{}", l.id) }
}

/// The open "Text Channel / Voice Channel / Category" menu.
pub(super) struct ChanMenu {
    guild: String,
    /// Where the new thing goes: inside this category (hex id), or at the top level.
    parent: Option<String>,
    /// The id of the "+" that opened it.
    anchor: String,
}

impl ClientView {
    /// The channel list of a server: its head, the groups every server has (moderation, information), then the channels with drag and drop.
    pub(super) fn channel_sidebar(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap) {
        self.server_header(ui, t, g);
        // What moderators need, always at the top, above the channels.
        self.moderation_group(ui, t, g);
        // The counts of what is in the server, for everyone, under it.
        self.information_group(ui, t, g);
        // The channels are a group of their own, headed like the two above, so it is clear where they start.
        ui.text("CHANNELS", &text(t, 12, true));
        let mut drag = self.channel_rows(ui, t, g);
        self.channel_context_menus(ui, g);
        self.tail_drop(ui, g, &mut drag);
        self.finish_drag(ui, t, g, drag);
        self.chan_menu_popup(ui, t);
    }

    /// The rows of the list, in order, skipping the ones in a folded category; each takes part in the drag that is running.
    fn channel_rows(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap) -> ChannelDrag {
        let entries = layout::ordered(&g.layout);
        let mut drag = ChannelDrag::begin(ui, &entries, self.panels.last_hint.clone());
        for (index, l) in entries.iter().enumerate() {
            if l.parent.as_ref().is_some_and(|parent| self.panels.collapsed.contains(parent)) {
                continue;
            }
            let element = row_element(l);
            drag.rows.push((l.id.clone(), element.clone()));
            match l.kind {
                LayoutKind::Category => self.category_row(ui, t, g, l, &element, drag.drops_into(&l.id), drag.active),
                LayoutKind::Voice => self.voice_row(ui, t, g, l, &element, drag.active),
                LayoutKind::Text => self.text_row(ui, t, g, l, &element, drag.active),
            }
            self.row_drag_and_drop(ui, g, &mut drag, l, &element, index);
        }
        drag
    }

    /// What a right click on a row, or on the server's name, offers.
    fn channel_context_menus(&mut self, ui: &mut Ui<'_>, g: &GuildSnap) {
        for l in layout::ordered(&g.layout) {
            let Some(at) = self.right_click(ui, &row_element(l)) else { continue };
            let count = g.channels.iter().find(|c| c.id == l.id).map_or(0, |c| c.messages.len());
            let in_call = self.calls.call.as_ref().is_some_and(|c| c.channel == l.id);
            let collapsed = self.panels.collapsed.contains(&l.id);
            self.open_menu(at, super::menu::channel_entries(g, l, count, collapsed, in_call));
        }
        if let Some(at) = self.right_click(ui, "side.name") {
            let replies_ping = !self.composer.reply_ping_off.contains(&g.id);
            self.open_menu(at, super::menu::server_entries(g, replies_ping));
        }
    }

    fn toggle_chan_menu(&mut self, guild: &str, parent: Option<String>, anchor: &str) {
        let same = self.panels.chan_menu.as_ref().is_some_and(|m| m.anchor == anchor);
        self.panels.chan_menu = if same { None } else { Some(ChanMenu { guild: guild.to_owned(), parent, anchor: anchor.to_owned() }) };
    }

    /// "Text Channel", "Voice Channel" and, at the top level only, "Category", under the "+" that was clicked.
    fn chan_menu_popup(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(menu) = &self.panels.chan_menu else { return };
        let (guild, parent, anchor) = (menu.guild.clone(), menu.parent.clone(), menu.anchor.clone());
        if ui.clicked_outside("chmenu") && !ui.hovered(&anchor) {
            tracing::info!("the channel menu was closed by a press outside it");
            self.panels.chan_menu = None;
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
            self.panels.chan_menu = None;
            self.form = Some(Form::NewChannel(guild, kind, parent));
        }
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


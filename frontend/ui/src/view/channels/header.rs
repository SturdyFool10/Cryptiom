//! The head of a server's channel list: its name (a button that opens the server's menu) and the invite and add buttons.

use super::*;

impl ClientView {
    /// The server's name on its own line; the invite and add buttons on the next, as one container (so they keep their spacing) centred under it.
    pub(super) fn server_header(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap) {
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
                let entries = menu::server_entries(g, !self.composer.reply_ping_off.contains(&g.id));
                self.open_menu(at, entries);
            }
            let _line = ui.element(&ElementDesc::new().id("side.actions.line".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).align(ChildAlignment::new(AlignX::Center, AlignY::Center)));
            let _buttons = ui.element(&ElementDesc::new().id("side.actions".into()).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(4));
            if icon_button(ui, t, &mut self.icons, "side.invite", Icon::UserPlus, "Invite", false) {
                self.form = Some(Form::Invite(g.id.clone()));
            }
            if g.can_make_channels() && icon_button(ui, t, &mut self.icons, "side.add", Icon::Plus, "Add", self.panels.chan_menu.as_ref().is_some_and(|m| m.anchor == "side.add")) {
                self.toggle_chan_menu(&g.id, None, "side.add");
            }
        }
    }
}

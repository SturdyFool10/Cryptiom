//! Finding your way: the rail of servers, the sidebar of channels, the content area and the member list.

use super::*;

impl ClientView {
    /// Pinned top (search, DMs), scrolling servers, pinned bottom (add/discover, inbox, account).
    pub(super) fn rail(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let ids: Vec<String> = self.dir.servers.iter().map(|s| s.id.clone()).collect();
        let layout = rail_layout(&ids);
        let _rail = ui.element(&ElementDesc::new().id("rail".into()).width(Sizing::Fixed(RAIL_W)).height(Sizing::Grow).direction(Direction::TopToBottom).background(c(t.rail)).padding(Padding::symmetric(12, 12)).child_gap(8).align(ChildAlignment::new(AlignX::Center, AlignY::Top)));
        for item in &layout.top {
            match item {
                RailItem::Search => {
                    let open = self.shell.search.is_some();
                    if rail_button(ui, t, &mut self.icons, "rail.search", "Find", Some(Icon::Search), open, false) {
                        self.act(if open { Action::CloseSearch } else { Action::OpenSearch });
                    }
                }
                RailItem::DirectMessages => {
                    let sel = matches!(self.shell.here, Destination::DirectMessages | Destination::Conversation(_));
                    if rail_button(ui, t, &mut self.icons, "rail.dms", "DMs", Some(Icon::Home), sel, false) {
                        self.act(Action::Go(Destination::DirectMessages));
                    }
                }
                _ => {}
            }
        }
        // The only scrolling part. It grows to fill the space between the pinned groups and clips its overflow.
        {
            let _scroll = ui.element(&ElementDesc::new().id("rail.servers".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).child_gap(8).clip(Clip::vertical()).align(ChildAlignment::new(AlignX::Center, AlignY::Top)));
            for item in &layout.scroll {
                if let RailItem::Server(id) = item {
                    let name = self.dir.servers.iter().find(|s| &s.id == id).map_or("?", |s| s.name.as_str()).to_owned();
                    let sel = matches!(&self.shell.here, Destination::Server(s) | Destination::Channel { server: s, .. } if s == id);
                    let new_here: usize = self.snapshot.guild(id).map_or(0, |g| g.channels.iter().map(|c| if sel && self.selected.as_ref().is_some_and(|(_, s)| s == &c.id) { 0 } else { unread(&c.messages, self.seen.get(&c.id).copied().unwrap_or(c.messages.len())) }).sum());
                    let pinged = self.snapshot.guild(id).map_or(0, |g| g.pings);
                    let label = if new_here > 0 { format!("{}*", initials(&name)) } else { initials(&name) };
                    if rail_button(ui, t, &mut self.icons, &format!("rail.server.{id}"), &label, None, sel, false) {
                        self.act(Action::Go(Destination::Server(id.clone())));
                    }
                    // Pings you have not seen: a red number at the top right. Anyone in a voice channel: a speaker in an orb at the bottom right, green when you are in one there.
                    let anyone_talking = self.snapshot.guild(id).is_some_and(|g| g.channels.iter().any(|c| !c.participants.is_empty()));
                    let me_talking = self.call.as_ref().is_some_and(|k| k.guild == *id);
                    self.rail_badges(ui, t, &format!("rail.server.{id}"), pinged, anyone_talking, me_talking);
                    if let Some(at) = self.right_click(ui, &format!("rail.server.{id}"))
                        && let Some(g) = self.snapshot.guild(id).cloned()
                    {
                        let replies_ping = !self.reply_ping_off.contains(&g.id);
                        self.open_menu(at, menu::server_entries(&g, replies_ping));
                    }
                }
            }
        }
        for item in &layout.bottom {
            match item {
                RailItem::AddOrDiscover => {
                    if rail_button(ui, t, &mut self.icons, "rail.add", "+", Some(Icon::Plus), self.shell.add_menu_open, true) {
                        self.act(Action::ToggleAddMenu);
                    }
                    if self.shell.add_menu_open {
                        self.add_menu(ui, t);
                    }
                }
                RailItem::Inbox => {
                    if rail_button(ui, t, &mut self.icons, "rail.inbox", "Inbox", Some(if self.snapshot.dms.iter().any(|d| !d.accepted) { Icon::BellRinging } else { Icon::Bell }), self.shell.here == Destination::Inbox, false) {
                        self.act(Action::Go(Destination::Inbox));
                    }
                }
                RailItem::Account => {
                    // Profile and settings: one button, opens settings (profile is its first page).
                    if self.account_button(ui, t) {
                        self.profile_guild = None;
                        self.card_loaded = false;
                        self.act(Action::Go(Destination::Profile));
                    }
                }
                _ => {}
            }
        }
    }

    /// The single add/discover drop-down: create, join with an invite, or discover.
    /// The badges on a server's button in the rail: how many pings are unseen (a red number, top right; 99 and over is `99+`), and a speaker in a round orb at the bottom right when
    /// anyone is in a voice channel of the server, whose background is the theme's good color when you are the one in it.
    fn rail_badges(&mut self, ui: &mut Ui<'_>, t: &Theme, target: &str, pings: u32, anyone_talking: bool, me_talking: bool) {
        let corner = |attach: AttachPoint, offset: Vec2, z: u16| {
            let mut badge = Floating::new(FloatTarget::Element(target.to_owned()));
            badge.element_attach_point = attach;
            badge.parent_attach_point = attach;
            badge.offset = offset;
            badge.z_index = UiLayer::Popover.z(z);
            badge.capture_pointer = false;
            badge
        };
        if pings > 0 {
            let words = if pings > 99 { "99+".to_owned() } else { pings.to_string() };
            let wide = if words.len() > 2 { 26.0 } else if words.len() > 1 { 22.0 } else { 18.0 };
            let _badge = ui.element(&ElementDesc::new().id(format!("{target}.pings")).width(Sizing::Fixed(wide)).height(Sizing::Fixed(18.0)).background(c(t.danger)).border(Border::all(c(t.rail), 2)).corner_radius(CornerRadius::all(9.0)).align(ChildAlignment::center()).floating(Some(corner(AttachPoint::RightTop, Vec2::new(4.0, -4.0), 5))));
            ui.text(&words, &TextStyle { color: c([1.0, 1.0, 1.0, 1.0]), font_size: 11, ..TextStyle::default() });
        }
        if anyone_talking {
            let _orb = ui.element(&ElementDesc::new().id(format!("{target}.voice")).width(Sizing::Fixed(18.0)).height(Sizing::Fixed(18.0)).background(c(if me_talking { t.success } else { t.raised })).border(Border::all(c(t.rail), 2)).corner_radius(CornerRadius::all(9.0)).align(ChildAlignment::center()).floating(Some(corner(AttachPoint::RightBottom, Vec2::new(4.0, 4.0), 5))));
            self.icons.draw(ui, &format!("{target}.voice.icon"), Icon::Volume, if me_talking { t.accent_text } else { t.text }, 11.0);
        }
    }

    pub(super) fn add_menu(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let mut floating = Floating::new(FloatTarget::Element("rail.add".into()));
        floating.element_attach_point = AttachPoint::LeftBottom;
        floating.parent_attach_point = AttachPoint::RightBottom;
        floating.offset = Vec2::new(8.0, 0.0);
        floating.z_index = UiLayer::Dropdown.z(0);
        let _menu = ui.element(
            &ElementDesc::new()
                .id("add.menu".into())
                .width(Sizing::Fixed(220.0))
                .height(Sizing::Fit)
                .direction(Direction::TopToBottom)
                .padding(Padding::all(6))
                .child_gap(2)
                .background(c(t.raised))
                .corner_radius(CornerRadius::all(8.0))
                .border(Border::all(c(t.divider), 1))
                .floating(Some(floating)),
        );
        let mut picked = None;
        for (i, (choice, label)) in ADD_CHOICES.iter().enumerate() {
            let id = format!("add.choice.{i}");
            let hot = ui.hovered(&id);
            {
                let _row = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fixed(34.0)).padding(Padding::symmetric(10, 0)).background(c(if hot { t.hover } else { t.raised })).corner_radius(CornerRadius::all(4.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                ui.text(label, &text(t, 15, false));
            }
            if ui.clicked(&id) {
                picked = Some(*choice);
            }
        }
        if let Some(choice) = picked {
            self.act(Action::ChooseAdd(choice));
        } else if ui.clicked_outside("add.menu") && !ui.hovered("rail.add") {
            tracing::info!("the add menu was closed by a press outside it");
            self.act(Action::Escape);
        }
    }

    /// The navigation panel: what the destination lists (channels, direct messages, friends), and, pinned under it whichever server or conversation is open, the
    /// controls of the call you are in.
    pub(super) fn sidebar(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let _s = ui.element(&ElementDesc::new().id("sidebar".into()).width(Sizing::Fixed(self.sidebar_width())).height(Sizing::Grow).direction(Direction::TopToBottom).background(c(t.sidebar)).padding(Padding::all(12)).child_gap(6).clip(Clip::horizontal()));
        {
            // What the panel lists takes the room that is left, and is cut off rather than pushing the call controls out of the window.
            let _content = ui.element(&ElementDesc::new().id("sidebar.content".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).child_gap(6).clip(Clip::vertical()));
            self.sidebar_content(ui, t);
        }
        self.call_bar(ui, t);
    }

    pub(super) fn sidebar_content(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let guild_id = match &self.shell.here {
            Destination::Server(id) | Destination::Channel { server: id, .. } => Some(id.clone()),
            _ => None,
        };
        match guild_id.and_then(|id| self.snapshot.guild(&id).cloned()) {
            Some(g) => self.channel_sidebar(ui, t, &g),
            None if matches!(self.shell.here, Destination::DirectMessages | Destination::Conversation(_)) => {
                self.home_tabs(ui, t);
                if self.home_tab == layout::HomeTab::Friends {
                    self.friends_list(ui, t);
                    return;
                }
                ui.text("Direct Messages", &text(t, 18, false));
                if self.field(ui, t, "dm.new", "Message someone: username", false) {
                    let h = self.value("dm.new");
                    self.cmd(Command::StartDm { handle: h });
                    self.clear("dm.new");
                }
                let (accepted, requests): (Vec<_>, Vec<_>) = self.snapshot.dms.clone().into_iter().partition(|d| d.accepted);
                for d in &accepted {
                    let sel = self.selected_dm.as_deref() == Some(d.peer.as_str());
                    let label = if d.name.is_empty() { short(&d.peer) } else { d.name.clone() };
                    if list_row(ui, t, &format!("dm.{}", d.peer), &format!("@{label}"), sel) {
                        self.act(Action::Go(Destination::Conversation(d.peer.clone())));
                    }
                    if let Some(at) = self.right_click(ui, &format!("dm.{}", d.peer)) {
                        let entries = self.person_entries(&d.peer);
                        self.open_menu(at, entries);
                    }
                }
                if !requests.is_empty() {
                    ui.text("MESSAGE REQUESTS", &text(t, 12, true));
                    for d in &requests {
                        let sel = self.selected_dm.as_deref() == Some(d.peer.as_str());
                        let label = if d.name.is_empty() { short(&d.peer) } else { d.name.clone() };
                        if list_row(ui, t, &format!("dm.{}", d.peer), &format!("@{label}"), sel) {
                            self.act(Action::Go(Destination::Conversation(d.peer.clone())));
                        }
                        if let Some(at) = self.right_click(ui, &format!("dm.{}", d.peer)) {
                            let entries = self.person_entries(&d.peer);
                            self.open_menu(at, entries);
                        }
                    }
                }
                self.status(ui, t);
            }
            None => {
                let title = match &self.shell.here {
                    Destination::DirectMessages | Destination::Conversation(_) => "Direct Messages",
                    Destination::Inbox => "Inbox",
                    Destination::Profile | Destination::Settings(_) => "Settings",
                    _ => "Cryptiom",
                };
                ui.text(title, &text(t, 18, false));
                if self.snapshot.guilds.is_empty() {
                    ui.text("You are not in any server yet. Use + to create one or join with an invite link.", &text(t, 13, true));
                }
            }
        }
    }

    /// The call you are in, pinned at the bottom of the navigation panel in every server and conversation: where, for how long (the server's count), who is in it
    /// with what they are doing (muted, deafened, live), and mute, deafen, live and leave.
    /// The width the sidebar is drawn at: as wide as the person made it, but never narrower than the call controls need, or the last button is cut off at the right.
    pub(super) fn sidebar_width(&self) -> f32 {
        self.sidebar_w.max(self.call_min_width()).max(SIDEBAR_MIN_W)
    }

    pub(super) fn content(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let _c = ui.element(&ElementDesc::new().id("content".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::LeftToRight).background(c(t.surface)));
        let mut members_for: Option<String> = None;
        {
            let _main = ui.element(&ElementDesc::new().id("main".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom));
            let on_server = matches!(self.shell.here, Destination::Server(_) | Destination::Channel { .. });
            if !(on_server && self.voice_screen_view(ui, t)) {
                self.content_main(ui, t, &mut members_for);
            }
        }
        if let Some(g) = members_for
            && self.show_members
        {
            self.resize_handle(ui, t, "resize.members");
            self.member_panel(ui, t, &g);
        }
    }

    /// Who is in the guild, with moderation controls for those you may moderate.
    pub(super) fn member_panel(&mut self, ui: &mut Ui<'_>, t: &Theme, gid: &str) {
        let Some(g) = self.snapshot.guild(gid).cloned() else { return };
        let _p = ui.element(&ElementDesc::new().id("members".into()).width(Sizing::Fixed(self.members_w)).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding::all(12)).child_gap(6).background(c(t.sidebar)).clip(Clip::vertical()));
        ui.text(&format!("MEMBERS - {}", g.members.len()), &text(t, 12, true));
        // Like Discord's list: roles listed apart first, then who is online, then everyone else (see `member_groups`). A status dot is cut into the picture of each online
        // person: green online, orange AFK, red do not disturb.
        let groups = member_groups(&g);
        for (key, title, group, dim) in groups {
            if group.is_empty() {
                continue;
            }
            // The heading folds its people away when it is clicked, and says so with an arrow, so what is not needed can be hidden.
            let fold_key = format!("members.{gid}.{key}");
            let closed = self.collapsed.contains(&fold_key);
            {
                let head_id = format!("members.head.{key}");
                let hot = ui.hovered(&head_id);
                {
                    let _head = ui.element(&ElementDesc::new().id(head_id.clone()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::symmetric(2, 3)).child_gap(4).background(c(if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(4.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
                    self.icons.draw(ui, &format!("{head_id}.arrow"), if closed { Icon::ChevronRight } else { Icon::ChevronDown }, t.text_muted, 14.0);
                    ui.text(&format!("{title} - {}", group.len()), &text(t, 12, true));
                }
                if ui.clicked(&head_id) && !self.collapsed.remove(&fold_key) {
                    self.collapsed.insert(fold_key);
                }
            }
            if closed {
                continue;
            }
            for m in group {
                let id = format!("member.{}", m.account);
                let name = if m.name.is_empty() { short(&m.account) } else { m.name.clone() };
                let open = self.person_card.as_ref().is_some_and(|c| c.is_for(&m.account));
                let hot = ui.hovered(&id);
                let row_bg = if open { t.selected } else if hot { t.hover } else { t.sidebar };
                {
                    let _row = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::symmetric(6, 4)).child_gap(10).background(c(if open || hot { row_bg } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
                    self.avatar_with_status(ui, t, &format!("{id}.avatar"), &m.account, &name, m.card.as_ref(), 32.0, m.status, row_bg, 16.0, 50);
                    let _col = ui.element(&ElementDesc::new().id(format!("{id}.text")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).clip(Clip::horizontal()));
                    // Their name in the color of their highest colored role (a gradient moves, a role can make it glow), the icon of their role and their clan tag; the offline
                    // are shown fainter, as on Discord.
                    let mut look = self.name_look(&m.account, gid, t.text);
                    if dim {
                        look.color = if m.color != 0 { [look.color[0], look.color[1], look.color[2], 0.55] } else { t.text_muted };
                    }
                    {
                        let _line = ui.element(&ElementDesc::new().id(format!("{id}.line")).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(4).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                        self.name_plate(ui, t, &format!("{id}.plate"), gid, &name, 14, &look);
                        // A crown for the owner (gold), for admin rights (silver) and for elevated rights short of that (copper): only here, in the list.
                        let crown = match m.rank {
                            3 => Some((t.gold, "Owner")),
                            2 => Some((t.silver, "Admin rights")),
                            1 => Some((t.copper, "Elevated rights")),
                            _ => None,
                        };
                        if let Some((color, words)) = crown {
                            let crown_id = format!("{id}.crown");
                            {
                                let _crown = ui.element(&ElementDesc::new().id(crown_id.clone()).width(Sizing::Fixed(16.0)).height(Sizing::Fixed(16.0)).align(ChildAlignment::center()));
                                self.icons.draw_turned(ui, &format!("{crown_id}.icon"), Icon::Crown, color, 16.0, self.crown_facing.degrees());
                            }
                            if ui.hovered(&crown_id) {
                                layout::tooltip(ui, t, &crown_id, words, "");
                            }
                        }
                        if m.is_me {
                            ui.text("(you)", &text(t, 12, true));
                        }
                    }
                    let line = m.card.as_ref().map(|k| k.status_text.clone()).filter(|s| !s.is_empty());
                    if let Some(line) = line {
                        ui.text(&line, &text(t, 11, true));
                    }
                }
                if ui.clicked(&id) {
                    let at = ui.pointer_position();
                    self.open_person(&m.account, at);
                }
                if let Some(at) = self.right_click(ui, &id) {
                    let entries = self.person_entries(&m.account);
                    self.open_menu(at, entries);
                }
            }
        }
    }

    pub(super) fn content_main(&mut self, ui: &mut Ui<'_>, t: &Theme, members_for: &mut Option<String>) {
        let selected = self.selected.clone();
        let channel = selected.as_ref().and_then(|(g, ch)| self.snapshot.guild(g).and_then(|g| g.channels.iter().find(|c| &c.id == ch).map(|c| (g.id.clone(), c.clone()))));
        if let Destination::Conversation(peer) = &self.shell.here
            && let Some(dm) = self.snapshot.dm(peer).cloned()
        {
            self.dm_view(ui, t, &dm);
            return;
        }
        // A page of the moderation group takes the place of the channel while the server it belongs to is open.
        if let Some(gid) = self.member_admin.as_ref().map(|m| m.guild.clone())
            && matches!(&self.shell.here, Destination::Server(s) | Destination::Channel { server: s, .. } if *s == gid)
        {
            self.member_admin_page(ui, t, &gid);
            return;
        }
        match (&self.shell.here, channel) {
            (Destination::Channel { .. } | Destination::Server(_), Some((gid, ch))) => {
                *members_for = Some(gid.clone());
                self.channel_view(ui, t, &gid, &ch)
            }
            _ if matches!(&self.shell.here, Destination::Profile) => self.profile_page(ui, t),
            _ if matches!(&self.shell.here, Destination::Settings(_)) => self.settings_page(ui, t),
            _ => {
                let _m = ui.element(&ElementDesc::new().id("empty".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding::all(24)).child_gap(8).align(ChildAlignment::center()));
                match &self.shell.here {
                    Destination::Settings(_) | Destination::Profile => {}
                    Destination::Inbox => {
                        let waiting = self.snapshot.dms.iter().filter(|d| !d.accepted).count();
                        let shown = self.notifications_screen(ui, t);
                        if waiting == 0 {
                            if !shown {
                                ui.text("Nothing needs your attention.", &text(t, 18, true));
                            }
                        } else {
                            ui.text(&format!("{waiting} message {} waiting for you to accept or decline.", if waiting == 1 { "request" } else { "requests" }), &text(t, 18, false));
                            if button(ui, t, "inbox.open", "Open direct messages", true) {
                                self.act(Action::Go(Destination::DirectMessages));
                            }
                        }
                    }
                    Destination::DirectMessages | Destination::Conversation(_) => self.home_manage(ui, t),
                    _ => ui.text("Create a server or join one with an invite link to start talking.", &text(t, 18, true)),
                }
            }
        }
    }
}

/// How the member list is divided, from the top: for each role that is listed apart (highest first) the online people whose highest such role it is, then the rest of the
/// online, then everyone offline (invisible people have declared nothing, so they sit with the offline). Each is (key, heading, people, shown faint).
pub(super) fn member_groups(g: &cryptiom_client_model::app::GuildSnap) -> Vec<(String, String, Vec<&cryptiom_client_model::app::MemberSnap>, bool)> {
    use cryptiom_client_model::app::Status;
    let (online, offline): (Vec<_>, Vec<_>) = g.members.iter().partition(|m| m.status.is_some_and(|s| s != Status::Invisible));
    let mut groups = Vec::new();
    let mut rest = online;
    for role in g.roles.iter().filter(|r| r.hoist && !r.is_everyone) {
        let (inside, outside): (Vec<_>, Vec<_>) = rest.into_iter().partition(|m| m.hoisted == role.id);
        rest = outside;
        groups.push((role.id.clone(), role.name.to_uppercase(), inside, false));
    }
    groups.push(("online".to_owned(), "ONLINE".to_owned(), rest, false));
    groups.push(("offline".to_owned(), "OFFLINE".to_owned(), offline, true));
    groups
}

#[cfg(test)]
mod member_group_tests {
    use super::member_groups;
    use cryptiom_client_model::app::{GuildSnap, MemberSnap, RoleSnap, Status};

    fn person(name: &str, status: Option<Status>, hoisted: &str) -> MemberSnap {
        MemberSnap { account: name.into(), name: name.into(), status, hoisted: hoisted.into(), ..Default::default() }
    }

    #[test]
    fn people_with_a_role_listed_apart_are_under_it_and_the_rest_keep_to_online_and_offline() {
        let role = |id: &str, name: &str, hoist: bool| RoleSnap { id: id.into(), name: name.into(), hoist, ..Default::default() };
        // The roles come highest first, as the guild's list has them.
        let g = GuildSnap {
            roles: vec![role("admins", "Admins", true), role("plain", "Plain", false), role("mods", "Mods", true), RoleSnap { is_everyone: true, ..role("everyone", "@everyone", true) }],
            members: vec![
                person("ann", Some(Status::Online), "admins"),
                person("bob", Some(Status::Idle), "mods"),
                person("cat", Some(Status::Online), ""),
                person("dan", None, "admins"),
                person("eve", Some(Status::Invisible), "mods"),
            ],
            ..Default::default()
        };
        let groups = member_groups(&g);
        let shape: Vec<(String, Vec<String>)> = groups.iter().map(|(_, title, people, _)| (title.clone(), people.iter().map(|m| m.name.clone()).collect())).collect();
        // @everyone is not a group of its own, a role that is not listed apart is not either, and someone who is not online is only ever with the offline.
        assert_eq!(shape, vec![("ADMINS".into(), vec!["ann".into()]), ("MODS".into(), vec!["bob".into()]), ("ONLINE".into(), vec!["cat".into()]), ("OFFLINE".into(), vec!["dan".into(), "eve".into()])]);
        assert!(groups.last().is_some_and(|g| g.3), "the offline are shown faint");
    }
}

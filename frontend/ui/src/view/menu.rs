//! Right-click menus (after Vertex Launcher's context menu) and the card that opens when you left-click a person.
//!
//! A menu opens at the pointer, unfolds, closes on a click elsewhere or Escape, and runs one action. What each menu offers
//! depends on what was clicked and on what you may do there; the server checks every change again, so the menus only decide
//! what is worth offering.

use client_model::app::{LayoutKind, LayoutSnap};
use sturdy::ui_kit::{PopupState, PopupStyle};

use sturdy::interaction::{PopoverOptions, PopoverSide};
use super::layout::root_float;
use super::*;

/// What a menu row does.
#[derive(Clone)]
pub(super) enum Act {
    Copy(String),
    Message(String),
    OpenPerson(String),
    GoProfile,
    Ignore(String, bool),
    Block(String, bool),
    OpenChannel { guild: String, channel: String },
    JoinVoice { guild: String, channel: String },
    /// Opens the form that sets how long a channel's messages live.
    ChannelExpiry { guild: String, channel: String },
    /// Opens the voice screen of a call: everyone in it as tiles.
    OpenVoiceScreen { guild: String, channel: String },
    /// Opens the volume and output card of a person in the call.
    VoiceAudio(String),
    /// Opens the card that sets a voice channel's bitrate.
    VoiceQuality { guild: String, channel: String, kbps: u32, lossless: bool },
    /// Opens the card that sets who may do what in a channel or category.
    ChannelPermissions { guild: String, channel: String },
    MarkRead { channel: String, count: usize },
    ToggleCategory(String),
    NewEntry { guild: String, kind: LayoutKind, parent: Option<String> },
    Invite(String),
    MoveServer(String),
    /// Opens one of a server's management dialogs: `roles`, `applications`, `expressions`, `events` or `webhooks`.
    Manage { guild: String, what: &'static str },
    NewPoll { guild: String, channel: String },
    NewThread { guild: String, channel: String },
    /// Opens the system's file chooser; what is chosen waits in the message box like a dropped file.
    UploadFile,
    SetNotify { guild: String, level: client_model::app::NotifyLevel },
    /// Whether replies on this server ping the person they answer unless that is turned off for the reply.
    ToggleReplyPing(String),
    Confirm { message: String, command: Command },
    /// Gives a member a role, or takes it away.
    SetRole { guild: String, member: String, role: String, assign: bool },
    Switch(String),
    OpenLink(String),
    Report { guild: String, channel: String, id: String, who: String, preview: String },
    Reply { id: String, who: String },
    VoiceModerate { guild: String, channel: String, member: String, what: &'static str, to: Option<String> },
    OpenThread { guild: String, channel: String, id: String },
    Edit { id: String, text: String },
    Delete { guild: String, channel: String, id: String },
    ReactTo { guild: String, channel: String, id: String },
}

#[derive(Clone)]
pub(super) struct Entry {
    pub(super) label: String,
    icon: Option<Icon>,
    danger: bool,
    separator_before: bool,
    pub(super) act: Act,
}

/// A yes/no for `command`, asked with `message`.
pub(super) fn ask(message: String, command: Command) -> Confirm {
    Confirm { message, command }
}

/// The question asked before an account's profile is deleted from this computer.
pub(super) fn remove_confirm(a: &AccountEntry) -> Confirm {
    Confirm {
        message: format!("Remove {} from this computer? Its keys and the messages stored here are deleted. The account itself stays on its server, and you can sign in to it again with your password. If it is signed in on other computers they keep working, and this computer stays on its list until you revoke it from one of them.", a.label),
        command: Command::RemoveAccount { id: a.id.clone() },
    }
}

impl Entry {
    pub(super) fn new(label: impl Into<String>, icon: Option<Icon>, act: Act) -> Self {
        Self { label: label.into(), icon, danger: false, separator_before: false, act }
    }

    pub(super) fn danger(mut self) -> Self {
        self.danger = true;
        self
    }

    pub(super) fn after_line(mut self) -> Self {
        self.separator_before = true;
        self
    }
}

/// The menu that is open.
pub(super) struct Menu {
    popup: PopupState,
    entries: Vec<Entry>,
    opened: std::time::Instant,
}

/// A destructive step waiting for a yes.
pub(super) struct Confirm {
    message: String,
    command: Command,
}

impl ClientView {
    /// Asks first: `command` is sent only if the person says yes to `message`.
    pub(super) fn ask(&mut self, message: String, command: Command) {
        self.overlays.confirm = Some(Confirm { message, command });
    }
}

/// Someone's card, open where it was clicked.
pub(super) struct PersonCard {
    account: String,
    at: Vec2,
}

impl PersonCard {
    pub(super) fn is_for(&self, account: &str) -> bool {
        self.account == account
    }
}

use constants::frontend::ui::view::menu::ROW_H;
pub(super) use constants::frontend::ui::view::menu::MENU_W;
use constants::frontend::ui::view::menu::UNFOLD;

impl ClientView {
    /// The pointer position if element `id` was right-clicked this frame, or a finger rested on it long enough to count as a press and hold (a touch screen has no right button).
    pub(super) fn right_click(&self, ui: &mut Ui<'_>, id: &str) -> Option<Vec2> {
        let held = ui.pointer_is_touch() && ui.gesture().long_press && ui.hovered(id);
        (sturdy::ui_kit::pressed(ui, id, sturdy::MouseButton::Right) || held).then(|| ui.pointer_position())
    }

    pub(super) fn open_menu(&mut self, at: Vec2, entries: Vec<Entry>) {
        if entries.is_empty() {
            return;
        }
        self.overlays.menu_origin = at;
        let mut popup = PopupState::default();
        popup.open_at(at);
        self.overlays.menu = Some(Menu { popup, entries, opened: std::time::Instant::now() });
    }

    /// What the menu of an account kept on this computer offers: open it, or delete it from here.
    pub(super) fn account_entries(a: &AccountEntry) -> Vec<Entry> {
        let confirm = remove_confirm(a);
        vec![
            Entry::new("Switch to this account", Some(Icon::User), Act::Switch(a.id.clone())),
            Entry::new("Remove from this computer", Some(Icon::TrashX), Act::Confirm { message: confirm.message, command: confirm.command }).after_line().danger(),
        ]
    }

    /// What the menu of a person offers: their card, a message, copying their id, and (for someone else) ignore and block.
    pub(super) fn person_entries(&self, account: &str) -> Vec<Entry> {
        let mine = account == "me" || self.snapshot.guilds.iter().flat_map(|g| &g.members).any(|m| m.account == account && m.is_me);
        let mut out = vec![Entry::new("View profile", Some(Icon::User), if mine { Act::GoProfile } else { Act::OpenPerson(account.to_owned()) })];
        if mine {
            return out;
        }
        out.push(Entry::new("Message", Some(Icon::Edit), Act::Message(account.to_owned())));
        out.push(Entry::new("Copy user ID", Some(Icon::Copy), Act::Copy(account.to_owned())).after_line());
        let ignored = self.snapshot.ignored.iter().any(|a| a == account);
        let blocked = self.snapshot.blocked.iter().any(|a| a == account);
        out.push(Entry::new(if ignored { "Unignore" } else { "Ignore" }, Some(Icon::EyeOff), Act::Ignore(account.to_owned(), !ignored)).after_line());
        out.push(Entry::new(if blocked { "Unblock" } else { "Block" }, Some(Icon::Gavel), Act::Block(account.to_owned(), !blocked)).danger());
        out
    }

    /// What a moderator may do to someone in a call, from the permissions they hold in this guild (the server checks again, in the
    /// channel and against rank).
    pub(super) fn voice_entries(&self, g: &client_model::app::GuildSnap, channel: &str, p: &client_model::app::ParticipantSnap) -> Vec<Entry> {
        use client_model::app::perm;
        let mut out = Vec::new();
        let act = |what: &'static str, to: Option<String>| Act::VoiceModerate { guild: g.id.clone(), channel: channel.to_owned(), member: p.account.clone(), what, to };
        if g.can(perm::MUTE_MEMBERS) {
            out.push(if p.server_muted { Entry::new("Unmute for everyone", Some(Icon::Volume), act("unmute", None)) } else { Entry::new("Mute for everyone", Some(Icon::Volume), act("mute", None)) });
        }
        if g.can(perm::DEAFEN_MEMBERS) {
            out.push(if p.server_deafened { Entry::new("Undeafen", Some(Icon::Volume), act("undeafen", None)) } else { Entry::new("Deafen", Some(Icon::Volume), act("deafen", None)) });
        }
        if g.can(perm::MOVE_MEMBERS) {
            for l in g.layout.iter().filter(|l| l.kind == client_model::app::LayoutKind::Voice && l.id != channel) {
                out.push(Entry::new(format!("Move to {}", l.name), Some(Icon::Volume), act("move", Some(l.id.clone()))));
            }
        }
        if let Some(first) = out.first_mut() {
            first.separator_before = true;
        }
        out
    }

    /// Draws the open menu and runs the row that was chosen.
    pub(super) fn context_menu(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(mut menu) = self.overlays.menu.take() else { return };
        let style = PopupStyle { background: c(t.raised), border: c(t.divider), corner_radius: 10.0, padding: Padding::all(6), gap: 4.0, z_index: UiLayer::Popover.z(300) };
        let age = menu.opened.elapsed().as_secs_f32();
        let progress = (age / UNFOLD).clamp(0.0, 1.0);
        let progress = 1.0 - (1.0 - progress) * (1.0 - progress);
        let content_height = ui.scroll_metrics("ctxmenu.body").map(|m| m.content_size.y);
        let entries = menu.entries.clone();
        let mut chosen: Option<usize> = None;
        sturdy::ui_kit::popup(ui, "ctxmenu", "ctxmenu", &mut menu.popup, &style, |ui, popup| {
            // Rows unfold downward as the panel opens: its height grows to the height of its rows.
            let height = match content_height {
                Some(full) if progress < 1.0 => Sizing::Fixed((full * progress).max(2.0)),
                _ => Sizing::Fit,
            };
            let _body = ui.element(&ElementDesc::new().id("ctxmenu.body".into()).width(Sizing::Fixed(MENU_W)).height(height).direction(Direction::TopToBottom).child_gap(1).clip(Clip::vertical()));
            for (i, e) in entries.iter().enumerate() {
                if e.separator_before {
                    let _gap = ui.element(&ElementDesc::new().width(Sizing::Grow).height(Sizing::Fixed(9.0)).align(ChildAlignment::center()));
                    let _line = ui.element(&ElementDesc::new().width(Sizing::Grow).height(Sizing::Fixed(1.0)).background(c(t.divider)));
                }
                let id = format!("ctxmenu.{i}");
                let hot = ui.hovered(&id);
                let ink = if e.danger { t.danger } else { t.text };
                let fill = if !hot { Rgba::default() } else if e.danger { [t.danger[0], t.danger[1], t.danger[2], 0.16] } else { t.hover };
                {
                    let _row = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fixed(ROW_H)).padding(Padding::symmetric(10, 0)).child_gap(8).background(c(fill)).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
                    {
                        let _label = ui.element(&ElementDesc::new().id(format!("{id}.label")).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
                        ui.text(&e.label, &TextStyle { color: c(ink), font_size: 14, ..TextStyle::default() });
                    }
                    if let Some(icon) = e.icon {
                        self.icons.draw(ui, &format!("{id}.icon"), icon, ink, 16.0);
                    }
                }
                if ui.clicked(&id) {
                    chosen = Some(i);
                    popup.close();
                }
            }
        });
        if menu.popup.is_open() {
            self.overlays.menu = Some(menu);
        }
        if let Some(i) = chosen
            && let Some(entry) = entries.into_iter().nth(i)
        {
            self.run_act(ui, entry.act);
        }
    }

    fn run_act(&mut self, ui: &mut Ui<'_>, act: Act) {
        match act {
            Act::Copy(text) => {
                let mut engine = ui.engine();
                if let Some(mut window) = engine.primary_window_control()
                    && let Err(e) = window.set_clipboard_text(&text)
                {
                    tracing::warn!(error = %e, "could not copy");
                }
            }
            Act::Message(account) => self.cmd(Command::StartDmWith { account }),
            Act::OpenPerson(account) => {
                let at = self.overlays.menu_origin;
                self.overlays.person_card = Some(PersonCard { account, at });
            }
            Act::GoProfile => self.act(Action::Go(Destination::Profile)),
            Act::Ignore(account, on) => self.cmd(Command::Ignore { account, on }),
            Act::Block(account, on) => {
                if on {
                    self.overlays.confirm = Some(Confirm { message: "Block this person? Their messages are hidden from you, your realm refuses their direct messages and tells them they are blocked, and your messages in shared servers are sealed so they cannot read them.".into(), command: Command::Block { account, on } });
                } else {
                    self.cmd(Command::Block { account, on });
                }
            }
            Act::OpenChannel { guild, channel } => self.act(Action::Go(Destination::Channel { server: guild, channel })),
            Act::VoiceAudio(account) => {
                let at = self.overlays.menu_origin;
                self.sound.voice_card = Some(super::soundpanel::VoiceCard { account, at, shown: String::new() });
            }
            Act::ChannelPermissions { guild, channel } => self.open_permissions(&guild, &channel),
            Act::VoiceQuality { guild, channel, kbps, lossless } => {
                let at = self.overlays.menu_origin;
                self.sound.channel_card = Some(super::soundpanel::ChannelCard { guild, channel, at, draft: kbps, lossless });
            }
            Act::ChannelExpiry { guild, channel } => {
                let now = self.snapshot.guild(&guild).and_then(|g| g.layout.iter().find(|l| l.id == channel)).map_or(0, |l| l.expire_secs);
                let text = if now == 0 { String::new() } else { client_model::humantime::format_duration(std::time::Duration::from_secs(u64::from(now))) };
                self.inputs.fields.entry("form.expiry".to_owned()).or_default().set_text(&text);
                self.form = Some(Form::Expiry { guild, channel });
            }
            Act::OpenVoiceScreen { guild, channel } => self.open_voice_screen(guild, channel),
            Act::JoinVoice { guild, channel } => {
                self.busy = Some("Connecting to voice...".into());
                self.cmd(Command::JoinCall { guild, channel });
            }
            Act::MarkRead { channel, count } => {
                self.history.seen.insert(channel, count);
            }
            Act::ToggleCategory(id) => {
                if !self.panels.collapsed.remove(&id) {
                    self.panels.collapsed.insert(id);
                }
            }
            Act::NewEntry { guild, kind, parent } => self.form = Some(Form::NewChannel(guild, kind, parent)),
            Act::Invite(guild) => self.form = Some(Form::Invite(guild)),
            Act::MoveServer(guild) => {
                self.set_field("form.moveto", "");
                self.form = Some(Form::MoveGuild(guild));
            }
            Act::NewThread { guild, channel } => {
                self.set_field("form.thread.name", "");
                self.threads.new_members.clear();
                self.composer.new_thread_private = false;
                self.form = Some(Form::NewThread { guild, channel });
            }
            Act::UploadFile => {
                if self.composer.upload_dialog.is_none() {
                    let dialog = sturdy::desktop::FileDialog { kind: sturdy::desktop::FileDialogKind::OpenFile, title: "Upload a file".into(), accept_label: "Upload".into(), cancel_label: "Cancel".into(), default_location: std::env::var("HOME").unwrap_or_default(), filters: Vec::new(), allow_multiple: true };
                    match dialog.open() {
                        Ok(pending) => self.composer.upload_dialog = Some(pending),
                        Err(e) => self.notify(notify::Severity::Error, format!("Could not open the file chooser: {e}")),
                    }
                }
            }
            Act::NewPoll { guild, channel } => self.form = Some(Form::NewPoll { guild, channel }),
            Act::Manage { guild, what } => {
                use super::serversettings::ServerPage;
                match what {
                    "profile" => self.open_server_settings(&guild, ServerPage::Profile),
                    "expressions" => self.open_server_settings(&guild, ServerPage::Emoji),
                    "roles" => self.open_server_settings(&guild, ServerPage::Roles),
                    "applications" => self.open_server_settings(&guild, ServerPage::Access),
                    "webhooks" => self.open_server_settings(&guild, ServerPage::Integrations),
                    "settings" => self.open_server_settings(&guild, ServerPage::Profile),
                    _ => {
                        self.forms.event_edit = None;
                        self.form = Some(Form::Events(guild));
                    }
                }
            }
            Act::SetNotify { guild, level } => self.cmd(Command::SetPingLevel { guild, level }),
            Act::ToggleReplyPing(guild) => {
                if self.composer.reply_ping_off.contains(&guild) {
                    self.composer.reply_ping_off.retain(|g| *g != guild);
                } else {
                    self.composer.reply_ping_off.push(guild);
                }
                self.save_settings();
            }
            Act::Switch(id) => self.cmd(Command::SwitchAccount { id }),
            Act::OpenLink(url) => self.text.link_pending = Some(url),
            Act::Report { guild, channel, id, who, preview } => self.overlays.report_draft = Some(manage::ReportDraft { guild, channel, message: id, who, preview, reason: 0 }),
            Act::Confirm { message, command } => self.overlays.confirm = Some(Confirm { message, command }),
            Act::SetRole { guild, member, role, assign } => self.cmd(Command::SetRole { guild, member, role, assign }),
            Act::VoiceModerate { guild, channel, member, what, to } => self.cmd(Command::VoiceModerate { guild, channel, member, what: what.to_owned(), to }),
            Act::OpenThread { guild, channel, id } => self.open_thread(&guild, &channel, &id),
            Act::Reply { id, who } => {
                let guild = self.selected.as_ref().map(|(g, _)| g.clone()).unwrap_or_default();
                self.begin_reply(&guild, id, who);
            }
            Act::Edit { id, text } => {
                self.composer.editing = Some(id);
                self.composer.replying = None;
                // Its mentions come back as the names they have now, which are turned into the same mentions when it is saved.
                let guild = self.selected.as_ref().map(|(g, _)| g.clone()).unwrap_or_default();
                let text = self.decode_mentions_in(&guild, &text);
                if let Some(f) = self.inputs.fields.get_mut("composer.text") {
                    f.set_text(&text);
                }
            }
            Act::Delete { guild, channel, id } => self.cmd(Command::DeleteMessage { guild, channel, message: id }),
            Act::ReactTo { guild, channel, id } => {
                let anchor = self.message_row(&guild, &channel, &id).map_or_else(|| "composer.emoji".to_owned(), |i| format!("msg.{i}"));
                self.composer.react_target = Some(emoji::ReactTarget { guild, channel, message: id, anchor });
            }
        }
    }

    /// A yes/no before something that cannot be undone (blocking, deleting a channel).
    pub(super) fn confirm_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(confirm) = &self.overlays.confirm else { return };
        let (message, command) = (confirm.message.clone(), confirm.command.clone());
        let mut done = false;
        {
            ui.text("Are you sure?", &text(t, 18, false));
            ui.text(&message, &text(t, 14, true));
            let _row = ui.element(&ElementDesc::new().id("confirm.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if button(ui, t, "confirm.yes", "Yes", true) {
                self.cmd(command);
                done = true;
            }
            if self.security.confirm_duress {
                // The way out of a step that deletes everything is the one that stands out.
                let hot = ui.hovered("confirm.no");
                {
                    let _b = ui.element(&ElementDesc::new().id("confirm.no".into()).width(Sizing::Fit).height(Sizing::Fixed(34.0)).padding(Padding::symmetric(16, 0)).background(c(if hot { [t.danger[0] * 0.85, t.danger[1] * 0.85, t.danger[2] * 0.85, 1.0] } else { t.danger })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
                    ui.text("Oh no, go back", &TextStyle { color: c([1.0, 1.0, 1.0, 1.0]), font_size: 14, ..TextStyle::default() });
                }
                if ui.clicked("confirm.no") {
                    done = true;
                }
            } else if button(ui, t, "confirm.no", "Cancel", false) {
                done = true;
            }
        }
        if done {
            self.overlays.confirm = None;
            self.security.confirm_duress = false;
        }
    }

    // ---- a person's card, opened by a left click ----------------------------------------------------------------

    pub(super) fn open_person(&mut self, account: &str, at: Vec2) {
        self.overlays.person_card = Some(PersonCard { account: account.to_owned(), at });
    }

    /// The card of whoever was clicked, beside the click, with what you may do about them.
    pub(super) fn person_card(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(card) = &self.overlays.person_card else { return };
        let (account, at) = (card.account.clone(), card.at);
        // The click that opened it is outside it too: the card is new on that frame.
        if ui.clicked_outside("personcard") && !ui.hovered("personcard") && !ui.is_new("personcard") {
            self.overlays.person_card = None;
            return;
        }
        let guild = match &self.shell.here {
            Destination::Server(id) | Destination::Channel { server: id, .. } => self.snapshot.guild_arc(id),
            _ => None,
        };
        let member = guild.as_ref().and_then(|g| g.members.iter().find(|m| m.account == account)).cloned().or_else(|| self.find_member(&account).cloned());
        let dm_name = self.snapshot.dm(&account).map(|d| d.name.clone());
        let name = member.as_ref().map(|m| m.name.clone()).or(dm_name).filter(|n| !n.is_empty()).unwrap_or_else(|| short(&account));
        let who = profile::CardInfo::new(&account, &name, member.as_ref());
        let width = 300.0;
        // A point is the anchor: a tiny floating element where it was clicked, so the card sits beside it, on the other side when
        // there is no room, and slid back into the window (the engine's popover placement).
        {
            let mut anchor = root_float(at, UiLayer::Popover.z(99));
            anchor.capture_pointer = false;
            let _point = ui.element(&ElementDesc::new().id("personcard.anchor".into()).width(Sizing::Fixed(1.0)).height(Sizing::Fixed(1.0)).floating(Some(anchor)));
        }
        let size = Vec2::new(width, ui.element_bounds("personcard").map_or(380.0, |(_, size)| size.y));
        let floating = ui.place_popover("personcard.anchor", size, PopoverOptions { side: PopoverSide::Right, gap: 14.0, ..PopoverOptions::default() }).floating(UiLayer::Popover.z(100));
        let _card = ui.element(&ElementDesc::new().id("personcard".into()).width(Sizing::Fixed(width)).height(Sizing::Fit).direction(Direction::TopToBottom).background(c(t.raised)).corner_radius(CornerRadius::all(10.0)).border(Border::all(c(t.divider), 1)).clip(Clip::horizontal()).floating(Some(floating)));
        let is_me = member.as_ref().is_some_and(|m| m.is_me);
        let profile_guild = guild.as_ref().map(|g| g.id.clone());
        let can_moderate = member.as_ref().is_some_and(|m| m.can_moderate);
        let ignored = self.snapshot.ignored.contains(&account);
        let blocked = self.snapshot.blocked.contains(&account);
        self.card_body(ui, t, &who, move |me, ui| {
            if is_me {
                if button(ui, t, "personcard.edit", "Edit profile", true) {
                    me.profile.profile_guild = profile_guild.clone();
                    me.profile.card_loaded = false;
                    me.overlays.person_card = None;
                    me.act(Action::Go(Destination::Profile));
                }
                if let (Some(g), Some(who)) = (guild.as_ref(), member.as_ref())
                    && g.can(client_model::app::perm::CHANGE_NICKNAME)
                {
                    me.nickname_editor(ui, t, g, &who.account);
                }
                return;
            }
            {
                let _row = ui.element(&ElementDesc::new().id("personcard.row".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6));
                if button(ui, t, "personcard.message", "Message", true) {
                    me.cmd(Command::StartDmWith { account: account.clone() });
                    me.overlays.person_card = None;
                }
                if button(ui, t, "personcard.ignore", if ignored { "Unignore" } else { "Ignore" }, ignored) {
                    me.cmd(Command::Ignore { account: account.clone(), on: !ignored });
                }
                if button(ui, t, "personcard.block", if blocked { "Unblock" } else { "Block" }, blocked) {
                    if blocked {
                        me.cmd(Command::Block { account: account.clone(), on: false });
                    } else {
                        me.overlays.confirm = Some(Confirm { message: "Block this person? Their messages are hidden from you, your realm refuses their direct messages and tells them they are blocked, and your messages in shared servers are sealed so they cannot read them.".into(), command: Command::Block { account: account.clone(), on: true } });
                    }
                }
            }
            if let Some(g) = guild.as_ref()
                && g.can(client_model::app::perm::MANAGE_NICKNAMES)
            {
                me.nickname_editor(ui, t, g, &account);
            }
            if let (Some(g), true) = (guild.as_ref(), can_moderate) {
                me.moderation_actions(ui, t, g, &account, member.as_ref().map(|m| m.roles.clone()).unwrap_or_default());
            }
        });
    }
}

/// What a channel-list row offers, for the right-click menu.
pub(super) fn channel_entries(g: &client_model::app::GuildSnap, l: &LayoutSnap, unread_count: usize, collapsed: bool, in_call: bool) -> Vec<Entry> {
    let mut out = vec![];
    match l.kind {
        LayoutKind::Text => {
            out.push(Entry::new("Open channel", Some(Icon::Hash), Act::OpenChannel { guild: g.id.clone(), channel: l.id.clone() }));
            out.push(Entry::new("Mark as read", Some(Icon::Check), Act::MarkRead { channel: l.id.clone(), count: unread_count }));
        }
        LayoutKind::Voice => {
            if !in_call {
                out.push(Entry::new("Join voice", Some(Icon::Volume), Act::JoinVoice { guild: g.id.clone(), channel: l.id.clone() }));
            }
            out.push(Entry::new("Open voice screen", Some(Icon::Volume), Act::OpenVoiceScreen { guild: g.id.clone(), channel: l.id.clone() }));
            if l.can_manage {
                out.push(Entry::new("Voice quality", Some(Icon::Volume), Act::VoiceQuality { guild: g.id.clone(), channel: l.id.clone(), kbps: l.bitrate_kbps, lossless: l.lossless }));
            }
        }
        LayoutKind::Category => {
            out.push(Entry::new(if collapsed { "Expand category" } else { "Collapse category" }, Some(if collapsed { Icon::ChevronDown } else { Icon::ChevronRight }), Act::ToggleCategory(l.id.clone())));
            if l.can_manage {
                out.push(Entry::new("Create text channel", Some(Icon::Hash), Act::NewEntry { guild: g.id.clone(), kind: LayoutKind::Text, parent: Some(l.id.clone()) }).after_line());
                out.push(Entry::new("Create voice channel", Some(Icon::Volume), Act::NewEntry { guild: g.id.clone(), kind: LayoutKind::Voice, parent: Some(l.id.clone()) }));
            }
        }
    }
    if l.can_manage && l.kind != LayoutKind::Category {
        out.push(Entry::new("Message expiry", Some(Icon::Refresh), Act::ChannelExpiry { guild: g.id.clone(), channel: l.id.clone() }).after_line());
    }
    if l.can_manage {
        out.push(Entry::new("Permissions", Some(Icon::LockKey), Act::ChannelPermissions { guild: g.id.clone(), channel: l.id.clone() }).after_line());
        // A channel that no longer matches the category it is in can be made to match again.
        if let Some(category) = l.parent.as_ref().and_then(|p| g.layout.iter().find(|x| x.id == *p))
            && !client_model::app::same_overwrites(&l.overwrites, &category.overwrites)
        {
            out.push(Entry::new("Sync permissions with category", Some(Icon::Refresh), Act::Confirm { message: format!("Give \"{}\" the same permissions as its category \"{}\"? What it has now is replaced.", l.name, category.name), command: Command::SyncChannelPermissions { guild: g.id.clone(), channel: l.id.clone() } }));
        }
    }
    out.push(Entry::new(if l.kind == LayoutKind::Category { "Copy category ID" } else { "Copy channel ID" }, Some(Icon::Copy), Act::Copy(l.id.clone())).after_line());
    if l.can_manage {
        let what = if l.kind == LayoutKind::Category { "category" } else { "channel" };
        out.push(Entry::new(format!("Delete {what}"), Some(Icon::TrashX), Act::Confirm { message: format!("Delete the {what} \"{}\"? {}", l.name, if l.kind == LayoutKind::Category { "Its channels stay, outside any category." } else { "Its messages are removed for everyone." }), command: Command::DeleteChannel { guild: g.id.clone(), channel: l.id.clone() } }).danger());
    }
    out
}

/// What the server name offers.
pub(super) fn server_entries(g: &client_model::app::GuildSnap, replies_ping: bool) -> Vec<Entry> {
    let mut out = vec![Entry::new("Invite people", Some(Icon::UserPlus), Act::Invite(g.id.clone()))];
    // What the server holds and how it is run, as in Discord's server menu. Each shows a count where there is one.
    let count = |n: usize| if n == 0 { String::new() } else { format!(" ({n})") };
    let manage = |label: String, icon: Icon, what: &'static str| Entry::new(label, Some(icon), Act::Manage { guild: g.id.clone(), what });
    // The settings page lists only what this person may use, so the entry is there only if there is something on it.
    use client_model::app::perm;
    let some_settings = [perm::MANAGE_GUILD, perm::CREATE_EXPRESSIONS, perm::MANAGE_EXPRESSIONS, perm::MANAGE_ROLES, perm::CREATE_INVITE, perm::ADMIT_MEMBERS, perm::BAN, perm::MANAGE_WEBHOOKS].iter().any(|b| g.can(*b));
    if some_settings {
        out.push(manage(format!("Server Settings{}", count(g.applications.len())), Icon::Settings, "settings").after_line());
    }
    out.push(manage(format!("Events{}", count(g.events.len())), Icon::Bell, "events"));
    if g.can_make_channels() {
        out.push(Entry::new("Create text channel", Some(Icon::Hash), Act::NewEntry { guild: g.id.clone(), kind: LayoutKind::Text, parent: None }).after_line());
        out.push(Entry::new("Create voice channel", Some(Icon::Volume), Act::NewEntry { guild: g.id.clone(), kind: LayoutKind::Voice, parent: None }));
        out.push(Entry::new("Create category", Some(Icon::Folder), Act::NewEntry { guild: g.id.clone(), kind: LayoutKind::Category, parent: None }));
    }
    // How much this server may ping you, for servers you are not looking at.
    for (i, level) in client_model::app::NotifyLevel::ALL.into_iter().enumerate() {
        let mark = if g.notify == level { "\u{2713} " } else { "    " };
        let entry = Entry::new(format!("{mark}Notify: {}", level.label()), Some(Icon::Bell), Act::SetNotify { guild: g.id.clone(), level });
        out.push(if i == 0 { entry.after_line() } else { entry });
    }
    out.push(Entry::new(format!("Replies ping by default: {}", if replies_ping { "on" } else { "off" }), Some(Icon::ArrowBackUp), Act::ToggleReplyPing(g.id.clone())));
    out.push(Entry::new("Copy server ID", Some(Icon::Copy), Act::Copy(g.id.clone())).after_line());
    if g.can(perm::ADMINISTRATOR) {
        out.push(Entry::new("Move server to another provider...", Some(Icon::ArrowBackUp), Act::MoveServer(g.id.clone())));
    }
    if g.is_owner {
        // An owner cannot leave until they have handed the server over: the entry says so, rather than being missing.
        out.push(Entry::new("Leave server...", Some(Icon::TrashX), Act::Confirm { message: format!("You own \"{}\", so you cannot leave it yet. First hand it to another member: open their card in the member list and choose \"Make owner\". Then you can leave.", g.name), command: Command::LeaveGuild { guild: g.id.clone() } }));
    }
    if !g.is_owner {
        out.push(Entry::new("Leave server", Some(Icon::TrashX), Act::Confirm { message: format!("Leave \"{}\"? Its messages and keys are removed from this device, and you can only come back with a new invite.", g.name), command: Command::LeaveGuild { guild: g.id.clone() } }).danger());
    }
    out
}

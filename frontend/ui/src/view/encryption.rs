//! Who can read what you are about to send: the emoji and lock buttons beside the message box, the encryption manager they
//! open, and the warning before a message goes out unencrypted.

use std::collections::HashSet;

use cryptiom_client_model::app::{GuildSnap, SendMode, perm};

use sturdy::interaction::{PopoverOptions, PopoverSide};
use super::*;

/// The three ways of sending, as the manager shows them.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Everyone,
    Chosen,
    Unencrypted,
}

/// The open encryption manager: which channel it is for and what is picked so far.
pub(super) struct Manager {
    guild: String,
    channel: String,
    kind: Kind,
    accounts: HashSet<String>,
    roles: HashSet<String>,
}

/// A message waiting for the person to confirm sending it unencrypted.
pub(super) struct PendingPlain {
    pub(super) guild: String,
    pub(super) channel: String,
    pub(super) text: String,
    pub(super) reply_to: Option<String>,
    pub(super) reply_ping: bool,
}

/// The warning shown before every unencrypted message.
pub(super) const PLAIN_WARNING: &str = "Unencrypted mode means that the server can see what you say, if you are OK with the server program being able to see the content of your message then go ahead";

impl ClientView {
    /// How the next message in this channel will be sent.
    pub(super) fn mode_in(&self, channel: &str) -> SendMode {
        self.send_modes.get(channel).cloned().unwrap_or_default()
    }

    /// What the lock button says about the current choice: a heading and the explanation.
    fn mode_text(&self, g: Option<&GuildSnap>, channel: &str, name: &str) -> (String, String) {
        match self.mode_in(channel) {
            SendMode::Everyone => ("Encrypted for everyone".to_owned(), format!("Everyone in #{name} can read your messages, except people you ignore or block, who are never included. They are end-to-end encrypted, so the server cannot. Click to change who can read them.")),
            SendMode::Only { accounts, roles } => {
                let people: Vec<String> = accounts.iter().filter_map(|a| g.and_then(|g| g.members.iter().find(|m| &m.account == a)).map(|m| m.card.as_ref().filter(|c| !c.display_name.is_empty()).map_or_else(|| m.name.clone(), |c| c.display_name.clone()))).collect();
                let groups: Vec<String> = roles.iter().filter_map(|r| g.and_then(|g| g.roles.iter().find(|x| &x.id == r)).map(|x| x.name.clone())).collect();
                let who = people.into_iter().chain(groups).collect::<Vec<_>>().join(", ");
                ("Encrypted for chosen people only".to_owned(), format!("Only you and {who} can read your messages. Everyone else in #{name} receives them but cannot open them, and neither can the server. Click to change."))
            }
            SendMode::Unencrypted => ("Not encrypted".to_owned(), "Your messages are signed but NOT encrypted: the server program can read them. You are asked to confirm each time you send. Click to change.".to_owned()),
        }
    }

    /// The plus button at the left of the message box, as in Discord: upload a file, make a thread, make a poll.
    pub(super) fn composer_plus(&mut self, ui: &mut Ui<'_>, t: &Theme, gid: &str, channel: &str) {
        if !icon_button(ui, t, &mut self.icons, "composer.plus", Icon::Plus, "More", false) {
            return;
        }
        let g = self.snapshot.guild(gid);
        let can = |bit: u64| g.is_some_and(|g| g.can(bit));
        let mut entries = vec![super::menu::Entry::new("Upload a File", Some(Icon::Plus), super::menu::Act::UploadFile)];
        if can(cryptiom_client_model::app::perm::CREATE_PUBLIC_THREADS) || can(cryptiom_client_model::app::perm::CREATE_PRIVATE_THREADS) {
            entries.push(super::menu::Entry::new("Create Thread", Some(Icon::Hash), super::menu::Act::NewThread { guild: gid.to_owned(), channel: channel.to_owned() }));
        }
        if can(cryptiom_client_model::app::perm::CREATE_POLLS) {
            entries.push(super::menu::Entry::new("Create Poll", Some(Icon::Check), super::menu::Act::NewPoll { guild: gid.to_owned(), channel: channel.to_owned() }));
        }
        // The menu opens above the button (it is at the bottom of the window); the engine finds its top from the menu's size.
        let size = Vec2::new(super::menu::MENU_W, 14.0 + 31.0 * entries.len() as f32);
        let at = ui.place_popover("composer.plus", size, PopoverOptions { side: PopoverSide::Top, ..PopoverOptions::default() }).position;
        self.open_menu(at, entries);
    }

    /// The emoji and lock buttons, at the right of the message box.
    pub(super) fn composer_tools(&mut self, ui: &mut Ui<'_>, t: &Theme, gid: &str, channel: &str, name: &str) {
        if icon_button(ui, t, &mut self.icons, "composer.emoji", Icon::MoodSmile, "Emoji", false) {
    self.react_target = Some(emoji::ReactTarget { guild: gid.to_owned(), channel: channel.to_owned(), message: String::new(), anchor: "composer.emoji".into() });
        }
        let mode = self.mode_in(channel);
        let unsafe_mode = matches!(mode, SendMode::Unencrypted);
        let icon = if unsafe_mode { Icon::LockCancel } else { Icon::LockKey };
        let hot = ui.hovered("composer.lock");
        // Who holds this channel's keys, from the channel's own key group. It used to be a bar above the channel; now it is in this button's
        // hover text, and the button turns red when it is not who it should be.
        let keyed = self.snapshot.guild(gid).and_then(|g| g.channels.iter().find(|c| c.id == channel)).and_then(|c| c.keyed.clone());
        let alarming = keyed.as_ref().is_some_and(|k| k.alarming());
        {
            let bg = if unsafe_mode || alarming { t.danger } else if matches!(mode, SendMode::Only { .. }) { t.accent } else if hot { t.hover } else { t.surface };
            let fg = if unsafe_mode || alarming || matches!(mode, SendMode::Only { .. }) { t.accent_text } else { t.text };
            let _b = ui.element(&ElementDesc::new().id("composer.lock".into()).width(Sizing::Fixed(34.0)).height(Sizing::Fixed(34.0)).background(c(bg)).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
            self.icons.draw(ui, "composer.lock.icon", icon, fg, 20.0);
        }
        if ui.hovered("composer.lock") && self.enc_manager.is_none() {
            let g = self.snapshot.guild(gid).cloned();
            let (head, mut body) = self.mode_text(g.as_ref(), channel, name);
            if let Some(k) = &keyed {
                body.push_str("\n\n");
                body.push_str(&k.summary());
                for (who, devices) in &k.keyed {
                    body.push_str(&format!("\n{who}: {devices} {}", if *devices == 1 { "device" } else { "devices" }));
                }
                for (who, devices) in &k.unexpected {
                    body.push_str(&format!("\n{who}: {devices} {} holding the keys, but should not", if *devices == 1 { "device" } else { "devices" }));
                }
                body.push_str("\n\nCompare this with who you expect in the channel. It comes from the channel's own key group, not from the server.");
            }
            let head = if alarming { format!("WARNING - {head}") } else { head };
            layout::tooltip_at(ui, t, "composer.lock", &head, &body, true);
        }
        if ui.clicked("composer.lock") {
            let (kind, accounts, roles) = match mode {
                SendMode::Everyone => (Kind::Everyone, HashSet::new(), HashSet::new()),
                SendMode::Only { accounts, roles } => (Kind::Chosen, accounts.into_iter().collect(), roles.into_iter().collect()),
                SendMode::Unencrypted => (Kind::Unencrypted, HashSet::new(), HashSet::new()),
            };
            self.enc_manager = Some(Manager { guild: gid.to_owned(), channel: channel.to_owned(), kind, accounts, roles });
        }
    }

    /// The encryption manager: pick who can read your next messages in this channel.
    pub(super) fn encryption_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(m) = &self.enc_manager else { return };
        let (guild, channel, mut kind) = (m.guild.clone(), m.channel.clone(), m.kind);
        let (mut accounts, mut roles) = (m.accounts.clone(), m.roles.clone());
        let Some(g) = self.snapshot.guild(&guild).cloned() else {
            self.enc_manager = None;
            return;
        };
        let may_plain = g.can(perm::SEND_SIGN_ONLY);
        let (mut done, mut cancel) = (false, false);
        let mut manage_people = false;
        {
            ui.text("Encryption", &text(t, 20, false));
            ui.text("Choose who can read the messages you send in this channel from now on. Others' messages are not affected.", &text(t, 13, true));
            for (k, id, title, body, enabled) in [
                (Kind::Everyone, "encmgr.everyone", "CC Everyone", "Everyone in the channel can read it, except people you have ignored or blocked: they are never included, whatever you choose. End-to-end encrypted: the server cannot.", true),
                (Kind::Chosen, "encmgr.chosen", "Specific Users / Roles", "Only the people and roles you pick can read it. Everyone else receives it but cannot open it, and neither can the server.", true),
                (Kind::Unencrypted, "encmgr.plain", "Unencrypted", if may_plain { "Not encrypted: the server program can read it. You are asked to confirm each time." } else { "You do not have the permission to send unencrypted messages here. A server admin can give it with a role." }, may_plain),
            ] {
                let selected = kind == k;
                let hot = ui.hovered(id) && enabled;
                {
                    let _row = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::symmetric(12, 8)).child_gap(2).background(c(if selected { t.selected } else if hot { t.hover } else { t.surface })).corner_radius(CornerRadius::all(8.0)).border(Border::all(c(if selected { t.accent } else { t.divider }), 1)).cursor(if enabled { HAND } else { sturdy::ui::Cursor::NotAllowed }));
                    let color = if !enabled { t.text_muted } else if k == Kind::Unencrypted { t.danger } else { t.text };
                    ui.text(title, &TextStyle { color: c(color), font_size: 15, ..TextStyle::default() });
                    ui.text(body, &text(t, 12, true));
                }
                if enabled && ui.clicked(id) {
                    kind = k;
                }
            }
            if kind != Kind::Unencrypted {
                // Ignored and blocked people are never given the keys; this is where that is managed.
                let hot = ui.hovered("encmgr.manage");
                {
                    let _b = ui.element(&ElementDesc::new().id("encmgr.manage".into()).width(Sizing::Fit).height(Sizing::Fixed(28.0)).padding(Padding::symmetric(10, 0)).background(c(if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
                    ui.text("Manage the people you ignore and block (Home)", &TextStyle { color: c(t.accent), font_size: 13, ..TextStyle::default() });
                }
                if ui.clicked("encmgr.manage") {
                    manage_people = true;
                }
            }
            if kind == Kind::Chosen {
                ui.text("Roles", &text(t, 12, true));
                {
                    let _list = ui.element(&ElementDesc::new().id("encmgr.list".into()).width(Sizing::Grow).height(Sizing::Fixed(190.0)).direction(Direction::TopToBottom).child_gap(2).clip(Clip::vertical()));
                    for r in g.roles.iter().filter(|r| !r.is_everyone) {
                        let on = roles.contains(&r.id);
                        if pick_row(ui, t, &mut self.icons, &format!("encmgr.role.{}", r.id), &r.name, on) && !roles.remove(&r.id) {
                            roles.insert(r.id.clone());
                        }
                    }
                    ui.text("People", &text(t, 12, true));
                    for p in g.members.iter().filter(|p| !p.is_me) {
                        let on = accounts.contains(&p.account);
                        let label = p.card.as_ref().filter(|c| !c.display_name.is_empty()).map_or_else(|| p.name.clone(), |c| c.display_name.clone());
                        if pick_row(ui, t, &mut self.icons, &format!("encmgr.person.{}", p.account), &cryptiom_client_model::emoji::clean(&label), on) && !accounts.remove(&p.account) {
                            accounts.insert(p.account.clone());
                        }
                    }
                }
                if accounts.is_empty() && roles.is_empty() {
                    ui.text("Pick at least one person or role. People you ignore or block are never included.", &TextStyle { color: c(t.danger), font_size: 12, ..TextStyle::default() });
                }
            }
            let _buttons = ui.element(&ElementDesc::new().id("encmgr.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            let ready = kind != Kind::Chosen || !(accounts.is_empty() && roles.is_empty());
            if ready && button(ui, t, "encmgr.done", "Done", true) {
                done = true;
            }
            if button(ui, t, "encmgr.cancel", "Cancel", false) {
                cancel = true;
            }
        }
        if manage_people {
            self.enc_manager = None;
            self.manage_tab = manage::Tab::Ignored;
            self.act(Action::Go(Destination::DirectMessages));
        } else if done {
            let mode = match kind {
                Kind::Everyone => SendMode::Everyone,
                Kind::Chosen => SendMode::Only { accounts: accounts.into_iter().collect(), roles: roles.into_iter().collect() },
                Kind::Unencrypted => SendMode::Unencrypted,
            };
            self.send_modes.insert(channel, mode);
            self.enc_manager = None;
        } else if cancel {
            self.enc_manager = None;
        } else if let Some(m) = &mut self.enc_manager {
            m.kind = kind;
            m.accounts = accounts;
            m.roles = roles;
        }
    }

    /// The warning before an unencrypted message is sent.
    pub(super) fn plain_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(p) = &self.plain_pending else { return };
        let (guild, channel, text_value, reply_to, reply_ping) = (p.guild.clone(), p.channel.clone(), p.text.clone(), p.reply_to.clone(), p.reply_ping);
        let send: bool;
        let mut back = false;
        {
            ui.text("Send without encryption?", &text(t, 18, false));
            ui.text(PLAIN_WARNING, &text(t, 14, true));
            let _row = ui.element(&ElementDesc::new().id("plainwarn.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            let hot = ui.hovered("plainwarn.send");
            {
                let _b = ui.element(&ElementDesc::new().id("plainwarn.send".into()).width(Sizing::Fit).height(Sizing::Fixed(34.0)).padding(Padding::symmetric(16, 0)).background(c(if hot { [0.85, 0.2, 0.2, 1.0] } else { t.danger })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
                ui.text("Send Anyway", &TextStyle { color: c(t.accent_text), font_size: 14, ..TextStyle::default() });
            }
            send = ui.clicked("plainwarn.send");
            if button(ui, t, "plainwarn.back", "Oops, Go Back", false) {
                back = true;
            }
        }
        if send {
            self.cmd(Command::Send { guild, channel, text: text_value, reply_to, reply_ping, mode: SendMode::Unencrypted });
            self.clear("composer.text");
            self.replying = None;
            self.plain_pending = None;
        } else if back {
            self.plain_pending = None;
        }
    }
}

/// A row in the encryption manager's list of people and roles, with a tick when it is picked. True when clicked.
fn pick_row(ui: &mut Ui<'_>, t: &Theme, icons: &mut Icons, id: &str, label: &str, on: bool) -> bool {
    let hot = ui.hovered(id);
    {
        let _r = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(28.0)).direction(Direction::LeftToRight).child_gap(8).padding(Padding::symmetric(8, 0)).background(c(if on { t.selected } else if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
        {
            let _box = ui.element(&ElementDesc::new().id(format!("{id}.box")).width(Sizing::Fixed(18.0)).height(Sizing::Fixed(18.0)).background(c(if on { t.accent } else { t.surface })).corner_radius(CornerRadius::all(4.0)).border(Border::all(c(t.divider), 1)).align(ChildAlignment::center()));
            if on {
                icons.draw(ui, &format!("{id}.tick"), Icon::Check, t.accent_text, 14.0);
            }
        }
        ui.text(label, &text(t, 14, false));
    }
    ui.clicked(id)
}

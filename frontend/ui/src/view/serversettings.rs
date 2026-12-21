//! A server's settings as a page of their own, laid out like Discord's: a list of pages on the left (in groups), the page on the right,
//! and a close button with its Esc hint at the top right. It takes the whole window below the title bar.

use client_model::app::{GuildSnap, perm};

use super::expressions::Show;
use super::*;

/// The pages of the server settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ServerPage {
    Profile,
    Emoji,
    Soundboard,
    Roles,
    Invites,
    Access,
    Bans,
    Standby,
    Integrations,
}

/// The open server settings: which server, which page.
pub(super) struct ServerSettings {
    pub guild: String,
    pub page: ServerPage,
}

/// The groups of pages, each with its heading (none for the first).
const GROUPS: [(&str, &[(ServerPage, &str)]); 5] = [
    ("", &[(ServerPage::Profile, "Server Profile")]),
    ("Expression", &[(ServerPage::Emoji, "Emoji"), (ServerPage::Soundboard, "Soundboard")]),
    ("People", &[(ServerPage::Roles, "Roles"), (ServerPage::Invites, "Invites"), (ServerPage::Access, "Access"), (ServerPage::Bans, "Bans")]),
    ("Keeping it safe", &[(ServerPage::Standby, "Standby servers")]),
    ("Apps", &[(ServerPage::Integrations, "Integrations")]),
];

impl ServerPage {
    /// Whether this person may use the page (a page they could do nothing on is not listed).
    fn allowed(self, g: &GuildSnap) -> bool {
        match self {
            Self::Profile => g.can(perm::MANAGE_GUILD),
            Self::Emoji | Self::Soundboard => g.can(perm::CREATE_EXPRESSIONS) || g.can(perm::MANAGE_EXPRESSIONS),
            Self::Roles => g.can(perm::MANAGE_ROLES),
            Self::Invites => g.can(perm::CREATE_INVITE),
            Self::Access => g.can(perm::ADMIT_MEMBERS) || g.can(perm::MANAGE_GUILD),
            Self::Bans => g.can(perm::BAN),
            Self::Standby => g.can(perm::ADMINISTRATOR),
            Self::Integrations => g.can(perm::MANAGE_WEBHOOKS),
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Profile => "Server Profile",
            Self::Emoji => "Emoji",
            Self::Soundboard => "Soundboard",
            Self::Roles => "Roles",
            Self::Invites => "Invites",
            Self::Access => "Access",
            Self::Bans => "Server Ban List",
            Self::Standby => "Standby servers",
            Self::Integrations => "Integrations",
        }
    }

    fn blurb(self) -> &'static str {
        match self {
            Self::Profile => "Customize how your server appears to people who are joining and to its members.",
            Self::Emoji => "Add custom emoji that anyone in this server can use. There is no limit on how many.",
            Self::Soundboard => "Upload sounds that anyone in a call in this server can play. There is no limit on how many.",
            Self::Roles => "Use roles to group your server members and assign permissions.",
            Self::Invites => "Create an invite link anyone can use to join.",
            Self::Access => "Choose how people join, and what you ask people who apply.",
            Self::Bans => "People banned from this server. Letting someone back in is one click.",
            Self::Standby => "Where this community is put back up if its server goes away, so that nobody who was away for months loses it.",
            Self::Integrations => "Customize your server with webhooks.",
        }
    }
}

impl ClientView {
    /// Opens the server settings on a page (or the first one this person may use).
    pub(super) fn open_server_settings(&mut self, guild: &str, page: ServerPage) {
        let Some(g) = self.snapshot.guild_arc(guild) else { return };
        let page = if page.allowed(&g) { page } else { GROUPS.iter().flat_map(|(_, items)| items.iter()).map(|(p, _)| *p).find(|p| p.allowed(&g)).unwrap_or(page) };
        self.forms.server_settings = Some(ServerSettings { guild: guild.to_owned(), page });
        self.load_page(&g, page);
    }

    /// Fills in what a page edits from the server as it is now.
    fn load_page(&mut self, g: &GuildSnap, page: ServerPage) {
        match page {
            ServerPage::Profile => self.load_server_profile(g),
            ServerPage::Access => {
                for (i, q) in g.questions.iter().enumerate() {
                    self.set_field(&format!("form.question.{i}"), q);
                }
            }
            ServerPage::Emoji | ServerPage::Soundboard => self.forms.expr_edit = None,
            _ => {}
        }
    }

    /// Whether any server page is open (it takes the whole window).
    pub(super) fn server_settings_open(&self) -> bool {
        self.forms.server_settings.is_some()
    }

    pub(super) fn close_server_settings(&mut self) {
        self.forms.server_settings = None;
        self.error = None;
    }

    /// The page: pages on the left, the open one on the right.
    pub(super) fn server_settings_page(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some((guild, page)) = self.forms.server_settings.as_ref().map(|s| (s.guild.clone(), s.page)) else { return };
        let Some(g) = self.snapshot.guild_arc(&guild) else {
            self.close_server_settings();
            return;
        };
        let _page = ui.element(&ElementDesc::new().id("srvset".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::LeftToRight).background(c(t.surface)));
        // The list of pages, in the left half of the window with its items against the middle, as in Discord.
        {
            let _left = ui.element(&ElementDesc::new().id("srvset.left".into()).width(Sizing::Grow).height(Sizing::Grow).background(c(t.sidebar)).align(ChildAlignment::new(AlignX::Right, AlignY::Top)));
            let _nav = ui.element(&ElementDesc::new().id("srvset.nav".into()).width(Sizing::Fixed(240.0)).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding { left: 8, right: 16, top: 56, bottom: 16 }).child_gap(2).clip(Clip::vertical()));
            let mut first = true;
            for (heading, items) in GROUPS {
                let items: Vec<&(ServerPage, &str)> = items.iter().filter(|(p, _)| p.allowed(&g)).collect();
                if items.is_empty() {
                    continue;
                }
                if first {
                    ui.text(&g.name, &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 12, true) });
                } else {
                    let _gap = ui.element(&ElementDesc::new().width(Sizing::Grow).height(Sizing::Fixed(10.0)));
                    ui.text(&heading.to_uppercase(), &text(t, 11, true));
                }
                first = false;
                for (p, label) in items {
                    if self.settings_nav_item(ui, t, &format!("srvset.nav.{label}"), label, *p == page) && *p != page {
                        self.forms.server_settings = Some(ServerSettings { guild: guild.clone(), page: *p });
                        self.load_page(&g, *p);
                    }
                }
            }
        }
        // The page itself.
        {
            let _right = ui.element(&ElementDesc::new().id("srvset.right".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::LeftToRight));
            {
                let _body = ui.element(&ElementDesc::new().id("srvset.body".into()).width(Sizing::Fixed(680.0)).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding { left: 40, right: 24, top: 56, bottom: 40 }).child_gap(12).clip(Clip::vertical()));
                ui.text(page.title(), &text(t, 26, false));
                ui.text(page.blurb(), &text(t, 13, true));
                self.page_body(ui, t, &g, page);
                self.status(ui, t);
            }
            // The close button and its hint, at the top right.
            let _close = ui.element(&ElementDesc::new().id("srvset.closecol".into()).width(Sizing::Fixed(80.0)).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding { left: 0, right: 0, top: 48, bottom: 0 }).child_gap(4).align(ChildAlignment::new(AlignX::Center, AlignY::Top)));
            if icon_button(ui, t, &mut self.icons, "srvset.close", Icon::X, "X", false) {
                self.close_server_settings();
            }
            ui.text("ESC", &text(t, 11, true));
        }
    }

    fn page_body(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, page: ServerPage) {
        match page {
            ServerPage::Profile => {
                self.server_profile_body(ui, t, g);
                if button(ui, t, "srvset.save", "Save Changes", true) {
                    self.error = None;
                    if self.save_server_profile(g.id.clone()) {
                        self.notify(notify::Severity::Info, "Server profile saved.");
                    }
                }
            }
            ServerPage::Emoji => self.expressions_body(ui, t, g, Show::Emoji),
            ServerPage::Soundboard => self.expressions_body(ui, t, g, Show::Sounds),
            ServerPage::Roles => self.role_manager(ui, t, g),
            ServerPage::Invites => self.invite_body(ui, t, g),
            ServerPage::Access => self.applications_body(ui, t, g),
            ServerPage::Bans => self.bans_body(ui, t, g),
            ServerPage::Standby => self.standby_body(ui, t, g),
            ServerPage::Integrations => self.webhooks_body(ui, t, g),
        }
    }
}

impl ClientView {
    /// Invite links: how long and how many, who must apply, and the working ones.
    pub(super) fn invite_body(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap) {
        use client_model::app::{EXPIRY_CHOICES, USE_CHOICES};
        ui.text("Anyone with a link can join, with no admin online. Choose how long it works and how many people it admits.", &text(t, 13, true));
        let (expiry, uses) = (EXPIRY_CHOICES.get(self.forms.invite_expiry % EXPIRY_CHOICES.len()).copied().unwrap_or(("7 days", 604_800)), USE_CHOICES.get(self.forms.invite_uses % USE_CHOICES.len()).copied().unwrap_or(("No limit", 0)));
        {
            let _row = ui.element(&ElementDesc::new().id("invite.options".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if button(ui, t, "invite.expiry", &format!("Expires: {}", expiry.0), false) {
                self.forms.invite_expiry = (self.forms.invite_expiry + 1) % EXPIRY_CHOICES.len();
            }
            if button(ui, t, "invite.uses", &format!("Max uses: {}", uses.0), false) {
                self.forms.invite_uses = (self.forms.invite_uses + 1) % USE_CHOICES.len();
            }
            let grantable: Vec<&client_model::app::RoleSnap> = g.roles.iter().filter(|r| !r.is_everyone).collect();
            let role = if self.forms.invite_role == 0 { None } else { grantable.get(self.forms.invite_role - 1).copied() };
            if !grantable.is_empty() && button(ui, t, "invite.role", &format!("Role: {}", role.map_or("None", |r| r.name.as_str())), false) {
                self.forms.invite_role = (self.forms.invite_role + 1) % (grantable.len() + 1);
            }
            if button(ui, t, "invite.create", if self.forms.invite_approval { "Create link (applications)" } else { "Create link" }, true) && self.busy.is_none() {
                self.cmd(Command::CreateInvite { guild: g.id.clone(), expires_secs: expiry.1, max_uses: uses.1, requires_approval: self.forms.invite_approval, role: role.map(|r| r.id.clone()).unwrap_or_default() });
            }
        }
        if self.option_row(ui, t, "invite.approval", ("People must apply and be accepted", Some("They answer the server's questions, and someone who admits members lets them in")), self.forms.invite_approval, typography::OptionKind::Checkbox) {
            self.forms.invite_approval = !self.forms.invite_approval;
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        if g.invites.is_empty() {
            ui.text("No working links yet.", &text(t, 13, true));
        }
        for i in &g.invites {
            ui.text(&format!("{}  ({}, by {})", if i.expires_at.is_none() { "Permanent link" } else { "Link" }, i.describe(now), i.created_by), &text(t, 13, false));
            let _row = ui.element(&ElementDesc::new().id(format!("invite.row.{}", i.id)).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if let Some(l) = &i.link {
                let id = format!("form.invite.{}", i.id);
                let st = self.inputs.fields.entry(id.clone()).or_default();
                if st.text() != *l {
                    st.set_text(l);
                }
                let style = TextInputStyle { idle: c(t.surface), hovered: c(t.surface), focused: c(t.surface), text_color: c(t.text), border_idle: c(t.divider), border_focused: c(t.accent), read_only: true, ..TextInputStyle::default() };
                ui.text_field(&ElementDesc::new().id(id).width(Sizing::Grow).height(Sizing::Fixed(34.0)).padding(Padding::symmetric(10, 6)), &style, st, "", true);
            } else {
                ui.text("(made on another device)", &text(t, 12, true));
            }
            if let Some(l) = &i.link
                && button(ui, t, &format!("invite.copy.{}", i.id), "Copy", false)
            {
                typography::copy_text(ui, l);
            }
            if i.can_revoke && button(ui, t, &format!("invite.revoke.{}", i.id), "Revoke", false) {
                self.cmd(Command::RevokeInvite { guild: g.id.clone(), invite: i.id.clone() });
            }
        }
        ui.text("Copy puts a link on your clipboard. Share it anywhere: with no limit and no expiry it keeps bringing people in until you revoke it.", &text(t, 12, true));
    }

    /// Incoming webhooks of the server.
    pub(super) fn webhooks_body(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap) {
        ui.text("A webhook lets a script post plain text into a channel. Its posts are not signed or encrypted, so everyone sees them marked as unverified. Anyone with the URL can post: keep it secret, and revoke it if it leaks.", &text(t, 13, true));
        let texts: Vec<&client_model::app::ChannelSnap> = g.channels.iter().filter(|ch| !ch.voice).collect();
        if texts.is_empty() {
            ui.text("This server has no text channel to post into.", &text(t, 13, true));
        } else {
            let Some(pick) = texts.get(self.forms.webhook_channel.checked_rem(texts.len()).unwrap_or(0)).copied() else { return };
            {
                let _row = ui.element(&ElementDesc::new().id("hook.options".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
                if button(ui, t, "hook.channel", &format!("Channel: {}", pick.name), false) {
                    self.forms.webhook_channel = (self.forms.webhook_channel + 1) % texts.len();
                }
            }
            self.field(ui, t, "form.hookname", "Name shown with its posts (for example Builds)", false);
            if button(ui, t, "hook.create", "Create webhook", true) && self.busy.is_none() {
                self.cmd(Command::CreateWebhook { guild: g.id.clone(), channel: pick.id.clone(), name: self.value("form.hookname") });
            }
        }
        if g.webhooks.is_empty() {
            ui.text("No webhooks yet.", &text(t, 13, true));
        }
        for w in &g.webhooks {
            let channel = g.channels.iter().find(|ch| ch.id == w.channel).map_or("a channel", |ch| ch.name.as_str());
            ui.text(&format!("{}  (posts in #{channel}, made by {})", w.name, w.created_by), &text(t, 13, false));
            let _row = ui.element(&ElementDesc::new().id(format!("hook.row.{}", w.id)).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if let Some(l) = &w.url {
                let id = format!("form.hook.{}", w.id);
                let st = self.inputs.fields.entry(id.clone()).or_default();
                if st.text() != *l {
                    st.set_text(l);
                }
                let style = TextInputStyle { idle: c(t.surface), hovered: c(t.surface), focused: c(t.surface), text_color: c(t.text), border_idle: c(t.divider), border_focused: c(t.accent), read_only: true, ..TextInputStyle::default() };
                ui.text_field(&ElementDesc::new().id(id).width(Sizing::Grow).height(Sizing::Fixed(34.0)).padding(Padding::symmetric(10, 6)), &style, st, "", true);
            } else {
                ui.text("(made on another device)", &text(t, 12, true));
            }
            if w.can_revoke && button(ui, t, &format!("hook.revoke.{}", w.id), "Revoke", false) {
                self.cmd(Command::RevokeWebhook { guild: g.id.clone(), webhook: w.id.clone() });
            }
        }
        ui.text("Select the URL and copy it (Ctrl+C). Scripts must trust this server's certificate: see docs/webhooks.md.", &text(t, 12, true));
    }

    /// People banned from the server, with a button to let each back in.
    pub(super) fn bans_body(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap) {
        if !g.banned.is_empty() {
            ui.text("Banned", &text(t, 15, false));
            for b in &g.banned {
                let _row = ui.element(&ElementDesc::new().id(format!("ban.row.{}", b.account)).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                ui.text(&if b.name.is_empty() { short(&b.account) } else { b.name.clone() }, &text(t, 14, false));
                if button(ui, t, &format!("unban.{}", b.account), "Unban", false) {
                    self.cmd(Command::Unban { guild: g.id.clone(), member: b.account.clone() });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_page_is_listed_once() {
        let listed: Vec<ServerPage> = GROUPS.iter().flat_map(|(_, items)| items.iter().map(|(p, _)| *p)).collect();
        for page in [ServerPage::Profile, ServerPage::Emoji, ServerPage::Soundboard, ServerPage::Roles, ServerPage::Invites, ServerPage::Access, ServerPage::Bans, ServerPage::Integrations] {
            assert_eq!(listed.iter().filter(|p| **p == page).count(), 1, "{page:?}");
        }
    }

    #[test]
    fn a_page_is_listed_only_for_someone_who_may_use_it() {
        let owner = GuildSnap { my_permissions: perm::ADMINISTRATOR, ..Default::default() };
        let nobody = GuildSnap::default();
        assert!(GROUPS.iter().flat_map(|(_, i)| i.iter()).all(|(p, _)| p.allowed(&owner)));
        assert!(GROUPS.iter().flat_map(|(_, i)| i.iter()).all(|(p, _)| !p.allowed(&nobody)));
        let admitter = GuildSnap { my_permissions: perm::ADMIT_MEMBERS, ..Default::default() };
        assert!(ServerPage::Access.allowed(&admitter) && !ServerPage::Roles.allowed(&admitter));
    }
}

impl ClientView {
    /// The standby servers: up to four links, in the order to try. An administrator's computer that finds the server gone for a week puts the community up on the first that
    /// answers, and members who come back later are taken there.
    pub(super) fn standby_body(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap) {
        ui.text("Give the links of servers that could host this community (a server link is what you copy when you add a server). If this community's server stops answering for a week, an administrator's computer puts it up on the first one that answers, from its own copy of the community's history, and tells the members; people who were away are taken there when they come back, without anyone having to find them. The new server must accept your members' identity servers. What is only on the old server (the messages it kept) is not carried over: everyone keeps what they had read.", &text(t, 13, true));
        for i in 0..client_model::app::MAX_FALLBACKS {
            let id = format!("standby.{i}.{}", g.id);
            if !self.inputs.fields.contains_key(&id) {
                self.set_field(&id, g.fallbacks.get(i).map_or("", String::as_str));
            }
            self.field(ui, t, &id, &format!("Standby server {} (a server link)", i + 1), false);
        }
        if button(ui, t, &format!("standby.save.{}", g.id), "Save the list", true) {
            let links: Vec<String> = (0..client_model::app::MAX_FALLBACKS).map(|i| self.value(&format!("standby.{i}.{}", g.id)).trim().to_owned()).filter(|l| !l.is_empty()).collect();
            self.cmd(Command::SetFallbacks { guild: g.id.clone(), links });
            self.notify(notify::Severity::Info, "Standby servers saved.");
        }
        if g.fallbacks.is_empty() {
            ui.text("None listed: if this server goes away, the community can only be found again by someone who knows where it went.", &TextStyle { color: c(t.danger), font_size: 12, ..TextStyle::default() });
        }
    }
}

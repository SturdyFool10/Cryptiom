//! Profiles: the avatar, the editor in Settings, and the card that opens when you click a member.

use client_model::app::{CardSnap, GuildSnap, MemberSnap, accent_for, perm};

use super::*;

/// `0xRRGGBB` as a theme color.
pub(super) fn rgb(v: u32) -> Rgba {
    [((v >> 16) & 0xFF) as f32 / 255.0, ((v >> 8) & 0xFF) as f32 / 255.0, (v & 0xFF) as f32 / 255.0, 1.0]
}

/// A color as the engine takes it.
pub(super) fn rgb_vec(v: Rgba) -> Vec4 {
    Vec4::new(v[0], v[1], v[2], v[3])
}

impl ClientView {
    /// The color a person's name is drawn in: that of their highest colored role in the server being looked at, else the
    /// one they chose for their profile, else one made from their account.
    pub(super) fn person_color(&self, account: &str) -> Rgba {
        self.person_color_in(self.guild_in_view().as_deref().unwrap_or(""), account)
    }

    /// The server whose people are on screen: the one open, and none on the home pages, in settings or in a direct conversation (where nobody has a role).
    pub(super) fn guild_in_view(&self) -> Option<String> {
        match &self.shell.here {
            Destination::Server(id) | Destination::Channel { server: id, .. } => Some(id.clone()),
            _ => None,
        }
    }

    /// The color a person's name is drawn in within server `gid` (none: no server, so no role): that of their highest colored role there, else the one they chose for their
    /// profile, else one made from their account.
    pub(super) fn person_color_in(&self, gid: &str, account: &str) -> Rgba {
        let role = self.snapshot.guild(gid).and_then(|g| g.members.iter().find(|m| m.account == account)).map_or(0, |m| m.color);
        if role != 0 {
            return rgb(role);
        }
        rgb(accent_for(account, self.find_member(account).and_then(|m| m.card.as_ref()).map_or(0, |c| c.accent)))
    }

    /// A round picture of someone: their avatar if they have one and it has loaded, otherwise their initials on their color.
    pub(super) fn avatar(&self, ui: &mut Ui<'_>, id: &str, account: &str, name: &str, card: Option<&CardSnap>, size: f32) {
        self.avatar_shaped(ui, id, account, name, card, size, size / 2.0);
    }

    /// Like [`avatar`](Self::avatar) with a chosen corner radius (half the size is a circle; the rail button glides between a
    /// circle and a rounded square).
    #[allow(clippy::too_many_arguments)] // a picture, who it is of, and its shape
    pub(super) fn avatar_shaped(&self, ui: &mut Ui<'_>, id: &str, account: &str, name: &str, card: Option<&CardSnap>, size: f32, radius: f32) {
        let shown = card.and_then(|c| c.avatar.as_deref()).and_then(|a| self.media.images.get(&format!("avatar.{a}")));
        let round = CornerRadius::all(radius);
        if let Some(img) = shown {
            // Scaled to cover the square and cropped from the middle: a picture that is not square is not stretched.
            let (w, h) = img.size();
            ui.image_fitted(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(size)).height(Sizing::Fixed(size)).corner_radius(round), img.texture(), sturdy::ui::ImageSampling::Linear, sturdy::ui::ImageFit::Cover, Vec2::new(0.5, 0.5), Vec2::new(w as f32, h as f32));
            return;
        }
        let color = rgb(accent_for(account, card.map_or(0, |c| c.accent)));
        let _disc = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(size)).height(Sizing::Fixed(size)).background(c(color)).corner_radius(round).align(ChildAlignment::center()));
        ui.text(&initials(name), &TextStyle { color: Vec4::new(1.0, 1.0, 1.0, 1.0), font_size: (size * 0.42).max(10.0) as u16, ..TextStyle::default() });
    }

    /// Settings > your profile: what you show other people in every server you are in.
    pub(super) fn profile_editor(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let account_card = self.snapshot.my_card.clone();
        let guild_persona = self.profile.profile_guild.as_deref().and_then(|id| self.snapshot.guild(id)).and_then(|g| g.members.iter().find(|m| m.is_me)).and_then(|m| m.card.as_deref().cloned());
        let editing_persona = self.profile.profile_guild.is_some();
        let card = guild_persona.clone().unwrap_or_else(|| account_card.clone());
        // The fields start from the selected public card, once; after that they are the person's to edit.
        if !self.profile.card_loaded && !self.snapshot.handle.is_empty() {
            self.profile.card_loaded = true;
            self.profile.card_accent = card.accent;
            for (id, value) in [("card.name", card.display_name.clone()), ("card.status", card.status_text.clone()), ("card.about", card.about.clone()), ("card.clan", card.clan_tag.clone())] {
                self.inputs.fields.entry(id.to_owned()).or_default().set_text(&value);
            }
        }
        ui.text(if editing_persona { "Your persona in this server" } else { "Your profile" }, &text(t, 22, false));
        ui.text(if editing_persona { "This public persona changes how other members see you in this server. Your original username remains your identity anchor; this does not change your account. The server can read these fields." } else { "This is what other people see in the servers you are in. It is not secret: the servers can read it. Leave anything empty to show nothing." }, &text(t, 13, true));
        let me_account = "me";
        let shown_name = { let n = self.value("card.name"); if n.trim().is_empty() { self.snapshot.handle.clone() } else { n } };
        {
            let _row = ui.element(&ElementDesc::new().id("card.preview".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::all(12)).child_gap(14).background(c(t.raised)).corner_radius(CornerRadius::all(10.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            let preview = CardSnap { accent: self.profile.card_accent, avatar: card.avatar.clone(), ..card.clone() };
            self.avatar(ui, "card.preview.avatar", me_account, &shown_name, Some(&preview), 72.0);
            let _col = ui.element(&ElementDesc::new().id("card.preview.text".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(2));
            ui.text(&shown_name, &text(t, 20, false));
            ui.text(&format!("@{}", self.snapshot.handle), &text(t, 13, true));
            let status = self.value("card.status");
            if !status.trim().is_empty() {
                ui.text(&status, &text(t, 14, false));
            }
        }
        self.field(ui, t, "card.name", "Display name (shown instead of your username)", false);
        self.field(ui, t, "card.status", "Status line, like \"working on the map\"", false);
        self.field(ui, t, "card.about", "About me", false);
        self.field(ui, t, "card.clan", "Clan tag: up to 6 letters or digits, shown in a box after your name", false);
        let tag = self.value("card.clan");
        if !tag.is_empty() && !valid_clan_tag(&tag) {
            ui.text("A clan tag is at most 6 letters or digits, with no spaces.", &TextStyle { color: c(t.danger), font_size: 12, ..TextStyle::default() });
        }
        ui.text("Profile color", &text(t, 13, false));
        {
            let _row = ui.element(&ElementDesc::new().id("card.color.row".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(12).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            let shown = rgb(accent_for("me", self.profile.card_accent));
            {
                let _swatch = ui.element(&ElementDesc::new().id("card.color.swatch".into()).width(Sizing::Fixed(40.0)).height(Sizing::Fixed(40.0)).background(c(shown)).corner_radius(CornerRadius::all(10.0)).border(Border::all(c(t.divider), 1)));
            }
            if button(ui, t, "card.color.change", "Change Color", false) && self.profile.color_dialog.is_none() {
                let start = rgb(accent_for("me", self.profile.card_accent));
                self.profile.color_dialog = Some(super::ColorDialog { state: sturdy::widgets::ColorPickerState::new(), color: Vec4::new(start[0], start[1], start[2], 1.0), target: super::typography::ColorTarget::Profile });
            }
            ui.text(if self.profile.card_accent == 0 { "Automatic" } else { "Chosen" }, &text(t, 12, true));
        }
        self.field(ui, t, "card.avatar", "Picture: the path of a PNG, JPEG, GIF or WebP file (up to 192 KiB)", false);
        {
            let _row = ui.element(&ElementDesc::new().id("card.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if button(ui, t, "card.save", "Save profile", true) && self.busy.is_none() {
                self.error = None;
                let avatar_path = self.value("card.avatar");
                self.cmd(Command::SaveCard { display_name: self.value("card.name"), status_text: self.value("card.status"), about: self.value("card.about"), accent: self.profile.card_accent, clan_tag: self.value("card.clan"), avatar_path, clear_avatar: false });
                self.clear("card.avatar");
            }
            if card.avatar.is_some() && button(ui, t, "card.avatar.clear", "Remove my picture", false) && self.busy.is_none() {
                self.cmd(Command::SaveCard { display_name: self.value("card.name"), status_text: self.value("card.status"), about: self.value("card.about"), accent: self.profile.card_accent, clan_tag: self.value("card.clan"), avatar_path: String::new(), clear_avatar: true });
            }
        }
        if let Some(guild) = self.profile.profile_guild.clone() {
            let _row = ui.element(&ElementDesc::new().id("persona.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if button(ui, t, "persona.save", "Save persona for this server", true) && self.busy.is_none() {
                self.cmd(Command::SaveGuildPersona { guild, display_name: self.value("card.name"), status_text: self.value("card.status"), about: self.value("card.about"), accent: self.profile.card_accent, clan_tag: self.value("card.clan") });
            }
            if guild_persona.is_some() && button(ui, t, "persona.clear", "Remove server persona", false) && self.busy.is_none() {
                self.cmd(Command::ClearGuildPersona { guild: self.profile.profile_guild.clone().unwrap_or_default() });
            }
        }
        self.status(ui, t);
    }

    /// The color picker, over everything. "Use this color" sets the profile color; nothing is saved until Save profile.
    pub(super) fn color_body(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let Some(dialog) = self.profile.color_dialog.as_mut() else { return };
        let target = dialog.target;
        let alpha = matches!(target, super::typography::ColorTarget::Text(slot) if slot.has_alpha());
        ui.text(match target { super::typography::ColorTarget::Profile => "Profile color".to_owned(), super::typography::ColorTarget::Text(slot) => slot.label().to_owned(), super::typography::ColorTarget::Theme(super::typography::ThemeColor::Seed(i)) => format!("Theme color {}", i + 1), super::typography::ColorTarget::Theme(super::typography::ThemeColor::Slot(slot)) => slot.label().to_owned(), super::typography::ColorTarget::Role(_) => "Role color".to_owned() }.as_str(), &text(t, 18, false));
        let config = sturdy::widgets::ColorPickerConfig { show_color_space_dropdown: false, show_alpha: alpha, show_preview: true, ..Default::default() };
        let result = ui.color_picker("color.picker", &ElementDesc::new().id("color.picker.box".into()).width(Sizing::Grow), &config, &sturdy::widgets::ColorPickerStyle::default(), &mut dialog.state, dialog.color, None, true);
        dialog.color = result.color;
        let chosen = dialog.color;
        // None: nothing chosen yet. Some(None): cancelled. Some(Some(v)): chosen (for the profile 0 is automatic; for text `v` is RGBA).
        let mut done: Option<Option<u32>> = None;
        let mut theme_default = false;
        {
            let _row = ui.element(&ElementDesc::new().id("color.buttons".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if button(ui, t, "color.use", "Use this color", true) {
                let channel = |v: f32| (v.clamp(0.0, 1.0) * 255.0).round() as u32;
                // For a profile color 0 means "pick for me", so a chosen pure black is nudged to the nearest value that is not 0.
                done = Some(Some(if matches!(target, super::typography::ColorTarget::Profile) { ((channel(chosen.x) << 16) | (channel(chosen.y) << 8) | channel(chosen.z)).max(1) } else { super::typography::pack(chosen) }));
            }
            if !matches!(target, super::typography::ColorTarget::Theme(_) | super::typography::ColorTarget::Role(_)) && button(ui, t, "color.auto", if matches!(target, super::typography::ColorTarget::Profile) { "Automatic" } else { "Theme default" }, false) {
                done = Some(Some(0));
                theme_default = true;
            }
            if button(ui, t, "color.cancel", "Cancel", false) {
                done = Some(None);
            }
        }
        if let Some(outcome) = done {
            if let Some(v) = outcome {
                match target {
                    super::typography::ColorTarget::Profile => self.profile.card_accent = v,
                    super::typography::ColorTarget::Text(slot) => {
                        self.settings.set_color(slot, if theme_default { None } else { Some(v) });
                        self.save_settings();
                    }
                    super::typography::ColorTarget::Theme(which) => self.apply_theme_color(which, client_model::theme::Color { r: (v >> 24) as u8, g: (v >> 16) as u8, b: (v >> 8) as u8, a: 255 }),
                    // The picked color is red, green, blue and alpha, from the top.
                    super::typography::ColorTarget::Role(i) => {
                        if let Some(edit) = self.forms.role_edit.as_mut() {
                            edit.set_color(i, v >> 8);
                        }
                    }
                }
            }
            self.profile.color_dialog = None;
        }
    }

    /// A profile card's content: color banner with the picture over it, names, status, about and roles. `extra` adds whatever
    /// the caller offers underneath (buttons for a member; nothing for your own).
    pub(super) fn card_body(&mut self, ui: &mut Ui<'_>, t: &Theme, who: &CardInfo, extra: impl FnOnce(&mut Self, &mut Ui<'_>)) {
        let accent = rgb(accent_for(&who.account, who.card.accent));
        {
            let _banner = ui.element(&ElementDesc::new().id("profilecard.banner".into()).width(Sizing::Grow).height(Sizing::Fixed(64.0)).background(c(accent)).corner_radius(CornerRadius { top_left: 10.0, top_right: 10.0, bottom_left: 0.0, bottom_right: 0.0 }));
            let mut f = Floating::new(FloatTarget::Parent);
            f.element_attach_point = AttachPoint::LeftCenter;
            f.parent_attach_point = AttachPoint::LeftBottom;
            f.offset = Vec2::new(16.0, 0.0);
            f.z_index = UiLayer::Popover.z(110);
            let _ring = ui.element(&ElementDesc::new().id("profilecard.ring".into()).width(Sizing::Fixed(76.0)).height(Sizing::Fixed(76.0)).background(c(t.raised)).corner_radius(CornerRadius::all(38.0)).align(ChildAlignment::center()).floating(Some(f)));
            self.avatar_with_status(ui, t, "profilecard.avatar", &who.account, &who.name, Some(&who.card), 64.0, who.status, t.raised, 32.0, 1450);
        }
        let _body = ui.element(&ElementDesc::new().id("profilecard.body".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding { left: 16, right: 16, top: 44, bottom: 14 }).child_gap(6));
        // In a server their name is as the server draws it (their role's color or moving gradient and glow, the role's icon, the clan tag); elsewhere it is plain.
        match self.guild_in_view().filter(|g| who.account != "me" && self.snapshot.guild(g).is_some_and(|g| g.members.iter().any(|m| m.account == who.account))) {
            Some(gid) => {
                let look = self.name_look(&who.account, &gid, t.text);
                self.name_plate(ui, t, "profilecard.plate", &gid, &who.name, 20, &look);
            }
            None => ui.text(&who.name, &text(t, 20, false)),
        }
        if let Some(handle) = &who.handle {
            ui.text(&format!("@{handle}"), &text(t, 13, true));
        }
        let sub = [Some("Owner".to_owned()).filter(|_| who.owner), who.status.map(|s| s.label().to_owned())].into_iter().flatten().collect::<Vec<_>>().join("  -  ");
        if !sub.is_empty() {
            ui.text(&sub, &text(t, 13, true));
        }
        if !who.card.status_text.is_empty() {
            ui.text(&who.card.status_text, &text(t, 14, false));
        }
        if !who.card.about.is_empty() {
            ui.text("ABOUT ME", &text(t, 11, true));
            ui.text(&who.card.about, &text(t, 14, false));
        }
        if !who.roles.is_empty() {
            ui.text("ROLES", &text(t, 11, true));
            ui.text(&who.roles.join(", "), &text(t, 13, false));
        }
        extra(self, ui);
    }

    /// A field and buttons to set or clear what the server calls someone.
    pub(super) fn nickname_editor(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, account: &str) {
        let field = format!("nick.{}.{}", g.id, account);
        let current = g.members.iter().find(|m| m.account == account).and_then(|m| m.nickname.clone());
        if !self.inputs.fields.contains_key(&field) {
            self.set_field(&field, current.as_deref().unwrap_or(""));
        }
        ui.text("Nickname in this server", &text(t, 12, true));
        self.field(ui, t, &field, "Nickname (empty to clear)", false);
        if button(ui, t, &format!("{field}.save"), "Set nickname", false) {
            let nickname = self.value(&field).trim().to_owned();
            self.cmd(Command::SetNickname { guild: g.id.clone(), member: account.to_owned(), nickname });
        }
    }

    /// Kick, ban and role buttons for someone you may moderate in guild `g`.
    pub(super) fn moderation_actions(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, account: &str, roles: Vec<String>) {
        {
            let _row = ui.element(&ElementDesc::new().id(format!("member.mod.{account}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6));
            if g.can(perm::KICK) && button(ui, t, &format!("member.kick.{account}"), "Kick", false) {
                self.cmd(Command::Kick { guild: g.id.clone(), member: account.to_owned() });
                self.overlays.person_card = None;
            }
            if g.can(perm::BAN) && button(ui, t, &format!("member.ban.{account}"), "Ban", false) {
                self.cmd(Command::Ban { guild: g.id.clone(), member: account.to_owned() });
                self.overlays.person_card = None;
            }
        }
        // The owner can hand the server to another member (and cannot leave until they have).
        let heir = g.members.iter().find(|m| m.account == account && !m.is_me && !m.is_owner);
        if g.is_owner && let Some(heir) = heir {
            let (message, command) = (format!("Hand \"{}\" over to {}? They become its owner and you become an ordinary member. This cannot be undone by you.", g.name, heir.name), Command::TransferGuild { guild: g.id.clone(), member: account.to_owned() });
            if button(ui, t, &format!("member.owner.{account}"), "Make owner", false) {
                self.ask(message, command);
                self.overlays.person_card = None;
            }
        }
        if g.can(perm::MODERATE_MEMBERS) {
            let until = g.members.iter().find(|m| m.account == account).and_then(|m| m.timed_out_until);
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX));
            let left = until.filter(|u| *u > now).map(|u| (u - now) / 1_000_000);
            ui.text(&match left { Some(s) => format!("Timed out for another {}", client_model::app::duration_words(s)), None => "Timeout: no sending, reacting or speaking for".to_owned() }, &text(t, 12, true));
            let _row = ui.element(&ElementDesc::new().id(format!("member.timeout.{account}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6));
            for (label, secs) in [("1m", 60u64), ("10m", 600), ("1h", 3600), ("1d", 86_400), ("1w", 604_800)] {
                if chip_button(ui, t, &format!("member.timeout.{account}.{secs}"), label, false) {
                    self.cmd(Command::Timeout { guild: g.id.clone(), member: account.to_owned(), secs });
                }
            }
            if left.is_some() && button(ui, t, &format!("member.timeout.{account}.end"), "End timeout", true) {
                self.cmd(Command::EndTimeout { guild: g.id.clone(), member: account.to_owned() });
            }
        }
        let member = g.members.iter().find(|m| m.account == account);
        if g.can(perm::MANAGE_ROLES) && let Some(member) = member {
            for r in g.roles.iter().filter(|r| !r.is_everyone) {
                let has = roles.contains(&r.name);
                // Only the roles you could give or take away (below your own highest role).
                if !(if has { r.may_take(member) } else { r.may_give(member) }) {
                    continue;
                }
                if button(ui, t, &format!("member.role.{account}.{}", r.id), &format!("{} {}", if has { "Remove role" } else { "Give role" }, r.name), has) {
                    self.cmd(Command::SetRole { guild: g.id.clone(), member: account.to_owned(), role: r.id.clone(), assign: !has });
                }
            }
        }
    }

    /// The account button at the bottom of the rail: your own picture with your status, which glides between a circle and a
    /// rounded square like the other rail buttons. Hovering it opens your full profile beside it.
    pub(super) fn account_button(&mut self, ui: &mut Ui<'_>, t: &Theme) -> bool {
        let id = "rail.account";
        let selected = matches!(self.shell.here, Destination::Settings(_) | Destination::Profile);
        let hovered = ui.hovered(id);
        let radius = layout::glide(ui, "rail.account.corner", if selected || hovered { 16.0 } else { ICON / 2.0 });
        let card = self.snapshot.my_card.clone();
        let name = if card.display_name.is_empty() { self.snapshot.handle.clone() } else { card.display_name.clone() };
        let status = Some(self.snapshot.status);
        {
            let _b = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(ICON)).height(Sizing::Fixed(ICON)).background(c(if selected { t.accent } else { Rgba::default() })).corner_radius(CornerRadius::all(radius)).align(ChildAlignment::new(AlignX::Left, AlignY::Top)).cursor(HAND));
            self.avatar_box(ui, "rail.account.avatar", "me", &name, Some(&card), ICON, radius);
        }
        // Outside the button, which has a rounded shape of its own: the dot must not be part of what that clips.
        layout::status_dot(ui, t, "rail.account.avatar", ICON, status, t.rail, 50);
        // In a call: a green mark on the picture, so it can be seen from any page that this button is where the call is run.
        if self.calls.call.is_some() {
            let badge = overlay(FloatTarget::Element(id.to_owned()), AttachPoint::RightTop, Vec2::new(2.0, -2.0), UiLayer::Popover.z(5));
            let _b = ui.element(&ElementDesc::new().id("rail.account.call".into()).width(Sizing::Fixed(16.0)).height(Sizing::Fixed(16.0)).background(c(t.success)).border(Border::all(c(t.rail), 2)).corner_radius(CornerRadius::all(8.0)).align(ChildAlignment::center()).floating(Some(badge)));
            self.icons.draw(ui, "rail.account.call.icon", Icon::Volume, t.rail, 9.0);
        }
        // Your card stays up for a moment after the pointer leaves, so it can be crossed over to without it closing.
        let now = std::time::Instant::now();
        if hovered || ui.hovered("accountcard") {
            self.panels.account_card_until = Some(now + std::time::Duration::from_millis(250));
        }
        if self.panels.account_card_until.is_some_and(|until| now < until) {
            self.account_card(ui, t, &name, card);
        }
        ui.clicked(id)
    }

    /// Your full profile in a rounded box that opens over the panel beside the rail, with a small "<" on its left edge joining
    /// it to the account button.
    fn account_card(&mut self, ui: &mut Ui<'_>, t: &Theme, name: &str, card: CardSnap) {
        let who = CardInfo { account: "me".into(), name: name.to_owned(), handle: Some(self.snapshot.handle.clone()), card, status: Some(self.snapshot.status), roles: vec![], owner: false };
        let mut floating = Floating::new(FloatTarget::Element("rail.account".into()));
        floating.element_attach_point = AttachPoint::LeftBottom;
        floating.parent_attach_point = AttachPoint::RightBottom;
        floating.offset = Vec2::new(16.0, 0.0);
        floating.z_index = UiLayer::Popover.z(0);
        {
            let _card = ui.element(&ElementDesc::new().id("accountcard".into()).width(Sizing::Fixed(300.0)).height(Sizing::Fit).direction(Direction::TopToBottom).background(c(t.raised)).corner_radius(CornerRadius::all(12.0)).border(Border::all(c(t.divider), 1)).floating(Some(floating)));
            self.card_body(ui, t, &who, |me, ui| me.account_bar(ui, t));
        }
        let mut arrow = Floating::new(FloatTarget::Element("rail.account".into()));
        arrow.element_attach_point = AttachPoint::LeftCenter;
        arrow.parent_attach_point = AttachPoint::RightCenter;
        arrow.offset = Vec2::new(5.0, 0.0);
        arrow.z_index = UiLayer::Popover.z(10);
        arrow.capture_pointer = false;
        let _a = ui.element(&ElementDesc::new().id("accountcard.arrow".into()).width(Sizing::Fixed(12.0)).height(Sizing::Fixed(20.0)).floating(Some(arrow)));
        self.icons.draw(ui, "accountcard.arrow.icon", Icon::TriangleLeft, t.raised, 20.0);
    }
}

impl ClientView {
    /// Mute: the microphone off. Muting while deafened ends the deafening, as in other chat apps.
    pub(super) fn toggle_mute(&mut self) {
        if self.calls.pref_deafened {
            self.calls.pref_deafened = false;
            self.calls.pref_muted = false;
        } else {
            self.calls.pref_muted = !self.calls.pref_muted;
        }
        self.apply_call_prefs();
    }

    /// Deafen: hear nothing, which also mutes you.
    pub(super) fn toggle_deafen(&mut self) {
        self.calls.pref_deafened = !self.calls.pref_deafened;
        self.calls.pref_muted = self.calls.pref_deafened;
        self.apply_call_prefs();
    }

    /// Tells the call you are in (if any) what the buttons say; calls you join later start the same way.
    pub(super) fn apply_call_prefs(&mut self) {
        if self.calls.call.is_some() {
            self.cmd(Command::SetCallState { muted: self.calls.pref_muted, deafened: self.calls.pref_deafened, live: self.calls.pref_live, priority: self.calls.pref_priority });
        }
    }

    /// The bar under your profile in the hover card: game activity, mute, deafen and settings, as icons.
    fn account_bar(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        {
            let _line = ui.element(&ElementDesc::new().id("accountbar.line".into()).width(Sizing::Grow).height(Sizing::Fixed(1.0)).background(c(t.divider)));
        }
        // In a call: where, and a way out. Mute and deafen below are the call's as well. This is how the call is run from a page with no navigation panel
        // (settings, the inbox), where the call bar is not shown.
        if let Some(call) = self.calls.call.clone() {
            let (guild, channel) = self.snapshot.guild(&call.guild).map(|g| (g.name.clone(), g.channels.iter().find(|c| c.id == call.channel).map(|c| c.name.clone()).unwrap_or_default())).unwrap_or_default();
            let _row = ui.element(&ElementDesc::new().id("accountbar.call".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::symmetric(10, 6)).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            {
                let _text = ui.element(&ElementDesc::new().id("accountbar.call.text".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).clip(Clip::horizontal()));
                ui.text(&format!("Connected to {channel}"), &TextStyle { color: c(t.success), font_size: 13, ..TextStyle::default() });
                let lasted = self.call_lasted().map(|secs| format!("  -  {}", super::previews::clock_text(secs))).unwrap_or_default();
                if !guild.is_empty() || !lasted.is_empty() {
                    ui.text(&format!("{guild}{lasted}"), &text(t, 12, true));
                }
            }
            if button(ui, t, "accountbar.leave", "Leave", false) {
                self.cmd(Command::LeaveCall);
            }
        }
        {
            let _row = ui.element(&ElementDesc::new().id("accountbar".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).align(ChildAlignment::new(AlignX::Center, AlignY::Center)));
            let game = if self.calls.pref_game_activity { Icon::Gamepad } else { Icon::GamepadOff };
            if bar_tool(ui, t, &mut self.icons, "accountbar.game", game, !self.calls.pref_game_activity) {
                self.calls.pref_game_activity = !self.calls.pref_game_activity;
            }
            if bar_tool(ui, t, &mut self.icons, "accountbar.mic", Icon::microphone(self.calls.pref_muted), self.calls.pref_muted) {
                self.toggle_mute();
            }
            if bar_tool(ui, t, &mut self.icons, "accountbar.deafen", Icon::headphones(self.calls.pref_deafened), self.calls.pref_deafened) {
                self.toggle_deafen();
            }
            if bar_tool(ui, t, &mut self.icons, "accountbar.settings", Icon::Settings, false) {
                self.act(Action::Go(Destination::Settings(client_model::SettingsPage::MyAccount)));
            }
        }
        // Other accounts kept on this computer. Switching locks this one and asks for the other's passphrase.
        let others: Vec<AccountEntry> = self.accounts.iter().filter(|a| a.id != self.current_account).cloned().collect();
        {
            let _line = ui.element(&ElementDesc::new().id("accountbar.accounts.line".into()).width(Sizing::Grow).height(Sizing::Fixed(1.0)).background(c(t.divider)));
        }
        {
            let _list = ui.element(&ElementDesc::new().id("accountbar.accounts".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(2).padding(Padding::all(6)));
            for a in &others {
                let id = format!("accountbar.switch.{}", a.id);
                if menu_row(ui, t, &mut self.icons, &id, Icon::User, &account_label(a)) {
                    self.cmd(Command::SwitchAccount { id: a.id.clone() });
                }
                if let Some(at) = self.right_click(ui, &id) {
                    self.open_menu(at, Self::account_entries(a));
                }
            }
            if menu_row(ui, t, &mut self.icons, "accountbar.add", Icon::UserPlus, "Add account") {
                self.cmd(Command::AddAccount);
            }
        }
    }
}

/// A full-width row with an icon and a label, for the account list in the hover card.
fn menu_row(ui: &mut Ui<'_>, t: &Theme, icons: &mut Icons, id: &str, icon: Icon, label: &str) -> bool {
    let hot = ui.hovered(id);
    {
        let _r = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fixed(30.0)).direction(Direction::LeftToRight).child_gap(8).padding(Padding::symmetric(8, 0)).background(c(if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
        icons.draw(ui, &format!("{id}.icon"), icon, t.text, 16.0);
        ui.text(label, &text(t, 14, false));
    }
    ui.clicked(id)
}

/// An icon button of the account bar: 34 pixels, tinted red when it is the "off" state of mute, deafen or game activity.
fn bar_tool(ui: &mut Ui<'_>, t: &Theme, icons: &mut Icons, id: &str, icon: Icon, off: bool) -> bool {
    let hot = ui.hovered(id);
    let fg = if off { t.danger } else { t.text };
    {
        let _b = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(38.0)).height(Sizing::Fixed(34.0)).background(c(if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
        icons.draw(ui, &format!("{id}.icon"), icon, fg, 20.0);
    }
    ui.clicked(id)
}

/// Everything a profile card shows about one person.
pub(super) struct CardInfo {
    account: String,
    name: String,
    /// The username, when it is worth showing next to the display name.
    handle: Option<String>,
    card: CardSnap,
    status: Option<client_model::app::Status>,
    roles: Vec<String>,
    owner: bool,
}

impl CardInfo {
    /// A card for `account` from what is known of them as a member (their card, status, roles), or just a name.
    pub(super) fn new(account: &str, name: &str, member: Option<&MemberSnap>) -> Self {
        Self { account: account.to_owned(), name: name.to_owned(), handle: None, card: member.and_then(|m| m.card.as_deref().cloned()).unwrap_or_default(), status: member.and_then(|m| m.status), roles: member.map(|m| m.roles.clone()).unwrap_or_default(), owner: member.is_some_and(|m| m.is_owner) }
    }
}

/// Whether a clan tag can be kept: nothing, or up to six letters or digits.
pub(super) fn valid_clan_tag(tag: &str) -> bool {
    tag.chars().count() <= constants::frontend::client::card::MAX_CLAN_TAG && tag.chars().all(char::is_alphanumeric)
}

//! Mentions: the member suggestions above the message box while an `@word` is being typed.

use client_model::app::{GuildSnap, MemberSnap, MessageSnap, perm};
use client_model::members::{self, Member};

use super::*;

use constants::frontend::ui::view::mentions::MAX_SUGGESTIONS;

/// How many roles the suggestions make room for.
const MAX_ROLE_SUGGESTIONS: usize = 3;

/// The names in a server and the accounts that go by them, for finding mentions in a text. Two people who go by the same name are told apart
/// (`Name #1a2b`, the last four digits of the account), so every entry names one person.
pub(super) fn roster(g: &GuildSnap) -> Vec<(String, String)> {
    members::disambiguate(&g.members.iter().map(|m| (member_label(m), m.account.clone())).collect::<Vec<_>>())
}

/// What a stored mention is called now: the person's name in this server, a role's name, `everyone` or `online`.
pub(super) fn label_of(g: &GuildSnap) -> impl Fn(&members::Target) -> String + '_ {
    let roster = roster(g);
    move |target| match target {
        members::Target::Account(a) => roster.iter().find(|(_, acc)| acc == members::current_account(&g.moved, a)).map_or_else(|| "unknown member".to_owned(), |(label, _)| label.clone()),
        members::Target::Role(id) => g.roles.iter().find(|r| r.id == *id).map_or_else(|| "unknown role".to_owned(), |r| r.name.clone()),
        members::Target::Everyone => "everyone".to_owned(),
        members::Target::Online => "online".to_owned(),
    }
}

/// The roles of a server that can be mentioned, as (name, hex role id).
pub(super) fn roles(g: &GuildSnap) -> Vec<(String, String)> {
    g.roles.iter().filter(|r| !r.is_everyone).map(|r| (r.name.clone(), r.id.clone())).collect()
}

/// The name a member goes by in this server: their server persona if they have one, otherwise their account name.
pub(super) fn member_label(m: &MemberSnap) -> String {
    m.card.as_ref().filter(|c| !c.display_name.is_empty()).map_or_else(|| m.name.clone(), |c| c.display_name.clone())
}

impl ClientView {
    /// A row of members matching the `@word` at the end of the message box; picking one completes the mention. Only this server's
    /// members are offered.
    pub(super) fn mention_strip(&mut self, ui: &mut Ui<'_>, t: &Theme, gid: &str) {
        let typed = self.value("composer.text");
        let Some((start, query)) = members::active_mention_query(&typed) else { return };
        let Some(guild) = self.snapshot.guild(gid) else { return };
        let told = roster(guild);
        let roster: Vec<Member> = guild.members.iter().zip(&told).map(|(m, (label, _))| Member { id: m.account.clone(), name: label.clone(), is_bot: false, online: m.status.is_some() }).collect();
        let mut found = members::mention_suggestions(&roster, query, MAX_SUGGESTIONS);
        // `@everyone` and `@online` for people who may use them, ahead of the members.
        if guild.can(perm::MENTION_EVERYONE) {
            let wanted = query.to_lowercase();
            let specials = ["everyone", "online"].into_iter().filter(|w| !wanted.is_empty() && w.starts_with(&wanted)).map(|w| Member { id: w.to_owned(), name: w.to_owned(), is_bot: false, online: true });
            found.splice(0..0, specials);
            found.truncate(MAX_SUGGESTIONS);
        }
        // The server's roles by name, after the members: mentioning one pings everyone who holds it, as `@online` pings the people online, and it is allowed to the same people
        // (`@everyone`, `@online` and roles are the group mentions: the text only becomes a mention for someone who may make them).
        let wanted = query.to_lowercase();
        let named: Vec<Member> = guild
            .roles
            .iter()
            .filter(|r| guild.can(perm::MENTION_EVERYONE) && !r.is_everyone && !wanted.is_empty() && r.name.to_lowercase().contains(&wanted))
            .take(MAX_ROLE_SUGGESTIONS)
            .map(|r| Member { id: r.id.clone(), name: r.name.clone(), is_bot: false, online: true })
            .collect();
        found.truncate(MAX_SUGGESTIONS.saturating_sub(named.len()));
        found.extend(named);
        if found.is_empty() {
            return;
        }
        let mut chosen = None;
        let guild = guild.clone();
        {
            let _row = ui.element(&ElementDesc::new().id("mention.strip".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::symmetric(16, 4)).child_gap(6).background(c(t.raised)));
            for (i, member) in found.iter().enumerate() {
                let id = format!("mention.pick.{i}");
                let hot = ui.hovered(&id) || i == 0;
                // A small picture and the name in the color the person has in the chat; `@everyone` and `@online` have neither.
                let person = guild.members.iter().find(|m| m.account == member.id);
                let color = person.map_or_else(|| c(t.text), |_| c(self.person_color_in(&guild.id, &member.id)));
                {
                    let _chip = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Fit).height(Sizing::Fixed(30.0)).direction(Direction::LeftToRight).padding(Padding::symmetric(8, 0)).child_gap(6).background(c(if hot { t.hover } else { t.surface })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
                    if let Some(p) = person {
                        self.avatar_box(ui, &format!("{id}.avatar"), &p.account, &member.name, p.card.as_deref(), 20.0, 10.0);
                    } else if let Some(r) = guild.roles.iter().find(|r| r.id == member.id) {
                        // A role has no picture: a dot as the role looks on a name.
                        self.role_dot(ui, &format!("{id}.dot"), 14.0, if r.color != 0 { profile::rgb(r.color) } else { t.text_muted }, &r.gradient, if r.color != 0 { r.bloom } else { 0 });
                    }
                    // A person or role with a gradient or a glow is drawn as its name is everywhere (per-pixel gradient, the glow); the rest in their color.
                    let target = if person.is_some() { members::Target::Account(member.id.clone()) } else { members::Target::Role(member.id.clone()) };
                    match self.mention_look(&guild, &target, [color.x, color.y, color.z, 1.0]) {
                        Some(look) => self.name_text(ui, &id, &format!("@{}", member.name), 14, None, &look),
                        None => ui.text(&format!("@{}", member.name), &TextStyle { color, font_size: 14, ..TextStyle::default() }),
                    }
                }
                if ui.clicked(&id) {
                    chosen = Some(member.name.clone());
                }
            }
        }
        if let Some(name) = chosen {
            let completed = members::complete_mention(&typed, start, &name);
            self.inputs.fields.entry("composer.text".to_owned()).or_default().set_text(&completed);
        }
    }

    /// Whether this message names you: its signed header says so (your account, a role you hold, or everyone), or the server pinged you
    /// for it (`@online`).
    pub(super) fn names_me(&self, m: &MessageSnap) -> bool {
        m.mentions_me
    }

    /// Tells the app which guilds are on screen (the one being viewed, and the one with the call you are in), so it looks at those all
    /// the time and hears about the rest by ping; and, when you are in a channel with pings you have not seen, that you have seen them.
    pub(super) fn sync_watch(&mut self) {
        let viewing = matches!(self.shell.here, Destination::Server(_) | Destination::Channel { .. });
        let mut want: Vec<String> = Vec::new();
        if let (true, Some((guild, _))) = (viewing, &self.selected) {
            want.push(guild.clone());
        }
        if let Some(call) = &self.calls.call {
            want.push(call.guild.clone());
        }
        want.sort();
        want.dedup();
        if self.history.watch_sent.as_ref() != Some(&want) {
            self.cmd(Command::Watch { guilds: want.clone() });
            self.history.watch_sent = Some(want);
        }
        if let (true, Some((guild, channel))) = (viewing, self.selected.clone()) {
            let unseen = self.snapshot.guild(&guild).and_then(|g| g.channels.iter().find(|c| c.id == channel)).is_some_and(|c| c.pings > 0);
            let recently = self.history.seen_asked.as_ref().is_some_and(|(g, c, at)| *g == guild && *c == channel && at.elapsed() < std::time::Duration::from_secs(2));
            if unseen && !recently {
                self.cmd(Command::SeenChannel { guild: guild.clone(), channel: channel.clone() });
                self.history.seen_asked = Some((guild, channel, std::time::Instant::now()));
            }
        }
    }

    /// The recent pings: who mentioned you, where, and when. Opening one goes to that channel, which is also what clears it.
    pub(super) fn ping_list(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let items: Vec<client_model::app::PingSnap> = self.snapshot.inbox.iter().take(50).cloned().collect();
        if items.is_empty() {
            return;
        }
        ui.text("Mentions", &text(t, 18, false));
        ui.text("What a server said was for you while you were not looking. It says where to look; the message is checked when you open it.", &text(t, 12, true));
        for (i, p) in items.iter().enumerate() {
            let id = format!("ping.{i}");
            let hot = ui.hovered(&id);
            {
                let _row = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::symmetric(10, 6)).background(c(if hot { t.hover } else { t.raised })).corner_radius(CornerRadius::all(8.0)).cursor(HAND));
                let who = if p.sender_name.is_empty() { short(&p.sender) } else { p.sender_name.clone() };
                ui.text(&format!("{who} {} in #{}", p.kind.says(), p.channel_name), &text(t, 14, false));
                ui.text(&format!("{}  \u{b7}  {}", p.guild_name, clock(p.at_micros)), &text(t, 12, true));
            }
            if ui.clicked(&id) {
                self.act(Action::Go(Destination::Channel { server: p.guild.clone(), channel: p.channel.clone() }));
            }
        }
    }
}

impl ClientView {
    /// The text as it is sent: the `@name` mentions typed in it turned into the stored form that names one person whatever they are called.
    pub(super) fn encode_mentions_in(&self, gid: &str, text: String) -> String {
        match self.snapshot.guild(gid) {
            Some(g) => members::encode_mentions(&text, &roster(g), &roles(g), g.can(perm::MENTION_EVERYONE)),
            None => text,
        }
    }

    /// A message's text as it is typed, for opening it to edit: each stored mention as `@name` again.
    pub(super) fn decode_mentions_in(&self, gid: &str, text: &str) -> String {
        match self.snapshot.guild(gid) {
            Some(g) => members::typed_mentions(text, &label_of(g)),
            None => text.to_owned(),
        }
    }
}

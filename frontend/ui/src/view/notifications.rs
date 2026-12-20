//! The notifications screen (the inbox): every message you have that names you, newest first, each with where it is, who sent it and what it says, with only the mentions that
//! name you standing out, so it is clear why it is here. The ones you have not seen are tinted in the success color with a bar down the left edge: the styling of a message that
//! names you in a channel, in the color of "new". Opening one goes to that message.

use cryptiom_client_model::app::{CardSnap, GuildSnap, clock};
use cryptiom_client_model::members::{self, Target};

use super::*;

/// The most notifications shown.
const MOST: usize = 40;
/// The most characters of a message shown here (it is opened in full where it was said).
const SHOWN_CHARS: usize = 600;

/// Whether a mention in a message of `g` names you: your account, a role you hold, or the whole channel (`@everyone`, `@online`).
pub(super) fn names_you(g: &GuildSnap, target: &Target) -> bool {
    let Some(me) = g.members.iter().find(|m| m.is_me) else { return false };
    match target {
        Target::Account(a) => members::current_account(&g.moved, a) == me.account,
        Target::Role(id) => g.roles.iter().any(|r| r.id == *id && me.roles.contains(&r.name)),
        Target::Everyone | Target::Online => true,
    }
}

/// One message that names you, where it is.
struct Notice {
    guild: String,
    channel: String,
    index: usize,
    at: i64,
    unread: bool,
}

impl ClientView {
    /// The messages that name you, newest first: from the channels this device has opened. Unread is a message this device has not shown you yet.
    fn notices(&self) -> Vec<Notice> {
        let mut out = Vec::new();
        for g in &self.snapshot.guilds {
            for c in &g.channels {
                let seen = self.seen.get(&c.id).copied().unwrap_or(c.messages.len());
                for (index, m) in c.messages.iter().enumerate() {
                    if m.mentions_me && !m.deleted && !m.mine {
                        out.push(Notice { guild: g.id.clone(), channel: c.id.clone(), index, at: m.at_micros, unread: index >= seen });
                    }
                }
            }
        }
        out.sort_by_key(|n| std::cmp::Reverse(n.at));
        out.truncate(MOST);
        out
    }

    /// Draws the screen. Returns whether there was anything to show.
    pub(super) fn notifications_screen(&mut self, ui: &mut Ui<'_>, t: &Theme) -> bool {
        let notices = self.notices();
        let unread = notices.iter().filter(|n| n.unread).count();
        let hints_left = self.snapshot.inbox.iter().any(|p| !notices.iter().any(|n| n.channel == p.channel));
        if notices.is_empty() && !hints_left {
            return false;
        }
        let _page = ui.element(&ElementDesc::new().id("notices".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).child_gap(8).clip(Clip::vertical()));
        {
            let _head = ui.element(&ElementDesc::new().id("notices.head".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            ui.text("Notifications", &text(t, 20, false));
            ui.text(&if unread == 0 { "All read".to_owned() } else { format!("{unread} unread") }, &text(t, 13, true));
            {
                let _fill = ui.element(&ElementDesc::new().id("notices.fill".into()).width(Sizing::Grow).height(Sizing::Fixed(1.0)));
            }
            if unread > 0 && button(ui, t, "notices.readall", "Mark all as read", false) {
                for n in notices.iter().filter(|n| n.unread) {
                    if let Some(c) = self.snapshot.guild(&n.guild).and_then(|g| g.channels.iter().find(|c| c.id == n.channel)) {
                        self.seen.insert(c.id.clone(), c.messages.len());
                        self.cmd(Command::SeenChannel { guild: n.guild.clone(), channel: n.channel.clone() });
                    }
                }
            }
        }
        // What is needed of each server to draw its messages' mentions, copied once (not its messages).
        let mut light: std::collections::HashMap<String, GuildSnap> = std::collections::HashMap::new();
        for (i, n) in notices.iter().enumerate() {
            let Some(g) = self.snapshot.guild(&n.guild) else { continue };
            light.entry(n.guild.clone()).or_insert_with(|| GuildSnap { id: g.id.clone(), name: g.name.clone(), members: g.members.clone(), roles: g.roles.clone(), moved: g.moved.clone(), ..GuildSnap::default() });
            let Some(ch) = g.channels.iter().find(|x| x.id == n.channel) else { continue };
            let Some(m) = ch.messages.get(n.index).cloned() else { continue };
            let (guild_name, channel_name) = (g.name.clone(), ch.name.clone());
            let Some(lg) = light.get(&n.guild).cloned() else { continue };
            let id = format!("notice.{i}");
            let hot = ui.hovered(&id);
            let background = if n.unread { [t.success[0], t.success[1], t.success[2], PING_TINT] } else if hot { t.hover } else { t.raised };
            let bar = if n.unread { Border { color: c([t.success[0], t.success[1], t.success[2], 1.0]), left: 2, ..Border::default() } } else { Border::default() };
            {
                let _card = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::symmetric(12, 8)).child_gap(6).background(c(background)).border(bar).corner_radius(CornerRadius::all(6.0)).cursor(HAND));
                ui.text(&format!("{guild_name}  \u{203a}  #{channel_name}  \u{b7}  {}", clock(m.at_micros)), &text(t, 12, true));
                {
                    let _who = ui.element(&ElementDesc::new().id(format!("{id}.who")).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                    let name = if m.name.is_empty() { short(&m.sender) } else { m.name.clone() };
                    self.avatar(ui, &format!("{id}.avatar"), &m.sender, &name, Some(&CardSnap { avatar: m.avatar.clone(), ..Default::default() }), 28.0);
                    let look = self.name_look(&m.sender, &n.guild, self.person_color_in(&n.guild, &m.sender));
                    self.name_plate(ui, t, &format!("{id}.plate"), &n.guild, &name, 14, &look);
                }
                let words: String = m.text.chars().take(SHOWN_CHARS).collect();
                let you = |target: &Target| names_you(&lg, target);
                if !self.mention_message_for(ui, t, &lg, &format!("{id}.text"), &words, Some(&you)) {
                    ui.text(&members::flatten_mentions(&words, &super::mentions::label_of(&lg)), &text(t, 14, false));
                }
            }
            if ui.clicked(&id) {
                self.act(Action::Go(Destination::Channel { server: n.guild.clone(), channel: n.channel.clone() }));
                if !m.id.is_empty() {
                    self.jump_to = Some((n.channel.clone(), m.id.clone()));
                }
            }
        }
        if hints_left {
            // What a server said was for you in channels this device has not opened: it says where to look, and the message is read when it is opened.
            self.ping_list(ui, t);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_client_model::app::{MemberSnap, RoleSnap};

    #[test]
    fn a_mention_names_you_by_your_account_a_role_you_hold_or_the_whole_channel() {
        let g = GuildSnap {
            members: vec![MemberSnap { account: "me1".into(), is_me: true, roles: vec!["Mods".into()], ..MemberSnap::default() }, MemberSnap { account: "bob".into(), ..MemberSnap::default() }],
            roles: vec![RoleSnap { id: "r1".into(), name: "Mods".into(), ..RoleSnap::default() }, RoleSnap { id: "r2".into(), name: "VIP".into(), ..RoleSnap::default() }],
            moved: vec![("old".into(), "me1".into())],
            ..GuildSnap::default()
        };
        assert!(names_you(&g, &Target::Account("me1".into())));
        assert!(names_you(&g, &Target::Account("old".into())), "an account that moved to yours still names you");
        assert!(!names_you(&g, &Target::Account("bob".into())));
        assert!(names_you(&g, &Target::Role("r1".into())) && !names_you(&g, &Target::Role("r2".into())));
        assert!(names_you(&g, &Target::Everyone) && names_you(&g, &Target::Online));
        assert!(!names_you(&GuildSnap::default(), &Target::Everyone), "someone who is not a member is named by no one");
    }
}

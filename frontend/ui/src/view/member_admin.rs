//! The Members page of a server's moderation group: everyone in the server as a table (name, when they joined, their roles) that can be searched and sorted and is cut into
//! pages, with a button on each row for their card and one for what a moderator may do to them. It is where moderators deal with other people.

use client_model::app::{Command, GuildSnap, MemberSnap, date_time, perm, short};

use super::menu::{Act, Entry};
use super::*;

/// How many people a page holds, by choice.
const PAGE_SIZES: [usize; 3] = [10, 25, 50];
/// How long the timeout in the row's menu lasts.
const QUICK_TIMEOUT_SECS: u64 = 600;
/// The widths of the table's columns after the name, which takes what is left.
const JOINED_W: f32 = 190.0;
const ROLES_W: f32 = 250.0;
const ACTIONS_W: f32 = 84.0;
/// How many roles a row names before it says how many more there are.
const ROLES_SHOWN: usize = 2;
/// The search box.
const SEARCH: &str = "members.search";

/// What the table is ordered by.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum MemberSort {
    #[default]
    Name,
    Joined,
}

impl MemberSort {
    fn label(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Joined => "Member since",
        }
    }
}

/// The page that is open: for which server, how it is ordered, and where in the list it is.
pub(super) struct MemberAdmin {
    pub(super) guild: String,
    sort: MemberSort,
    /// Latest joiners first (or the end of the alphabet first) when set.
    reversed: bool,
    page: usize,
    per_page: usize,
    /// The search as it was when the page was last drawn: when it changes the table goes back to its first page.
    searched: String,
}

impl MemberAdmin {
    pub(super) fn new(guild: String) -> Self {
        Self { guild, sort: MemberSort::Name, reversed: false, page: 0, per_page: PAGE_SIZES[1], searched: String::new() }
    }
}

/// Who the table lists: the people whose name, nickname or id has `query` in it (any case), in the order asked for. The owner of a tie is whoever sorts first by name.
pub(super) fn listed<'a>(g: &'a GuildSnap, query: &str, sort: MemberSort, reversed: bool) -> Vec<&'a MemberSnap> {
    let query = query.trim().to_lowercase();
    let mut people: Vec<&MemberSnap> = g
        .members
        .iter()
        .filter(|m| query.is_empty() || m.name.to_lowercase().contains(&query) || m.nickname.as_ref().is_some_and(|n| n.to_lowercase().contains(&query)) || m.account.to_lowercase().contains(&query))
        .collect();
    people.sort_by(|a, b| {
        let by_name = a.name.to_lowercase().cmp(&b.name.to_lowercase());
        let order = match sort {
            MemberSort::Name => by_name,
            MemberSort::Joined => a.joined_at.cmp(&b.joined_at).then(by_name),
        };
        if reversed { order.reverse() } else { order }
    });
    people
}

/// The roles a person may be given or relieved of by someone with this view of the server, as menu rows (a tick for those they hold): none unless you may change their
/// roles. A role you could not give (it ranks at or above your highest, or has permissions you lack) is not offered; one they hold is offered only if you may take it away.
pub(super) fn role_entries(g: &GuildSnap, m: &MemberSnap) -> Vec<Entry> {
    g.roles
        .iter()
        .filter(|r| !r.is_everyone)
        .filter_map(|r| {
            let has = m.roles.contains(&r.name);
            let allowed = if has { r.may_take(m) } else { r.may_give(m) };
            allowed.then(|| Entry::new(r.name.clone(), Some(if has { Icon::Check } else { Icon::Plus }), Act::SetRole { guild: g.id.clone(), member: m.account.clone(), role: r.id.clone(), assign: !has }))
        })
        .collect()
}

/// How many pages `count` people make at `per_page` to a page (always at least one, so an empty table still has a page to show).
pub(super) fn page_count(count: usize, per_page: usize) -> usize {
    count.div_ceil(per_page.max(1)).max(1)
}

/// The page numbers (from 0) the pager shows: the first, the last, and the ones around the open page.
fn pager_numbers(open: usize, pages: usize) -> Vec<usize> {
    let mut shown: Vec<usize> = (0..pages).filter(|p| *p == 0 || *p + 1 == pages || p.abs_diff(open) <= 1).collect();
    shown.dedup();
    shown
}

/// Whether the moderation group has anything to show someone with these permissions in this server.
pub(super) fn may_moderate(g: &GuildSnap) -> bool {
    g.can(perm::KICK | perm::BAN | perm::MODERATE_MEMBERS | perm::MANAGE_ROLES)
}

impl ClientView {
    /// The group at the top of a server's navigation panel for what moderators need at hand, whatever channel is open. It is there only for those whose permissions give them
    /// something in it, and it is where the next such pages go.
    pub(super) fn moderation_group(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap) {
        if !may_moderate(g) {
            return;
        }
        let _group = ui.element(&ElementDesc::new().id("modgroup".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(2));
        ui.text("MODERATION", &text(t, 12, true));
        let open = self.forms.member_admin.as_ref().is_some_and(|m| m.guild == g.id);
        let id = "modgroup.members";
        let hot = ui.hovered(id);
        {
            let _row = ui.element(&ElementDesc::new().id(id.into()).width(Sizing::Grow).height(Sizing::Fixed(32.0)).padding(Padding::symmetric(8, 0)).child_gap(6).direction(Direction::LeftToRight).background(c(if open { t.selected } else if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
            self.icons.draw(ui, "modgroup.members.icon", Icon::UsersGroup, t.text, 16.0);
            ui.text("Members", &text(t, 15, false));
        }
        if ui.clicked(id) {
            self.calls.voice_screen = None;
            self.forms.member_admin = Some(MemberAdmin::new(g.id.clone()));
            self.clear(SEARCH);
        }
    }

    /// The Members page, in the place of the channel.
    pub(super) fn member_admin_page(&mut self, ui: &mut Ui<'_>, t: &Theme, gid: &str) {
        let Some(g) = self.snapshot.guild_arc(gid) else {
            self.forms.member_admin = None;
            return;
        };
        let Some(mut admin) = self.forms.member_admin.take() else { return };
        let query = self.value(SEARCH);
        if query != admin.searched {
            admin.page = 0;
            admin.searched = query.clone();
        }
        let people = listed(&g, &query, admin.sort, admin.reversed);
        let pages = page_count(people.len(), admin.per_page);
        admin.page = admin.page.min(pages - 1);

        let _page = ui.element(&ElementDesc::new().id("ma".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).padding(Padding::all(24)).child_gap(12));
        {
            let _bar = ui.element(&ElementDesc::new().id("ma.bar".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            ui.text("Members", &text(t, 20, false));
            {
                let _fill = ui.element(&ElementDesc::new().id("ma.fill".into()).width(Sizing::Grow).height(Sizing::Fixed(1.0)));
            }
            {
                let _search = ui.element(&ElementDesc::new().id("ma.search".into()).width(Sizing::Fixed(280.0)).height(Sizing::Fit));
                self.field(ui, t, SEARCH, "Search by name or id", false);
            }
            let arrow = if admin.reversed { "↓" } else { "↑" };
            if button(ui, t, "ma.sort", &format!("Sort: {} {arrow}", admin.sort.label()), false) {
                // Each press goes on to the next order: name, name backwards, joined, joined backwards.
                match (admin.sort, admin.reversed) {
                    (MemberSort::Name, false) => admin.reversed = true,
                    (MemberSort::Name, true) => (admin.sort, admin.reversed) = (MemberSort::Joined, false),
                    (MemberSort::Joined, false) => admin.reversed = true,
                    (MemberSort::Joined, true) => (admin.sort, admin.reversed) = (MemberSort::Name, false),
                }
                admin.page = 0;
            }
        }
        {
            let _table = ui.element(&ElementDesc::new().id("ma.table".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).background(c(t.raised)).corner_radius(CornerRadius::all(10.0)).border(Border::all(c(t.divider), 1)).clip(Clip::vertical()));
            self.member_table_head(ui, t);
            let first = admin.page * admin.per_page;
            for m in people.iter().skip(first).take(admin.per_page) {
                self.member_table_row(ui, t, &g, m);
            }
            if people.is_empty() {
                let _none = ui.element(&ElementDesc::new().id("ma.none".into()).width(Sizing::Grow).height(Sizing::Fit).padding(Padding::all(20)));
                ui.text("Nobody here matches.", &text(t, 14, true));
            }
        }
        self.member_pager(ui, t, &mut admin, people.len(), pages);
        self.forms.member_admin = Some(admin);
    }

    fn member_table_head(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let _head = ui.element(&ElementDesc::new().id("ma.head".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::symmetric(14, 10)).child_gap(8).border(Border { color: c(t.divider), bottom: 1, ..Border::default() }));
        {
            let _name = ui.element(&ElementDesc::new().id("ma.head.name".into()).width(Sizing::Grow).height(Sizing::Fit));
            ui.text("Name", &text(t, 13, false));
        }
        for (id, label, width) in [("ma.head.joined", "Member since", JOINED_W), ("ma.head.roles", "Roles", ROLES_W), ("ma.head.actions", "", ACTIONS_W)] {
            let _cell = ui.element(&ElementDesc::new().id(id.into()).width(Sizing::Fixed(width)).height(Sizing::Fit));
            ui.text(label, &text(t, 13, false));
        }
    }

    fn member_table_row(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, m: &MemberSnap) {
        let id = format!("ma.row.{}", m.account);
        let name = if m.name.is_empty() { short(&m.account) } else { m.name.clone() };
        let hot = ui.hovered(&id);
        {
            let _row = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::symmetric(14, 8)).child_gap(8).background(c(if hot { t.hover } else { Rgba::default() })).border(Border { color: c(t.divider), bottom: 1, ..Border::default() }).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            {
                let _who = ui.element(&ElementDesc::new().id(format!("{id}.who")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(10).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).clip(Clip::horizontal()));
                self.avatar_box(ui, &format!("{id}.avatar"), &m.account, &name, m.card.as_deref(), 36.0, 18.0);
                let _words = ui.element(&ElementDesc::new().id(format!("{id}.words")).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::TopToBottom));
                let look = self.name_look(&m.account, &g.id, t.text);
                self.name_plate(ui, t, &format!("{id}.plate"), &g.id, &name, 14, &look);
                ui.text(&format!("{}{}", short(&m.account), if m.is_me { "  (you)" } else { "" }), &text(t, 11, true));
            }
            {
                let _joined = ui.element(&ElementDesc::new().id(format!("{id}.joined")).width(Sizing::Fixed(JOINED_W)).height(Sizing::Fit));
                ui.text(&if m.joined_at == 0 { "-".to_owned() } else { date_time(m.joined_at) }, &text(t, 13, false));
            }
            {
                let _roles = ui.element(&ElementDesc::new().id(format!("{id}.roles")).width(Sizing::Fixed(ROLES_W)).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(4).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).clip(Clip::horizontal()));
                self.role_pills(ui, t, g, &id, m);
            }
            {
                let _actions = ui.element(&ElementDesc::new().id(format!("{id}.actions")).width(Sizing::Fixed(ACTIONS_W)).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(4).align(ChildAlignment::new(AlignX::Right, AlignY::Center)));
                if icon_button(ui, t, &mut self.icons, &format!("{id}.card"), Icon::User, "Profile", false) {
                    let at = ui.pointer_position();
                    self.open_person(&m.account, at);
                }
                if icon_button(ui, t, &mut self.icons, &format!("{id}.more"), Icon::Dots, "More", false) {
                    let at = ui.pointer_position();
                    let entries = self.moderation_entries(g, m);
                    self.open_menu(at, entries);
                }
            }
        }
        if let Some(at) = self.right_click(ui, &id) {
            let entries = self.moderation_entries(g, m);
            self.open_menu(at, entries);
        }
    }

    /// The roles of a row: the first few as small tags with a dot in the role's color, then how many more there are.
    fn role_pills(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, id: &str, m: &MemberSnap) {
        let held: Vec<_> = g.roles.iter().filter(|r| !r.is_everyone && m.roles.contains(&r.name)).collect();
        // The plus: opens the roles this person may be given or relieved of by you. It is there only when there is something to change.
        let entries = role_entries(g, m);
        if !entries.is_empty() {
            let plus = format!("{id}.plus");
            if icon_button(ui, t, &mut self.icons, &plus, Icon::Plus, "Roles", false) {
                let at = ui.element_bounds(&plus).map_or_else(|| ui.pointer_position(), |(pos, size)| Vec2::new(pos.x, pos.y + size.y + 4.0));
                self.open_menu(at, entries);
            }
        }
        for r in held.iter().take(ROLES_SHOWN) {
            let pill = format!("{id}.role.{}", r.id);
            let hot = ui.hovered(&pill);
            let removable = r.may_take(m);
            let _pill = ui.element(&ElementDesc::new().id(pill.clone()).width(Sizing::Fit).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::symmetric(8, 3)).child_gap(5).background(c(t.surface)).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            // As the role looks on a name: its color or moving gradient, and its glow.
            let dot = if r.color != 0 { profile::rgb(r.color) } else { t.text_muted };
            self.role_dot(ui, &format!("{pill}.dot"), 10.0, dot, &r.gradient, if r.color != 0 { r.bloom } else { 0 });
            ui.text(&r.name, &text(t, 12, false));
            // Where the pointer is on a role you may take from them, a small X does it. Its room is kept when it is not shown, so the tag does not change size.
            if removable {
                let x = format!("{pill}.x");
                {
                    let _x = ui.element(&ElementDesc::new().id(x.clone()).width(Sizing::Fixed(14.0)).height(Sizing::Fixed(14.0)).corner_radius(CornerRadius::all(7.0)).background(c(if hot && ui.hovered(&x) { t.hover } else { Rgba::default() })).align(ChildAlignment::center()).cursor(HAND));
                    if hot {
                        self.icons.draw(ui, &format!("{x}.icon"), Icon::X, t.text, 10.0);
                    }
                }
                if hot && ui.clicked(&x) {
                    self.cmd(Command::SetRole { guild: g.id.clone(), member: m.account.clone(), role: r.id.clone(), assign: false });
                }
            }
        }
        if held.len() > ROLES_SHOWN {
            let _more = ui.element(&ElementDesc::new().id(format!("{id}.role.more")).width(Sizing::Fit).height(Sizing::Fit).padding(Padding::symmetric(7, 3)).background(c(t.surface)).corner_radius(CornerRadius::all(6.0)));
            ui.text(&format!("+{}", held.len() - ROLES_SHOWN), &text(t, 12, true));
        }
    }

    /// What a row's menu offers: what anyone may do with a person, then what this person's permissions let them do to them. Everything that cannot be taken back asks first.
    fn moderation_entries(&self, g: &GuildSnap, m: &MemberSnap) -> Vec<Entry> {
        let mut out = self.person_entries(&m.account);
        if m.is_me || m.is_owner {
            return out;
        }
        let guild = g.id.clone();
        let member = m.account.clone();
        let name = if m.name.is_empty() { short(&m.account) } else { m.name.clone() };
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX));
        if g.can(perm::MODERATE_MEMBERS) {
            if m.timed_out_until.is_some_and(|u| u > now) {
                out.push(Entry::new("End timeout", Some(Icon::Gavel), Act::Confirm { message: format!("End the timeout of {name}?"), command: Command::EndTimeout { guild: guild.clone(), member: member.clone() } }).after_line());
            } else {
                out.push(Entry::new("Time out for 10 minutes", Some(Icon::Gavel), Act::Confirm { message: format!("Time {name} out for 10 minutes? They cannot send, react or speak until it ends."), command: Command::Timeout { guild: guild.clone(), member: member.clone(), secs: QUICK_TIMEOUT_SECS } }).after_line());
            }
        }
        if m.can_moderate && g.can(perm::KICK) {
            out.push(Entry::new("Kick", Some(Icon::Gavel), Act::Confirm { message: format!("Kick {name} from {}? They can come back with a new invite.", g.name), command: Command::Kick { guild: guild.clone(), member: member.clone() } }).danger());
        }
        if m.can_moderate && g.can(perm::BAN) {
            out.push(Entry::new("Ban", Some(Icon::Gavel), Act::Confirm { message: format!("Ban {name} from {}? They cannot come back until the ban is lifted.", g.name), command: Command::Ban { guild, member } }).danger());
        }
        out
    }

    /// The foot of the table: how many people a page holds, how many there are, and the way between pages.
    fn member_pager(&mut self, ui: &mut Ui<'_>, t: &Theme, admin: &mut MemberAdmin, count: usize, pages: usize) {
        let _foot = ui.element(&ElementDesc::new().id("ma.foot".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        ui.text("Showing", &text(t, 13, true));
        if button(ui, t, "ma.per", &admin.per_page.to_string(), false) {
            let next = PAGE_SIZES.iter().position(|n| *n == admin.per_page).map_or(0, |k| (k + 1) % PAGE_SIZES.len());
            admin.per_page = PAGE_SIZES[next];
            admin.page = 0;
        }
        ui.text(&format!("members of {count}"), &text(t, 13, true));
        {
            let _fill = ui.element(&ElementDesc::new().id("ma.foot.fill".into()).width(Sizing::Grow).height(Sizing::Fixed(1.0)));
        }
        if admin.page > 0 && button(ui, t, "ma.prev", "Previous", false) {
            admin.page -= 1;
        }
        let mut before = None;
        for p in pager_numbers(admin.page, pages) {
            // A gap between the numbers shown is marked, so it is not mistaken for consecutive pages.
            if before.is_some_and(|b: usize| p > b + 1) {
                ui.text("...", &text(t, 13, true));
            }
            before = Some(p);
            if button(ui, t, &format!("ma.page.{p}"), &(p + 1).to_string(), p == admin.page) {
                admin.page = p;
            }
        }
        if admin.page + 1 < pages && button(ui, t, "ma.next", "Next", false) {
            admin.page += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn person(account: &str, name: &str, joined_at: i64) -> MemberSnap {
        MemberSnap { account: account.into(), name: name.into(), joined_at, ..MemberSnap::default() }
    }

    fn guild() -> GuildSnap {
        GuildSnap { members: vec![person("a1", "Cara", 30), person("b2", "alice", 10), person("c3", "Bob", 20)], ..GuildSnap::default() }
    }

    fn names(people: Vec<&MemberSnap>) -> Vec<&str> {
        people.into_iter().map(|m| m.name.as_str()).collect()
    }

    #[test]
    fn the_table_is_ordered_by_name_or_by_when_people_joined_and_can_be_turned_round() {
        let g = guild();
        assert_eq!(names(listed(&g, "", MemberSort::Name, false)), ["alice", "Bob", "Cara"], "names are put in order without minding case");
        assert_eq!(names(listed(&g, "", MemberSort::Name, true)), ["Cara", "Bob", "alice"]);
        assert_eq!(names(listed(&g, "", MemberSort::Joined, false)), ["alice", "Bob", "Cara"], "the earliest to join first");
        assert_eq!(names(listed(&g, "", MemberSort::Joined, true)), ["Cara", "Bob", "alice"], "the latest to join first");
    }

    #[test]
    fn a_search_matches_names_nicknames_and_ids_in_any_case() {
        let mut g = guild();
        g.members[1].nickname = Some("Captain".into());
        assert_eq!(names(listed(&g, "  BO ", MemberSort::Name, false)), ["Bob"]);
        assert_eq!(names(listed(&g, "captain", MemberSort::Name, false)), ["alice"], "a nickname finds them");
        assert_eq!(names(listed(&g, "c3", MemberSort::Name, false)), ["Bob"], "so does an id");
        assert!(listed(&g, "nobody", MemberSort::Name, false).is_empty());
    }

    #[test]
    fn people_are_cut_into_pages_and_the_pager_shows_the_ends_and_what_is_around_the_open_page() {
        assert_eq!((page_count(0, 25), page_count(25, 25), page_count(26, 25), page_count(5, 0)), (1, 1, 2, 5));
        assert_eq!(pager_numbers(0, 3), [0, 1, 2]);
        assert_eq!(pager_numbers(5, 12), [0, 4, 5, 6, 11]);
        assert_eq!(pager_numbers(0, 1), [0]);
    }

    #[test]
    fn the_plus_offers_what_may_be_given_or_taken_and_a_pure_role_may_go_on_anyone() {
        use client_model::app::RoleSnap;
        let role = |id: &str, name: &str, can_assign: bool, pure: bool| RoleSnap { id: id.into(), name: name.into(), can_assign, can_remove: true, pure, ..RoleSnap::default() };
        let mut g = guild();
        g.id = "g".into();
        g.roles = vec![RoleSnap { id: "e".into(), name: "@everyone".into(), is_everyone: true, can_assign: true, can_remove: true, ..RoleSnap::default() }, role("hi", "Admin", false, false), role("mid", "Mod", true, false), role("tag", "Fan", true, true)];
        let mut m = person("a1", "Cara", 1);
        m.roles = vec!["Fan".into()];
        // Someone above you: no roles may be taken or given, except a pure one (and the one they hold is not yours to take).
        let given = role_entries(&g, &m);
        assert!(given.is_empty(), "Fan is held, so it would be taken, and a person above you is not yours to change: {}", given.len());
        m.roles.clear();
        let only_pure = role_entries(&g, &m);
        assert_eq!(only_pure.len(), 1);
        assert!(matches!(&only_pure[0].act, Act::SetRole { assign: true, role, .. } if role == "tag"), "only the pure role goes on someone above you");
        // Someone at or below you: what you may give is offered (not @everyone, not what ranks above you), and what they hold is offered to take, with its tick.
        m.can_edit_roles = true;
        m.roles = vec!["Fan".into(), "Admin".into()];
        let offered = role_entries(&g, &m);
        assert!(offered.iter().any(|e| e.label == "Mod" && matches!(&e.act, Act::SetRole { assign: true, role, .. } if role == "mid")));
        assert!(offered.iter().any(|e| e.label == "Fan" && matches!(&e.act, Act::SetRole { assign: false, role, .. } if role == "tag")));
        assert!(offered.iter().any(|e| e.label == "Admin" && matches!(&e.act, Act::SetRole { assign: false, .. })), "anything they hold may be taken from someone at or below you");
        assert!(!offered.iter().any(|e| e.label == "@everyone"));
    }

    #[test]
    fn only_those_with_a_moderation_permission_get_the_group() {
        let mut g = guild();
        assert!(!may_moderate(&g));
        g.my_permissions = perm::KICK;
        assert!(may_moderate(&g));
        g.my_permissions = perm::ADMINISTRATOR;
        assert!(may_moderate(&g));
    }
}

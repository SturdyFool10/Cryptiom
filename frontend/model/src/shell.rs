//! The app shell: what is in the left rail and how the search dropover and add menu behave.
//!
//! This is the state machine behind the UI; the renderer only draws `Shell` and sends `Action`s.
//!
//! Layout of the leftmost column, top to bottom:
//! * pinned top: the search box, then the Direct Messages button;
//! * a scrollable list of servers (the only part that scrolls);
//! * pinned bottom: one add/discover button (a drop-down), the inbox, then the account button, which
//!   opens profile and settings.
//!
//! There is no shop, store or subscription entry anywhere in it.

use crate::search::{search, suggest, Composer, Directory, Hit, HitKind, MessageIndex, Suggestion};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RailItem {
    Search,
    DirectMessages,
    Server(String),
    AddOrDiscover,
    Inbox,
    Account,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RailLayout {
    /// Fixed at the top; does not move when the server list scrolls.
    pub top: Vec<RailItem>,
    /// The scrollable part.
    pub scroll: Vec<RailItem>,
    /// Fixed at the bottom; does not move when the server list scrolls.
    pub bottom: Vec<RailItem>,
}

pub fn rail_layout(server_ids: &[String]) -> RailLayout {
    RailLayout {
        top: vec![RailItem::Search, RailItem::DirectMessages],
        scroll: server_ids.iter().cloned().map(RailItem::Server).collect(),
        bottom: vec![RailItem::AddOrDiscover, RailItem::Inbox, RailItem::Account],
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddChoice {
    CreateServer,
    JoinWithInvite,
    Discover,
}

pub const ADD_CHOICES: [(AddChoice, &str); 3] =
    [(AddChoice::CreateServer, "Create a server"), (AddChoice::JoinWithInvite, "Join with an invite"), (AddChoice::Discover, "Discover servers")];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsPage {
    MyAccount,
    Profile,
    Privacy,
    Devices,
    /// The duress password and the auto-lock.
    Security,
    /// Running the identity server this account is on (only for people with a role there).
    Team,
    Appearance,
    /// Fonts and how messages are formatted.
    Text,
    /// The graphics card and API, the frame limit, HDR, and how text and icons are drawn.
    Graphics,
    /// The time zone and how dates and times are written.
    DateTime,
    Voice,
    /// The camera: which one, how it is encoded, and in what formats.
    Video,
    Notifications,
    Keybinds,
    /// Debug overlays and the layout inspector.
    Advanced,
    /// What the program has logged.
    Console,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    DirectMessages,
    Conversation(String),
    Server(String),
    Channel { server: String, channel: String },
    Inbox,
    Profile,
    Settings(SettingsPage),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    OpenSearch,
    CloseSearch,
    SearchType(String),
    /// The text field changed: this is its whole content now (what the renderer sends each edit).
    SearchSetText(String),
    SearchBackspace,
    /// Enter / Tab in the box: commits a typed `key:value`, otherwise accepts the highlighted suggestion.
    SearchCommit,
    SearchAccept(usize),
    SearchRemoveChip(usize),
    SearchMove(i32),
    /// Activate a result row.
    SearchPick(usize),
    ToggleAddMenu,
    ChooseAdd(AddChoice),
    Go(Destination),
    /// Scrolls the server list by this many pixels (the pinned parts stay put).
    ScrollRail(f32),
    Escape,
}

/// What the app must do in response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    Navigate(Destination),
    OpenDirectMessageWith(String),
    /// Open a message where it is: in a channel of a server, or (no server) in the conversation with that person.
    JumpToMessage { server: Option<String>, channel: String, message: String },
    StartAdd(AddChoice),
}

#[derive(Clone, Debug, Default)]
pub struct SearchSession {
    pub composer: Composer,
    pub suggestions: Vec<Suggestion>,
    pub results: Vec<Hit>,
    /// Highlighted row: suggestions first, then results.
    pub cursor: usize,
}

pub use cryptiom_constants::frontend::model::shell::MAX_SUGGESTIONS;
pub use cryptiom_constants::frontend::model::shell::MAX_RESULTS;

#[derive(Clone, Debug)]
pub struct Shell {
    pub here: Destination,
    pub search: Option<SearchSession>,
    pub add_menu_open: bool,
    pub rail_scroll: f32,
}

impl Default for Shell {
    fn default() -> Self {
        Self { here: Destination::DirectMessages, search: None, add_menu_open: false, rail_scroll: 0.0 }
    }
}

impl Shell {
    /// While the search is open it covers the server list and the channel/DM sidebar.
    pub fn search_covers_sidebars(&self) -> bool {
        self.search.is_some()
    }

    fn refresh(s: &mut SearchSession, dir: &Directory, idx: &dyn MessageIndex) {
        s.suggestions = suggest(dir, &s.composer, MAX_SUGGESTIONS);
        s.results = search(dir, idx, &s.composer, MAX_RESULTS);
        s.cursor = s.cursor.min((s.suggestions.len() + s.results.len()).saturating_sub(1));
    }

    pub fn update(&mut self, action: Action, dir: &Directory, idx: &dyn MessageIndex) -> Option<Effect> {
        match action {
            Action::OpenSearch => {
                self.add_menu_open = false;
                let mut s = SearchSession::default();
                Self::refresh(&mut s, dir, idx);
                self.search = Some(s);
                None
            }
            Action::CloseSearch => {
                self.search = None;
                None
            }
            Action::Escape => {
                if self.add_menu_open {
                    self.add_menu_open = false;
                } else if self.search.is_some() {
                    self.search = None;
                }
                None
            }
            Action::ToggleAddMenu => {
                self.add_menu_open = !self.add_menu_open;
                None
            }
            Action::ChooseAdd(c) => {
                self.add_menu_open = false;
                Some(Effect::StartAdd(c))
            }
            Action::Go(d) => {
                self.search = None;
                self.add_menu_open = false;
                self.here = d.clone();
                Some(Effect::Navigate(d))
            }
            Action::ScrollRail(dy) => {
                self.rail_scroll = (self.rail_scroll + dy).max(0.0);
                None
            }
            Action::SearchType(t) => {
                let cur = self.search.as_ref().map(|s| s.composer.text.clone()).unwrap_or_default();
                self.update(Action::SearchSetText(cur + &t), dir, idx)
            }
            Action::SearchSetText(t) => {
                let s = self.search.get_or_insert_with(SearchSession::default);
                s.composer.set_text(&t);
                // A complete `key:value` followed by a space becomes a chip straight away.
                if t.ends_with(' ') && t.contains(':') {
                    s.composer.set_text(t.trim_end());
                    if !s.composer.commit_typed_tag() {
                        s.composer.set_text(&t);
                    }
                }
                Self::refresh(s, dir, idx);
                None
            }
            Action::SearchBackspace => {
                if let Some(s) = &mut self.search {
                    s.composer.backspace();
                    Self::refresh(s, dir, idx);
                }
                None
            }
            Action::SearchRemoveChip(i) => {
                if let Some(s) = &mut self.search {
                    s.composer.remove_tag(i);
                    Self::refresh(s, dir, idx);
                }
                None
            }
            Action::SearchMove(d) => {
                if let Some(s) = &mut self.search {
                    let n = s.suggestions.len() + s.results.len();
                    if n > 0 {
                        s.cursor = (s.cursor as i64 + i64::from(d)).rem_euclid(n as i64) as usize;
                    }
                }
                None
            }
            Action::SearchAccept(i) => {
                if let Some(s) = &mut self.search
                    && let Some(sug) = s.suggestions.get(i).cloned()
                {
                    s.composer.accept(&sug);
                    s.cursor = 0;
                    Self::refresh(s, dir, idx);
                }
                None
            }
            Action::SearchCommit => {
                let s = self.search.as_mut()?;
                if s.composer.commit_typed_tag() {
                    s.cursor = 0;
                    Self::refresh(s, dir, idx);
                    return None;
                }
                let (n, cursor) = (s.suggestions.len(), s.cursor);
                if cursor < n {
                    return self.update(Action::SearchAccept(cursor), dir, idx);
                }
                self.update(Action::SearchPick(cursor - n), dir, idx)
            }
            Action::SearchPick(i) => {
                let hit = self.search.as_ref()?.results.get(i)?.clone();
                self.search = None;
                let eff = match hit.kind {
                    HitKind::Server => Effect::Navigate(Destination::Server(hit.id)),
                    HitKind::Channel => {
                        let server = dir.channels.iter().find(|c| c.id == hit.id).map(|c| c.server_id.clone())?;
                        Effect::Navigate(Destination::Channel { server, channel: hit.id })
                    }
                    HitKind::Person => Effect::OpenDirectMessageWith(hit.id),
                    HitKind::Conversation => Effect::Navigate(Destination::Conversation(hit.id)),
                    HitKind::Message => {
                        let channel = hit.channel.clone()?;
                        self.here = match &hit.server {
                            Some(server) => Destination::Channel { server: server.clone(), channel: channel.clone() },
                            None => Destination::Conversation(channel.clone()),
                        };
                        Effect::JumpToMessage { server: hit.server, channel, message: hit.id }
                    }
                };
                if let Effect::Navigate(d) = &eff {
                    self.here = d.clone();
                }
                Some(eff)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search::{ChannelEntry, ConversationEntry, PersonEntry, ServerEntry, Tag};

    fn dir() -> Directory {
        Directory {
            servers: vec![ServerEntry { id: "s1".into(), name: "Rustaceans".into(), members: vec!["a".into()] }],
            channels: vec![ChannelEntry { id: "c1".into(), server_id: "s1".into(), name: "general".into() }],
            people: vec![PersonEntry { id: "a".into(), name: "alice".into() }],
            conversations: vec![ConversationEntry { id: "d1".into(), title: "alice".into(), with: vec!["a".into()] }],
        }
    }

    #[test]
    fn the_rail_has_the_agreed_shape() {
        let l = rail_layout(&["s1".into(), "s2".into(), "s3".into()]);
        assert_eq!(l.top, [RailItem::Search, RailItem::DirectMessages]);
        assert_eq!(l.scroll.len(), 3);
        assert!(l.scroll.iter().all(|i| matches!(i, RailItem::Server(_))), "only servers scroll");
        assert_eq!(l.bottom, [RailItem::AddOrDiscover, RailItem::Inbox, RailItem::Account], "inbox sits just above the account button");
        let all: Vec<_> = l.top.iter().chain(&l.scroll).chain(&l.bottom).collect();
        assert_eq!(all.iter().filter(|i| **i == &RailItem::AddOrDiscover).count(), 1, "add and discover are one button");
    }

    #[test]
    fn scrolling_moves_only_the_server_list() {
        let mut s = Shell::default();
        s.update(Action::ScrollRail(120.0), &dir(), &());
        s.update(Action::ScrollRail(-500.0), &dir(), &());
        assert_eq!(s.rail_scroll, 0.0, "cannot scroll above the top");
        // The layout the scroll applies to never changes with it.
        assert_eq!(rail_layout(&[]).top, rail_layout(&["x".into()]).top);
    }

    #[test]
    fn the_add_menu_offers_create_join_discover() {
        let mut s = Shell::default();
        s.update(Action::ToggleAddMenu, &dir(), &());
        assert!(s.add_menu_open);
        assert_eq!(ADD_CHOICES.map(|c| c.0), [AddChoice::CreateServer, AddChoice::JoinWithInvite, AddChoice::Discover]);
        assert_eq!(s.update(Action::ChooseAdd(AddChoice::Discover), &dir(), &()), Some(Effect::StartAdd(AddChoice::Discover)));
        assert!(!s.add_menu_open);
    }

    #[test]
    fn search_covers_the_sidebars_and_escape_peels_layers() {
        let mut s = Shell::default();
        s.update(Action::OpenSearch, &dir(), &());
        assert!(s.search_covers_sidebars());
        s.update(Action::ToggleAddMenu, &dir(), &());
        s.update(Action::Escape, &dir(), &());
        assert!(!s.add_menu_open && s.search.is_some(), "escape closes the menu first");
        s.update(Action::Escape, &dir(), &());
        assert!(s.search.is_none());
    }

    #[test]
    fn typing_a_tag_then_a_space_makes_a_chip_and_results_narrow() {
        let mut s = Shell::default();
        s.update(Action::OpenSearch, &dir(), &());
        s.update(Action::SearchType("server:Rustaceans ".into()), &dir(), &());
        let se = s.search.as_ref().unwrap();
        assert_eq!(se.composer.tags, [Tag::Server("Rustaceans".into())]);
        assert!(se.results.iter().any(|h| h.kind == HitKind::Channel));
        assert!(!se.results.iter().any(|h| h.kind == HitKind::Conversation));
    }

    #[test]
    fn enter_accepts_a_suggestion_then_opens_a_result() {
        let mut s = Shell::default();
        s.update(Action::OpenSearch, &dir(), &());
        s.update(Action::SearchType("server:rus".into()), &dir(), &());
        assert_eq!(s.update(Action::SearchCommit, &dir(), &()), None, "first Enter commits the chip");
        assert_eq!(s.search.as_ref().unwrap().composer.tags.len(), 1);
        s.update(Action::SearchType("#gen".into()), &dir(), &());
        let e = s.update(Action::SearchCommit, &dir(), &());
        assert_eq!(e, Some(Effect::Navigate(Destination::Channel { server: "s1".into(), channel: "c1".into() })));
        assert!(s.search.is_none(), "picking a result closes the search");
        assert_eq!(s.here, Destination::Channel { server: "s1".into(), channel: "c1".into() });
    }

    #[test]
    fn picking_a_person_opens_a_dm_and_a_conversation_navigates() {
        let mut s = Shell::default();
        s.update(Action::OpenSearch, &dir(), &());
        s.update(Action::SearchType("@alice".into()), &dir(), &());
        let rows = s.search.as_ref().unwrap().results.clone();
        let p = rows.iter().position(|h| h.kind == HitKind::Person).unwrap();
        assert_eq!(s.update(Action::SearchPick(p), &dir(), &()), Some(Effect::OpenDirectMessageWith("a".into())));
        s.update(Action::OpenSearch, &dir(), &());
        s.update(Action::SearchType("@alice".into()), &dir(), &());
        let rows = s.search.as_ref().unwrap().results.clone();
        let c = rows.iter().position(|h| h.kind == HitKind::Conversation).unwrap();
        assert_eq!(s.update(Action::SearchPick(c), &dir(), &()), Some(Effect::Navigate(Destination::Conversation("d1".into()))));
    }

    #[test]
    fn picking_a_message_opens_it_where_it_is() {
        struct One(Option<String>);
        impl MessageIndex for One {
            fn search(&self, _: &str, _: usize) -> Vec<crate::search::MessageHit> {
                vec![crate::search::MessageHit { id: "m9".into(), channel_id: self.0.clone().unwrap_or_else(|| "c1".into()), server_id: self.0.as_ref().map_or(Some("s1".into()), |_| None), author_id: "a".into(), snippet: "a hello there".into(), author: "alice".into(), location: "x".into(), at_micros: 1 }]
            }
        }
        let mut s = Shell::default();
        s.update(Action::OpenSearch, &dir(), &One(None));
        s.update(Action::SearchType("hello".into()), &dir(), &One(None));
        let e = s.update(Action::SearchPick(0), &dir(), &One(None));
        assert_eq!(e, Some(Effect::JumpToMessage { server: Some("s1".into()), channel: "c1".into(), message: "m9".into() }));
        assert_eq!(s.here, Destination::Channel { server: "s1".into(), channel: "c1".into() });
        // A direct message opens the conversation.
        let dm = One(Some("peer".into()));
        s.update(Action::OpenSearch, &dir(), &dm);
        s.update(Action::SearchType("hello".into()), &dir(), &dm);
        let e = s.update(Action::SearchPick(0), &dir(), &dm);
        assert_eq!(e, Some(Effect::JumpToMessage { server: None, channel: "peer".into(), message: "m9".into() }));
        assert_eq!(s.here, Destination::Conversation("peer".into()));
    }

    #[test]
    fn the_cursor_wraps_and_never_dangles() {
        let mut s = Shell::default();
        s.update(Action::OpenSearch, &dir(), &());
        s.update(Action::SearchType("@a".into()), &dir(), &());
        for _ in 0..50 {
            s.update(Action::SearchMove(1), &dir(), &());
            let se = s.search.as_ref().unwrap();
            assert!(se.cursor < se.suggestions.len() + se.results.len());
        }
        s.update(Action::SearchMove(-1), &dir(), &());
        s.update(Action::SearchType("zzzz".into()), &dir(), &());
        assert_eq!(s.search.as_ref().unwrap().cursor, 0);
        assert_eq!(s.update(Action::SearchCommit, &dir(), &()), None, "nothing to open");
    }
}

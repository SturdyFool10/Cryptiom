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

pub use constants::frontend::model::shell::MAX_SUGGESTIONS;
pub use constants::frontend::model::shell::MAX_RESULTS;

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
mod tests;

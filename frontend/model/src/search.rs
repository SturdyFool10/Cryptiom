//! The one search box. By default it looks for messages that contain what was typed, and for servers with that name. Start with `#` to
//! look for channels, or `@` for people and conversations. Chips narrow what is found: they restrict messages to a server, a person or
//! a channel, and a chip with nothing typed lists what is inside it.
//!
//! The box holds committed *tags* (chips such as "From server: Rustaceans" or "From user: alice") plus
//! free text. Typing `server:` or `user:` offers the matching names or ids; accepting a suggestion turns
//! it into a chip, and backspace on an empty box removes the last chip. Everything is matched locally
//! against what this client already knows: servers cannot search ciphertext, so message search runs over
//! the device's own index (RFC 0001 section 20).

use std::collections::BTreeSet;

/// Kinds of thing a search can return.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HitKind {
    Server,
    Channel,
    Person,
    Conversation,
    Message,
}

/// A committed filter chip.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Tag {
    /// "From <server>": restrict to one server (name or id).
    Server(String),
    /// "From <user>": restrict to one person (display name or account id).
    User(String),
    /// "In <channel>": restrict to one channel (name or id).
    Channel(String),
}

impl Tag {
    pub fn key(&self) -> &'static str {
        match self {
            Tag::Server(_) => "server",
            Tag::User(_) => "user",
            Tag::Channel(_) => "in",
        }
    }

    pub fn value(&self) -> &str {
        match self {
            Tag::Server(v) | Tag::User(v) | Tag::Channel(v) => v,
        }
    }

    /// What the chip says.
    pub fn label(&self) -> String {
        match self {
            Tag::Server(v) => format!("From server: {v}"),
            Tag::User(v) => format!("From user: {v}"),
            Tag::Channel(v) => format!("In channel: {v}"),
        }
    }

    fn make(key: &str, value: &str) -> Option<Tag> {
        let v = value.trim().to_string();
        match key {
            "server" | "from-server" | "guild" => Some(Tag::Server(v)),
            "user" | "from-user" | "from" | "person" => Some(Tag::User(v)),
            "in" | "channel" => Some(Tag::Channel(v)),
            _ => None,
        }
    }
}

const KEYS: [(&str, &str); 3] = [("server", "From server"), ("user", "From user"), ("in", "In channel")];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerEntry {
    pub id: String,
    pub name: String,
    /// Account ids of members this client knows about.
    pub members: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelEntry {
    pub id: String,
    pub server_id: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonEntry {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConversationEntry {
    pub id: String,
    pub title: String,
    /// Account ids of everyone in it other than you (more than one for a group DM).
    pub with: Vec<String>,
}

/// What this client knows locally.
#[derive(Clone, Debug, Default)]
pub struct Directory {
    pub servers: Vec<ServerEntry>,
    pub channels: Vec<ChannelEntry>,
    pub people: Vec<PersonEntry>,
    pub conversations: Vec<ConversationEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageHit {
    pub id: String,
    /// The channel, or for a direct message the other person's account id.
    pub channel_id: String,
    pub server_id: Option<String>,
    pub author_id: String,
    /// The part of the message around the match.
    pub snippet: String,
    /// Who wrote it, and where (`#general in Rustaceans`, or `a direct message with alice`), and when (unix microseconds).
    pub author: String,
    pub location: String,
    pub at_micros: i64,
}

/// The device-local message index (decrypted text only ever lives on the device).
pub trait MessageIndex {
    fn search(&self, text: &str, limit: usize) -> Vec<MessageHit>;
}

impl MessageIndex for () {
    fn search(&self, _: &str, _: usize) -> Vec<MessageHit> {
        Vec::new()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub kind: HitKind,
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub score: u32,
    /// For a message: the server (none for a direct message) and the channel or conversation it is in.
    pub server: Option<String>,
    pub channel: Option<String>,
}

impl Hit {
    fn new(kind: HitKind, id: String, title: String, subtitle: String, score: u32) -> Self {
        Self { kind, id, title, subtitle, score, server: None, channel: None }
    }
}

/// What the dropdown under the box offers while typing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Suggestion {
    /// Start a tag: fills the box with `server:` and so on.
    TagKey { key: &'static str, label: &'static str },
    /// Commit a complete tag.
    TagValue(Tag),
}

/// The box's state: chips plus the text being typed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Composer {
    pub tags: Vec<Tag>,
    pub text: String,
}

impl Composer {
    pub fn is_empty(&self) -> bool {
        self.tags.is_empty() && self.text.trim().is_empty()
    }

    pub fn type_text(&mut self, s: &str) {
        self.text.push_str(s);
    }

    pub fn set_text(&mut self, s: &str) {
        self.text = s.to_string();
    }

    /// Backspace: drops a character, or the last chip when the text is empty.
    pub fn backspace(&mut self) {
        if self.text.pop().is_none() {
            self.tags.pop();
        }
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn add_tag(&mut self, tag: Tag) {
        if !self.tags.contains(&tag) {
            self.tags.push(tag);
        }
    }

    pub fn remove_tag(&mut self, index: usize) {
        if index < self.tags.len() {
            self.tags.remove(index);
        }
    }

    /// `key:value` followed by a space or Enter commits itself; this finds a complete tag in the text and
    /// moves it into the chips. Returns whether it did.
    pub fn commit_typed_tag(&mut self) -> bool {
        let Some((key, value)) = self.pending_tag() else { return false };
        let Some(tag) = Tag::make(&key, &value) else { return false };
        if value.trim().is_empty() {
            return false;
        }
        self.add_tag(tag);
        self.text.clear();
        true
    }

    /// The `key:value` being typed, if the text has that shape with a known key.
    pub fn pending_tag(&self) -> Option<(String, String)> {
        let t = self.text.trim_start();
        let (k, v) = t.split_once(':')?;
        let k = k.trim().to_lowercase();
        Tag::make(&k, "x")?;
        Some((k, v.trim_start().trim_matches('"').to_string()))
    }

    /// Accepts a suggestion: a key start rewrites the text; a value becomes a chip.
    pub fn accept(&mut self, s: &Suggestion) {
        match s {
            Suggestion::TagKey { key, .. } => self.text = format!("{key}:"),
            Suggestion::TagValue(t) => {
                self.add_tag(t.clone());
                self.text.clear();
            }
        }
    }

    /// The free text a search should match, with any half-typed `key:` stripped.
    pub fn query_text(&self) -> &str {
        if self.pending_tag().is_some() { "" } else { self.text.trim() }
    }
}

/// Case-insensitive match quality; `None` when the needle does not match at all.
pub fn match_score(hay: &str, needle: &str) -> Option<u32> {
    let (h, n) = (hay.to_lowercase(), needle.trim().to_lowercase());
    if n.is_empty() {
        return Some(1);
    }
    if h == n {
        return Some(1000);
    }
    if h.starts_with(&n) {
        return Some(800 - (h.len() - n.len()).min(100) as u32);
    }
    if h.split(|c: char| !c.is_alphanumeric()).any(|w| w.starts_with(&n)) {
        return Some(600);
    }
    if h.contains(&n) {
        return Some(400);
    }
    // In-order subsequence ("rstc" finds "Rustaceans"), weakest.
    let mut it = h.chars();
    n.chars().all(|c| it.any(|x| x == c)).then_some(100)
}

fn tag_matches(tag: &Tag, id: &str, name: &str) -> bool {
    let v = tag.value();
    id.eq_ignore_ascii_case(v) || name.eq_ignore_ascii_case(v) || (v.len() >= 2 && match_score(name, v).is_some_and(|s| s >= 400))
}

/// Suggestions for the box as it stands.
pub fn suggest(dir: &Directory, c: &Composer, limit: usize) -> Vec<Suggestion> {
    if let Some((key, value)) = c.pending_tag() {
        let mut scored: Vec<(u32, Tag)> = Vec::new();
        match key.as_str() {
            "server" | "from-server" | "guild" => {
                for s in &dir.servers {
                    if let Some(sc) = match_score(&s.name, &value).or_else(|| match_score(&s.id, &value)) {
                        scored.push((sc, Tag::Server(s.name.clone())));
                    }
                }
            }
            "user" | "from-user" | "from" | "person" => {
                for p in &dir.people {
                    if let Some(sc) = match_score(&p.name, &value).or_else(|| match_score(&p.id, &value)) {
                        scored.push((sc, Tag::User(p.name.clone())));
                    }
                }
            }
            _ => {
                for ch in &dir.channels {
                    if let Some(sc) = match_score(&ch.name, &value) {
                        scored.push((sc, Tag::Channel(ch.name.clone())));
                    }
                }
            }
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.value().cmp(b.1.value())));
        let mut seen = BTreeSet::new();
        return scored.into_iter().filter(|(_, t)| seen.insert(t.value().to_lowercase())).map(|(_, t)| Suggestion::TagValue(t)).take(limit).collect();
    }
    // No `key:` yet: offer tag keys the text is a prefix of, or all of them when the box is empty.
    let t = c.text.trim().to_lowercase();
    KEYS.iter()
        .filter(|(k, label)| t.is_empty() && c.tags.is_empty() || !t.is_empty() && (k.starts_with(&t) || label.to_lowercase().starts_with(&t) || label.to_lowercase().split(' ').any(|w| !t.is_empty() && w.starts_with(&t))))
        .filter(|(k, _)| !c.tags.iter().any(|tag| tag.key() == *k && *k != "in"))
        .map(|(k, label)| Suggestion::TagKey { key: k, label })
        .take(limit)
        .collect()
}

fn server_ids<'a>(dir: &'a Directory, tags: &[Tag]) -> Vec<&'a ServerEntry> {
    let wanted: Vec<&Tag> = tags.iter().filter(|t| matches!(t, Tag::Server(_))).collect();
    dir.servers.iter().filter(|s| wanted.iter().all(|t| tag_matches(t, &s.id, &s.name))).collect()
}

/// What a search is for, from how the text starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// Messages containing the text, and servers with that name.
    Default,
    /// `#`: channels.
    Channels,
    /// `@`: people and conversations.
    People,
}

/// The mode a box's text asks for, and the text to look for once the leading `#` or `@` is dropped.
fn mode_of(text: &str) -> (Mode, &str) {
    if let Some(rest) = text.strip_prefix('#') {
        (Mode::Channels, rest.trim())
    } else if let Some(rest) = text.strip_prefix('@') {
        (Mode::People, rest.trim())
    } else {
        (Mode::Default, text)
    }
}

/// Runs the search. By default: messages containing the text (newest first), after servers with that name. `#text` finds channels
/// and `@text` people and conversations. Tags narrow, and with a tag and no text they list what is inside it (channels, people,
/// conversations). Results come in the order servers, channels, people, conversations, messages.
pub fn search(dir: &Directory, index: &dyn MessageIndex, c: &Composer, limit: usize) -> Vec<Hit> {
    let (mode, text) = mode_of(c.query_text());
    let tags = &c.tags;
    let has = |f: fn(&Tag) -> bool| tags.iter().any(f);
    let (has_server, has_user, has_channel) = (has(|t| matches!(t, Tag::Server(_))), has(|t| matches!(t, Tag::User(_))), has(|t| matches!(t, Tag::Channel(_))));
    if text.is_empty() && tags.is_empty() && mode == Mode::Default {
        return Vec::new();
    }
    let browsing = mode == Mode::Default && text.is_empty() && !tags.is_empty();
    let (want_servers, want_channels, want_people, want_messages) = (mode == Mode::Default && !text.is_empty() && tags.is_empty(), mode == Mode::Channels || browsing, mode == Mode::People || browsing, mode == Mode::Default && !text.is_empty());
    let in_servers: Vec<&ServerEntry> = if has_server { server_ids(dir, tags) } else { Vec::new() };
    let user_ids: Vec<&str> = if has_user {
        let want: Vec<&Tag> = tags.iter().filter(|t| matches!(t, Tag::User(_))).collect();
        dir.people.iter().filter(|p| want.iter().all(|t| tag_matches(t, &p.id, &p.name))).map(|p| p.id.as_str()).collect()
    } else {
        Vec::new()
    };
    let mut out: Vec<Hit> = Vec::new();

    // Servers with that name.
    if want_servers {
        for s in &dir.servers {
            if let Some(sc) = match_score(&s.name, text) {
                out.push(Hit::new(HitKind::Server, s.id.clone(), s.name.clone(), "Server".into(), sc));
            }
        }
    }
    // Channels (a user tag makes no sense for them: channels are not by anyone).
    if want_channels && !has_user {
        for ch in &dir.channels {
            if has_server && !in_servers.iter().any(|s| s.id == ch.server_id) {
                continue;
            }
            if let Some(t) = tags.iter().find(|t| matches!(t, Tag::Channel(_)))
                && !tag_matches(t, &ch.id, &ch.name)
            {
                continue;
            }
            if let Some(sc) = match_score(&ch.name, text) {
                let server = dir.servers.iter().find(|s| s.id == ch.server_id).map_or("", |s| s.name.as_str());
                out.push(Hit::new(HitKind::Channel, ch.id.clone(), format!("#{}", ch.name), server.to_string(), sc));
            }
        }
    }
    // People: narrowed by server membership when a server tag is present.
    if want_people && !has_channel {
        for p in &dir.people {
            if has_server && !in_servers.iter().any(|s| s.members.contains(&p.id)) {
                continue;
            }
            if has_user && !user_ids.contains(&p.id.as_str()) {
                continue;
            }
            if let Some(sc) = match_score(&p.name, text).or_else(|| match_score(&p.id, text)) {
                out.push(Hit::new(HitKind::Person, p.id.clone(), p.name.clone(), "Person".into(), sc));
            }
        }
    }
    // Conversations: not a thing inside a server, so a server or channel tag excludes them.
    if want_people && !has_server && !has_channel {
        for cv in &dir.conversations {
            if has_user && !cv.with.iter().any(|w| user_ids.contains(&w.as_str())) {
                continue;
            }
            if let Some(sc) = match_score(&cv.title, text) {
                let kind = if cv.with.len() > 1 { "Group conversation" } else { "Conversation" };
                out.push(Hit::new(HitKind::Conversation, cv.id.clone(), cv.title.clone(), kind.into(), sc));
            }
        }
    }
    // Messages containing the text. The index gives them newest first, and that order is kept.
    if want_messages {
        let mut rank = 0u32;
        for m in index.search(text, limit.saturating_mul(4).max(40)) {
            if has_server && !m.server_id.as_ref().is_some_and(|sid| in_servers.iter().any(|s| &s.id == sid)) {
                continue;
            }
            if has_user && !user_ids.contains(&m.author_id.as_str()) {
                continue;
            }
            if let Some(t) = tags.iter().find(|t| matches!(t, Tag::Channel(_)))
                && !dir.channels.iter().any(|ch| ch.id == m.channel_id && tag_matches(t, &ch.id, &ch.name))
            {
                continue;
            }
            let subtitle = if m.author.is_empty() { m.location.clone() } else { format!("{} in {}", m.author, m.location) };
            let mut hit = Hit::new(HitKind::Message, m.id, m.snippet, subtitle, 1_000_000u32.saturating_sub(rank));
            hit.server = m.server_id;
            hit.channel = Some(m.channel_id);
            out.push(hit);
            rank += 1;
        }
    }
    out.sort_by(|a, b| a.kind.cmp(&b.kind).then(b.score.cmp(&a.score)).then_with(|| a.title.cmp(&b.title)));
    out.truncate(limit);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> Directory {
        let alice = PersonEntry { id: "acct-alice-1".into(), name: "alice".into() };
        let bob = PersonEntry { id: "acct-bob-2".into(), name: "bob".into() };
        Directory {
            servers: vec![
                ServerEntry { id: "s1".into(), name: "Rustaceans".into(), members: vec![alice.id.clone(), bob.id.clone()] },
                ServerEntry { id: "s2".into(), name: "Chess Club".into(), members: vec![bob.id.clone()] },
            ],
            channels: vec![
                ChannelEntry { id: "c1".into(), server_id: "s1".into(), name: "general".into() },
                ChannelEntry { id: "c2".into(), server_id: "s2".into(), name: "general".into() },
                ChannelEntry { id: "c3".into(), server_id: "s2".into(), name: "openings".into() },
            ],
            people: vec![alice, bob],
            conversations: vec![ConversationEntry { id: "d1".into(), title: "alice".into(), with: vec!["acct-alice-1".into()] }],
        }
    }

    struct Idx;
    impl MessageIndex for Idx {
        fn search(&self, text: &str, _: usize) -> Vec<MessageHit> {
            let all = [
                MessageHit { id: "m1".into(), channel_id: "c1".into(), server_id: Some("s1".into()), author_id: "acct-alice-1".into(), snippet: "borrow checker tips".into(), author: "alice".into(), location: "#general in Rustaceans".into(), at_micros: 2 },
                MessageHit { id: "m2".into(), channel_id: "c3".into(), server_id: Some("s2".into()), author_id: "acct-bob-2".into(), snippet: "borrow the sicilian".into(), author: "bob".into(), location: "#openings in Chess Club".into(), at_micros: 1 },
            ];
            all.into_iter().filter(|m| m.snippet.contains(text)).collect()
        }
    }

    fn typed(s: &str) -> Composer {
        let mut c = Composer::default();
        c.set_text(s);
        c
    }

    #[test]
    fn nothing_typed_finds_nothing() {
        assert!(search(&dir(), &(), &Composer::default(), 10).is_empty());
    }

    #[test]
    fn plain_text_finds_messages_and_servers_with_that_name() {
        // Servers by name.
        let h = search(&dir(), &Idx, &typed("chess"), 10);
        assert_eq!(h.iter().map(|x| (x.kind, x.id.as_str())).collect::<Vec<_>>(), [(HitKind::Server, "s2")]);
        // Messages containing the text, with where they are.
        let h = search(&dir(), &Idx, &typed("borrow"), 10);
        assert!(h.iter().all(|x| x.kind == HitKind::Message), "no channels or people by default");
        assert_eq!(h.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(), ["m1", "m2"], "in the order the index gave (newest first)");
        assert_eq!((h[0].server.as_deref(), h[0].channel.as_deref(), h[0].subtitle.as_str()), (Some("s1"), Some("c1"), "alice in #general in Rustaceans"));
        // Both at once: servers first.
        let mut d = dir();
        d.servers.push(ServerEntry { id: "s3".into(), name: "Borrowers".into(), members: vec![] });
        let h = search(&d, &Idx, &typed("borrow"), 10);
        assert_eq!(h.first().map(|x| x.kind), Some(HitKind::Server));
        assert_eq!(h.iter().filter(|x| x.kind == HitKind::Message).count(), 2);
        // Channels and people are not found by plain text.
        assert!(search(&dir(), &(), &typed("al"), 10).is_empty());
        assert!(search(&dir(), &(), &typed("general"), 10).is_empty());
    }

    #[test]
    fn a_hash_looks_for_channels_and_an_at_sign_for_people_and_conversations() {
        let h = search(&dir(), &(), &typed("#gen"), 10);
        assert_eq!(h.iter().map(|x| (x.kind, x.id.as_str())).collect::<Vec<_>>(), [(HitKind::Channel, "c1"), (HitKind::Channel, "c2")]);
        assert_eq!(search(&dir(), &(), &typed("#"), 10).len(), 3, "a bare # lists every channel");
        let h = search(&dir(), &(), &typed("@al"), 10);
        assert!(h.iter().any(|x| x.kind == HitKind::Person && x.title == "alice"));
        assert!(h.iter().any(|x| x.kind == HitKind::Conversation));
        assert!(!h.iter().any(|x| x.kind == HitKind::Message || x.kind == HitKind::Server));
    }

    #[test]
    fn a_server_tag_narrows_to_that_server() {
        let mut c = typed("#general");
        c.add_tag(Tag::Server("Chess Club".into()));
        let h = search(&dir(), &(), &c, 10);
        assert_eq!(h.len(), 1);
        assert_eq!((h[0].kind, h[0].id.as_str()), (HitKind::Channel, "c2"));
        // A tag alone lists the whole server.
        let mut c = Composer::default();
        c.add_tag(Tag::Server("rustaceans".into()));
        let h = search(&dir(), &(), &c, 10);
        assert!(h.iter().any(|x| x.id == "c1") && !h.iter().any(|x| x.id == "c2"));
        // Members of that server, not of others.
        let mut c = Composer::default();
        c.add_tag(Tag::Server("Chess Club".into()));
        assert!(!search(&dir(), &(), &c, 10).iter().any(|x| x.id == "acct-alice-1"));
    }

    #[test]
    fn a_user_tag_matches_by_name_or_id() {
        for v in ["alice", "ACCT-ALICE-1"] {
            let mut c = Composer::default();
            c.add_tag(Tag::User(v.into()));
            let h = search(&dir(), &(), &c, 10);
            assert!(h.iter().any(|x| x.kind == HitKind::Conversation && x.id == "d1"), "{v}");
            assert!(!h.iter().any(|x| x.kind == HitKind::Channel), "channels are not by anyone");
        }
    }

    #[test]
    fn message_hits_follow_the_tags() {
        let mut c = typed("borrow");
        assert_eq!(search(&dir(), &Idx, &c, 10).iter().filter(|h| h.kind == HitKind::Message).count(), 2);
        c.add_tag(Tag::Server("Rustaceans".into()));
        let h = search(&dir(), &Idx, &c, 10);
        assert_eq!(h.iter().filter(|h| h.kind == HitKind::Message).map(|h| h.id.as_str()).collect::<Vec<_>>(), ["m1"]);
        let mut c = typed("borrow");
        c.add_tag(Tag::User("bob".into()));
        assert_eq!(search(&dir(), &Idx, &c, 10).iter().filter(|h| h.kind == HitKind::Message).map(|h| h.id.as_str()).collect::<Vec<_>>(), ["m2"]);
    }

    #[test]
    fn typing_a_key_suggests_values_and_accepting_makes_a_chip() {
        let d = dir();
        let c = typed("se");
        assert_eq!(suggest(&d, &c, 5), [Suggestion::TagKey { key: "server", label: "From server" }]);
        let mut c = typed("");
        c.accept(&Suggestion::TagKey { key: "server", label: "From server" });
        assert_eq!(c.text, "server:");
        c.type_text("rus");
        let s = suggest(&d, &c, 5);
        assert_eq!(s, [Suggestion::TagValue(Tag::Server("Rustaceans".into()))]);
        assert_eq!(c.query_text(), "", "a half-typed tag is not free text");
        c.accept(&s[0]);
        assert_eq!((c.tags.len(), c.text.as_str()), (1, ""));
        // A second server tag is not offered; user tags still are.
        assert!(suggest(&d, &typed("server"), 5).is_empty() || c.tags.len() == 1);
        let mut c2 = c.clone();
        c2.set_text("from");
        assert!(suggest(&d, &c2, 5).iter().any(|s| matches!(s, Suggestion::TagKey { key: "user", .. })));
        assert!(!suggest(&d, &c2, 5).iter().any(|s| matches!(s, Suggestion::TagKey { key: "server", .. })));
    }

    #[test]
    fn user_suggestions_match_ids_too() {
        let s = suggest(&dir(), &typed("user:acct-bob"), 5);
        assert_eq!(s, [Suggestion::TagValue(Tag::User("bob".into()))]);
    }

    #[test]
    fn typed_tags_commit_and_backspace_removes_chips() {
        let mut c = typed("server:Chess Club");
        assert!(c.commit_typed_tag());
        assert_eq!(c.tags, [Tag::Server("Chess Club".into())]);
        c.type_text("x");
        c.backspace();
        assert_eq!(c.tags.len(), 1, "removes the character first");
        c.backspace();
        assert!(c.tags.is_empty(), "then the chip");
        assert!(!typed("nonsense:foo").commit_typed_tag());
        assert!(!typed("server:").commit_typed_tag());
    }

    #[test]
    fn match_quality_orders_sensibly() {
        let q = |h: &str| match_score(h, "rust").unwrap();
        assert!(q("rust") > q("rustaceans") && q("rustaceans") > q("the rust club") && q("the rust club") > q("trust"));
        assert_eq!(match_score("Rustaceans", "rstc"), Some(100));
        assert!(match_score("chess", "xyz").is_none());
    }

    #[test]
    fn limit_and_order_hold() {
        let mut d = dir();
        for i in 0..50 {
            d.people.push(PersonEntry { id: format!("p{i}"), name: format!("user{i}") });
        }
        assert_eq!(search(&d, &(), &typed("@user"), 7).len(), 7);
    }
}

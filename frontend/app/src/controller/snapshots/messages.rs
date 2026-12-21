//! The messages of a conversation as the window shows them: each made from the stored message, with what many of them repeat found once for the whole list.

use super::*;

/// What each message of a list is made from beyond itself, found once for the whole list instead of searched for by every message.
struct Lookups<'a> {
    /// Each message by its id (the first, where an id is repeated).
    by_id: std::collections::HashMap<&'a str, &'a StoredMessage>,
    /// How many messages (not deleted) hang in the thread that starts from each message.
    thread_replies: std::collections::HashMap<&'a str, usize>,
    /// Whether each member of the guild may have their links previewed.
    embed_links: std::collections::HashMap<&'a str, bool>,
    /// What many messages repeat, worked out once and shared between them: who sent them (the account), what a person is called now, their picture,
    /// and a name as it is shown (cleaned of what cannot be drawn).
    shared: std::cell::RefCell<Shared>,
}

/// The strings that messages of one person repeat, each kept once.
#[derive(Default)]
struct Shared {
    accounts: std::collections::HashMap<String, std::sync::Arc<str>>,
    called: std::collections::HashMap<String, String>,
    avatars: std::collections::HashMap<String, Option<std::sync::Arc<str>>>,
    shown: std::collections::HashMap<String, std::sync::Arc<str>>,
}

impl Lookups<'_> {
    /// An account id, shared by every message from it.
    fn account(&self, id: &str) -> std::sync::Arc<str> {
        let mut shared = self.shared.borrow_mut();
        if let Some(a) = shared.accounts.get(id) {
            return a.clone();
        }
        let a: std::sync::Arc<str> = id.into();
        shared.accounts.insert(id.to_owned(), a.clone());
        a
    }

    /// What `lookup` says for `key`, asked once.
    fn remembered(&self, key: &str, lookup: impl FnOnce() -> String) -> String {
        if let Some(v) = self.shared.borrow().called.get(key) {
            return v.clone();
        }
        let v = lookup();
        self.shared.borrow_mut().called.insert(key.to_owned(), v.clone());
        v
    }

    /// A person's picture id, asked once and shared.
    fn avatar(&self, account: &str, lookup: impl FnOnce() -> Option<String>) -> Option<std::sync::Arc<str>> {
        if let Some(v) = self.shared.borrow().avatars.get(account) {
            return v.clone();
        }
        let v: Option<std::sync::Arc<str>> = lookup().map(Into::into);
        self.shared.borrow_mut().avatars.insert(account.to_owned(), v.clone());
        v
    }

    /// A name as it is shown, once for each distinct name.
    fn shown_name(&self, raw: &str) -> std::sync::Arc<str> {
        let mut shared = self.shared.borrow_mut();
        if let Some(a) = shared.shown.get(raw) {
            return a.clone();
        }
        let a: std::sync::Arc<str> = emoji::clean(raw).as_str().into();
        shared.shown.insert(raw.to_owned(), a.clone());
        a
    }
}

impl<'a> Lookups<'a> {
    fn new(history: &'a [StoredMessage], admin: Option<&'a frontend_client::GuildAdmin>) -> Self {
        let mut by_id = std::collections::HashMap::with_capacity(history.len());
        let mut thread_replies = std::collections::HashMap::new();
        for m in history {
            by_id.entry(m.id.as_str()).or_insert(m);
            if !m.deleted && !m.thread.is_empty() {
                *thread_replies.entry(m.thread.as_str()).or_insert(0) += 1;
            }
        }
        let mut embed_links = std::collections::HashMap::new();
        for member in admin.into_iter().flat_map(|a| &a.members) {
            embed_links.entry(member.account.as_str()).or_insert(member.embed_links);
        }
        Self { by_id, thread_replies, embed_links, shared: Default::default() }
    }
}

/// The shape a message was protected in, for the lock beside it.
fn protection_of(m: &StoredMessage, disclosed: bool, direct: bool) -> Protection {
    if m.webhook {
        Protection::Webhook
    } else if disclosed {
        Protection::Disclosed
    } else if m.sealing == 2 {
        Protection::Unencrypted
    } else if !m.readable {
        Protection::NoKey
    } else if direct {
        Protection::Direct
    } else if m.sealing == 1 {
        Protection::Chosen
    } else {
        Protection::Channel
    }
}

/// A poll with its votes counted, for `me`.
fn poll_snap(m: &StoredMessage, me: &str) -> Option<Box<client_model::app::PollSnap>> {
    m.poll.as_ref().map(|p| {
        Box::new(client_model::app::PollSnap {
            options: p.options.iter().enumerate().map(|(i, text)| client_model::app::PollOptionSnap { text: emoji::clean(text), votes: m.votes.iter().filter(|v| v.choices.contains(&(i as u32))).count(), mine: m.votes.iter().any(|v| v.by == me && v.choices.contains(&(i as u32))) }).collect(),
            multi: p.multi,
            ends_at: p.ends_at,
            voters: m.votes.len(),
        })
    })
}

/// A message's reply line: who it answers and the start of what they wrote (as written now, with the people it names called by their names), or "a message" when it is gone.
fn reply_snap(m: &StoredMessage, lookups: &Lookups<'_>, flatten: &dyn Fn(&str) -> String) -> Option<Box<client_model::app::ReplySnap>> {
    if m.reply_to.is_empty() {
        return None;
    }
    let replied = lookups.by_id.get(m.reply_to.as_str()).copied();
    let (name, quoted) = replied.map_or(("a message".to_owned(), String::new()), |x| (if x.name.is_empty() { "someone".to_owned() } else { x.name.clone() }, flatten(&x.text).chars().take(80).collect()));
    Some(Box::new(client_model::app::ReplySnap {
        name,
        quoted,
        to: m.reply_to.clone(),
        author: replied.map(|x| x.sender.clone()).unwrap_or_default(),
        pinged: replied.is_some_and(|x| m.mentions.contains(&x.sender)),
    }))
}

/// What a message's sender is called on it: what the message says for a webhook, otherwise what this device calls them now (what the message says when it has no name for them).
fn shown_name(c: &Client, lookups: &Lookups<'_>, m: &StoredMessage, guild: Option<&shared_core::GuildId>) -> String {
    if m.webhook || m.sender.starts_with("webhook:") {
        return m.name.clone();
    }
    let called = lookups.remembered(&m.sender, || guild.map_or_else(|| c.display_name(&m.sender), |g| c.display_name_in(g, &m.sender)));
    if called.is_empty() { m.name.clone() } else { called }
}

/// One stored message as the window shows it.
fn message_snap(c: &Client, lookups: &Lookups<'_>, flatten: &dyn Fn(&str) -> String, m: &StoredMessage, me: &str, direct: bool, guild: Option<&shared_core::GuildId>) -> MessageSnap {
    // A message you could not read, but that a report has made visible to you (with the original sender's signature checked).
    let disclosed = if m.readable || m.webhook { None } else { c.disclosure(&m.id) };
    MessageSnap {
        seq: m.seq,
        id: m.id.clone(),
        edited: m.edited,
        deleted: m.deleted,
        reply: reply_snap(m, lookups, flatten),
        files: m.files.iter().map(|f| FileSnap { id: f.id.clone(), name: f.name.clone(), media_type: f.media_type.clone(), size: f.size, spoiler: f.spoiler }).collect(),
        reactions: m.reactions.iter().map(|r| ReactionSnap { emoji: emoji::clean(&r.emoji), count: r.by.len(), mine: r.by.iter().any(|b| b == me) }).collect(),
        mine: m.sender == me,
        sender: lookups.account(&m.sender),
        avatar: if m.webhook { None } else { lookups.avatar(&m.sender, || c.avatar_id_of(&m.sender)) },
        name: lookups.shown_name(&shown_name(c, lookups, m, guild)),
        text: emoji::clean(disclosed.map_or(&m.text, |d| &d.text)),
        readable: m.readable || disclosed.is_some(),
        at_micros: m.at,
        mentions_me: (m.mentions_you || c.was_pinged(&m.id)) && m.sender != me,
        thread: m.thread.clone(),
        may_embed: guild.is_none() || lookups.embed_links.get(m.sender.as_str()).copied().unwrap_or(true),
        thread_replies: lookups.thread_replies.get(m.id.as_str()).copied().unwrap_or(0),
        poll: poll_snap(m, me),
        webhook: m.webhook,
        disclosure: disclosed.map(|d| Box::new(DisclosureSnap { verified: d.verified, detail: d.detail.clone(), reporter: emoji::clean(&d.reporter) })),
        protection: protection_of(m, disclosed.is_some(), direct),
    }
}

/// Makes the messages of one conversation as the window shows them: the ones to show, in order.
pub(in crate::controller) fn message_snaps(c: &Client, history: &[StoredMessage], me: &str, direct: bool, guild: Option<&shared_core::GuildId>) -> Vec<MessageSnap> {
    // A quoted message shows who it names as they are called now: a stored mention is an account, not a name.
    let admin = guild.and_then(|g| c.admin(g));
    let flatten = |text: &str| -> String {
        use client_model::members::{Target, flatten_mentions};
        let Some(a) = admin else { return text.to_owned() };
        flatten_mentions(text, &|t| match t {
            Target::Account(acc) => a.members.iter().find(|m| m.account == *acc).map_or_else(|| "unknown member".to_owned(), |m| m.name.clone()),
            Target::Role(id) => a.roles.iter().find(|r| r.id == *id).map_or_else(|| "unknown role".to_owned(), |r| r.name.clone()),
            Target::Everyone => "everyone".to_owned(),
            Target::Online => "online".to_owned(),
        })
    };
    let lookups = Lookups::new(history, admin);
    history
        .iter()
        // A deleted message is gone from the screen; the history keeps its slot so replies and the receipt chain still line up.
        // So are messages from someone you ignore or block: stored, never shown.
        .filter(|m| !m.deleted && m.system.is_none() && (m.sender == me || !c.is_hidden(&m.sender)))
        .map(|m| message_snap(c, &lookups, &flatten, m, me, direct, guild))
        .collect()
}

/// The threads of a channel: the ones that have been named (or made private), and the ones that only hang from a message that has replies.
pub(in crate::controller) fn thread_snaps(history: &[StoredMessage], me: &str, may_manage: bool) -> Vec<client_model::app::ThreadSnap> {
    use client_model::app::ThreadSnap;
    let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for h in history.iter().filter(|h| !h.deleted && !h.thread.is_empty()) {
        *counts.entry(h.thread.as_str()).or_insert(0) += 1;
    }
    let replies = |id: &str| counts.get(id).copied().unwrap_or(0);
    let mut out: Vec<ThreadSnap> = history
        .iter()
        .filter_map(|h| h.system.as_ref().filter(|s| s.kind == "thread").map(|s| (h, s)))
        .map(|(h, s)| ThreadSnap { id: s.subject.clone(), name: emoji::clean(&s.text), private: s.private, archived: s.archived, named: true, owner: h.sender.clone(), members: s.members.clone(), replies: replies(&s.subject), can_manage: h.sender == me || may_manage })
        .collect();
    // A thread nobody has named: it hangs from a message, and takes that message's first words as its name.
    let mut ids: Vec<&str> = history.iter().filter(|h| !h.thread.is_empty() && !h.deleted).map(|h| h.thread.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    let named: Vec<String> = out.iter().map(|t| t.id.clone()).collect();
    for id in ids.into_iter().filter(|id| !named.iter().any(|n| n == id)) {
        let root = history.iter().find(|h| h.id == id);
        let name: String = root.map_or("Thread".to_owned(), |r| r.text.chars().take(40).collect());
        out.push(ThreadSnap { id: id.to_owned(), name: emoji::clean(&name), private: false, archived: false, named: false, owner: root.map(|r| r.sender.clone()).unwrap_or_default(), members: Vec::new(), replies: replies(id), can_manage: may_manage || root.is_some_and(|r| r.sender == me) });
    }
    out
}

#[cfg(test)]
mod sharing_tests {
    use super::*;

    /// A channel shows thousands of messages from a few people: what each repeats is kept once.
    #[test]
    fn messages_of_one_person_share_their_account_and_picture() {
        let lookups = Lookups::new(&[], None);
        assert!(std::sync::Arc::ptr_eq(&lookups.account("ab12"), &lookups.account("ab12")));
        let (mut asked, mut calls) = (None, 0);
        for _ in 0..3 {
            let a = lookups.avatar("ab12", || {
                calls += 1;
                Some("pic".to_owned())
            });
            if let Some(first) = &asked {
                assert!(std::sync::Arc::ptr_eq(first, a.as_ref().unwrap()));
            }
            asked = a;
        }
        assert_eq!(calls, 1, "their picture is looked up once");
        assert!(std::sync::Arc::ptr_eq(&lookups.shown_name("Ann"), &lookups.shown_name("Ann")));
    }
}

//! Member list and bot rules (RFC 0001 section 18.1).
//!
//! A bot is an ordinary member that runs a client, so it reads plaintext. Clients MUST badge bots, list
//! them separately, and show what a bot will be able to read *before* it is added.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub id: String,
    pub name: String,
    /// The account's DeviceCerts carry `kind = 1`. Self-declared: a person can still run a client that copies messages.
    pub is_bot: bool,
    pub online: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberSections {
    pub people_online: Vec<Member>,
    pub people_offline: Vec<Member>,
    /// Always its own section, never mixed into the people.
    pub bots: Vec<Member>,
}

/// Splits a member list into the sections shown in the UI, each sorted by name.
pub fn sections(members: &[Member]) -> MemberSections {
    let mut s = MemberSections { people_online: vec![], people_offline: vec![], bots: vec![] };
    for m in members {
        match (m.is_bot, m.online) {
            (true, _) => s.bots.push(m.clone()),
            (false, true) => s.people_online.push(m.clone()),
            (false, false) => s.people_offline.push(m.clone()),
        }
    }
    for v in [&mut s.people_online, &mut s.people_offline, &mut s.bots] {
        v.sort_by_key(|m| m.name.to_lowercase());
    }
    s
}

/// Fuzzy member search for the mention picker. The input is restricted to this server's known roster;
/// it never turns a name into a federated identity by guessing.
pub fn mention_suggestions(members: &[Member], query: &str, limit: usize) -> Vec<Member> {
    let needle = query.trim().trim_start_matches('@').to_lowercase();
    if needle.is_empty() || limit == 0 {
        return Vec::new();
    }

    let mut ranked: Vec<(u8, usize, Member)> = members
        .iter()
        .filter_map(|member| {
            let name = member.name.to_lowercase();
            let id = member.id.to_lowercase();
            let score = if name.starts_with(&needle) {
                Some((0, 0))
            } else if name.contains(&needle) {
                Some((1, 0))
            } else if is_subsequence(&needle, &name) {
                Some((2, name.chars().count().saturating_sub(needle.chars().count())))
            } else {
                let distance = edit_distance(&needle, &name);
                (needle.chars().count() >= 3 && distance <= 2).then_some((3, distance))
            }
            .or_else(|| id.contains(&needle).then_some((4, 0)));
            score.map(|(class, distance)| (class, distance, member.clone()))
        })
        .collect();
    ranked.sort_by(|a, b| (a.0, a.1, a.2.name.to_lowercase(), &a.2.id).cmp(&(b.0, b.1, b.2.name.to_lowercase(), &b.2.id)));
    ranked.into_iter().take(limit).map(|(_, _, member)| member).collect()
}

fn is_subsequence(needle: &str, haystack: &str) -> bool {
    let mut chars = haystack.chars();
    needle.chars().all(|wanted| chars.by_ref().any(|got| got == wanted))
}

fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ac) in a.chars().enumerate() {
        let mut current = Vec::with_capacity(prev.len());
        current.push(i + 1);
        for (j, bc) in b.iter().enumerate() {
            let left = current.last().copied().unwrap_or(0);
            let up = prev.get(j + 1).copied().unwrap_or(0);
            let diagonal = prev.get(j).copied().unwrap_or(0);
            current.push((up + 1).min(left + 1).min(diagonal + usize::from(ac != *bc)));
        }
        prev = current;
    }
    prev.last().copied().unwrap_or(usize::MAX)
}

/// The `@word` being typed at the end of the composer: where it starts (a byte offset) and what follows the `@`. It only counts
/// at the start of the text or after whitespace, so an e-mail address is not a mention.
pub fn active_mention_query(text: &str) -> Option<(usize, &str)> {
    let (before, query) = text.rsplit_once('@')?;
    let starts_word = before.chars().next_back().is_none_or(char::is_whitespace);
    (starts_word && !query.contains(char::is_whitespace)).then_some((before.len(), query))
}

/// How a member is written into a message: `@name`, or `@[name]` when the name has spaces.
pub fn mention_token(name: &str) -> String {
    if name.chars().any(char::is_whitespace) { format!("@[{name}]") } else { format!("@{name}") }
}

/// The composer text with the `@word` that starts at `start` replaced by a finished mention of `name`.
pub fn complete_mention(text: &str, start: usize, name: &str) -> String {
    format!("{}{} ", text.get(..start).unwrap_or(text), mention_token(name))
}

/// Whom a mention in a message names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// A member of the server (hex account id).
    Account(String),
    /// A role (hex role id): everyone who holds it.
    Role(String),
    /// `@everyone`: everyone who may read the channel.
    Everyone,
    /// `@online`: the people who were online when it was sent.
    Online,
}

/// One mention found in a text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// Byte offsets of the whole mention in the text, `@` and any brackets included.
    pub start: usize,
    pub end: usize,
    /// The name as written (without `@` or brackets).
    pub label: String,
    pub target: Target,
}

/// Finds the mentions in `text`: `@name` or `@[name with spaces]` where the name is a roster entry (name, hex account id), matched
/// without regard to case and ending at a word boundary, and, when `special` is set (the person may mention everyone), a role
/// (name, hex role id), `@everyone` or `@online`.
/// Code spans and fences are skipped, and so is any `@word` that is not a known name or that follows a non-space (an e-mail address).
/// When two members share a name the first in the roster is the target; use [`accounts_named`] to reach all of them.
pub fn find_mentions(text: &str, roster: &[(String, String)], roles: &[(String, String)], special: bool) -> Vec<Found> {
    if !text.contains('@') {
        return Vec::new();
    }
    let mut known: Vec<(&str, Target)> = roster.iter().filter(|(n, _)| !n.is_empty() && !n.contains(['[', ']'])).map(|(n, a)| (n.as_str(), Target::Account(a.clone()))).collect();
    if special {
        known.extend(roles.iter().filter(|(n, _)| !n.is_empty() && !n.contains(['[', ']'])).map(|(n, id)| (n.as_str(), Target::Role(id.clone()))));
        known.insert(0, ("everyone", Target::Everyone));
        known.insert(1, ("online", Target::Online));
    }
    known.sort_by_key(|(n, _)| std::cmp::Reverse(n.chars().count()));
    let mut out = Vec::new();
    let (mut fenced, mut offset) = (false, 0usize);
    for line in text.split('\n') {
        let line_start = offset;
        offset += line.len() + 1;
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        let (mut in_code, mut prev) = (false, None::<char>);
        let mut pos = 0usize;
        while let Some(c) = line.get(pos..).and_then(|r| r.chars().next()) {
            let rest = line.get(pos..).unwrap_or_default();
            if c == '`' {
                in_code = !in_code;
            }
            if c == '@'
                && !in_code
                && prev.is_none_or(char::is_whitespace)
                && let Some((len, label, target)) = mention_at(rest, &known)
            {
                out.push(Found { start: line_start + pos, end: line_start + pos + len, label, target });
                prev = rest.get(..len).and_then(|m| m.chars().next_back());
                pos += len;
                continue;
            }
            prev = Some(c);
            pos += c.len_utf8();
        }
    }
    out
}

/// Every roster entry that goes by `label` (names are not unique), as hex account ids.
pub fn accounts_named(roster: &[(String, String)], label: &str) -> Vec<String> {
    let want = label.to_lowercase();
    roster.iter().filter(|(n, _)| n.to_lowercase() == want).map(|(_, a)| a.clone()).collect()
}

/// Rewrites the mentions [`find_mentions`] finds as links to `#mention:<account>`, `#mention:everyone` or `#mention:online`, which
/// the message view draws as highlighted text and opens the profile for.
pub fn highlight_mentions(text: &str, roster: &[(String, String)], roles: &[(String, String)]) -> String {
    let found = find_mentions(text, roster, roles, true);
    if found.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + found.len() * 24);
    let mut at = 0usize;
    for f in &found {
        let (Some(before), Some(mention)) = (text.get(at..f.start), text.get(f.start..f.end)) else { continue };
        let link = match &f.target {
            Target::Account(a) => format!("#mention:{a}"),
            Target::Role(_) => "#mention:role".to_owned(),
            Target::Everyone => "#mention:everyone".to_owned(),
            Target::Online => "#mention:online".to_owned(),
        };
        out.push_str(before);
        out.push_str(&format!("[{mention}]({link})"));
        at = f.end;
    }
    out.push_str(text.get(at..).unwrap_or_default());
    out
}

/// If `highlighted` (text as [`highlight_mentions`] left it) names exactly one person, as a person and nothing else that is a link (no role,
/// `@everyone`, `@online`, other person or address), that person's account. Such a message can show its mention in that person's own color;
/// the Markdown view has one color for all the links in a message, so any other mix keeps the ordinary link color.
pub fn lone_mentioned_account(highlighted: &str) -> Option<String> {
    const OPEN: &str = "](#mention:";
    let mut account: Option<&str> = None;
    let mut rest = highlighted;
    let mut plain = String::with_capacity(highlighted.len());
    while let Some(at) = rest.find(OPEN) {
        // The link text begins at the last `[` before it; everything before that is ordinary text.
        let before = rest.get(..at).unwrap_or_default();
        let text_start = before.rfind('[')?;
        plain.push_str(before.get(..text_start).unwrap_or_default());
        let after = rest.get(at + OPEN.len()..).unwrap_or_default();
        let end = after.find(')')?;
        let who = after.get(..end)?;
        if matches!(who, "everyone" | "online" | "role") || account.is_some_and(|a| a != who) {
            return None;
        }
        account = Some(who);
        rest = after.get(end + 1..).unwrap_or_default();
    }
    plain.push_str(rest);
    // Any other link in what is left (written as a link, as an address, or as an autolink) means the color cannot be the person's.
    let lower = plain.to_lowercase();
    if lower.contains("](") || lower.contains("http://") || lower.contains("https://") || lower.contains("www.") || lower.contains("[[") {
        return None;
    }
    account.map(str::to_owned)
}

/// The length of the mention that `rest` (which starts with `@`) opens, with its label and target.
fn mention_at(rest: &str, known: &[(&str, Target)]) -> Option<(usize, String, Target)> {
    let body = rest.strip_prefix('@')?;
    if let Some(inner) = body.strip_prefix('[') {
        let (name, _) = inner.split_once(']')?;
        let (_, target) = known.iter().find(|(n, _)| n.to_lowercase() == name.to_lowercase())?;
        return Some((name.len() + 3, name.to_owned(), target.clone()));
    }
    known.iter().find_map(|(n, target)| {
        let (head, after) = body.split_at_checked(n.len())?;
        (head.to_lowercase() == n.to_lowercase() && after.chars().next().is_none_or(|c| !c.is_alphanumeric() && c != '_')).then(|| (n.len() + 1, head.to_owned(), target.clone()))
    })
}

// ---- mentions as they are stored -------------------------------------------------------------------------------------------------------
//
// A mention is typed as `@name`, but what is sent is `<@ACCOUNT>`: the full hex account id (the identity server's id and the person's id on it),
// or `<@&ROLE>` for a role. A name can change (a nickname) and can be shared (two people called Alex, or the same handle on two identity
// servers), an account id can do neither, so the mention keeps pointing at the same person. `@everyone` and `@online` stay as written.
// Wherever a message is shown the token is turned back into the person's current name.

/// A stored mention found in a text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// Byte offsets of the whole `<@...>`.
    pub start: usize,
    pub end: usize,
    pub target: Target,
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// How a person is written into a message.
/// Where an account lives now, given the moves a server has recorded (old, current): follows a chain, and an account that never moved is itself.
pub fn current_account<'a>(moved: &'a [(String, String)], account: &'a str) -> &'a str {
    let mut at = account;
    for _ in 0..=moved.len() {
        match moved.iter().find(|(old, _)| old == at) {
            Some((_, now)) => at = now,
            None => break,
        }
    }
    at
}

pub fn account_token(account: &str) -> String {
    format!("<@{}>", account.to_ascii_lowercase())
}

/// How a role is written into a message.
pub fn role_token(role: &str) -> String {
    format!("<@&{}>", role.to_ascii_lowercase())
}

/// The stored mentions in `text` (outside code spans and fences): `<@` and 64 hex digits (a person) or `<@&` and 32 (a role), then `>`.
pub fn find_tokens(text: &str) -> Vec<Token> {
    if !text.contains("<@") {
        return Vec::new();
    }
    let mut out = Vec::new();
    let (mut fenced, mut offset) = (false, 0usize);
    for line in text.split('\n') {
        let line_start = offset;
        offset += line.len() + 1;
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        let (mut in_code, mut pos) = (false, 0usize);
        while let Some(c) = line.get(pos..).and_then(|r| r.chars().next()) {
            let rest = line.get(pos..).unwrap_or_default();
            if c == '`' {
                in_code = !in_code;
            }
            if !in_code && let Some(body) = rest.strip_prefix("<@") {
                let (role, body) = body.strip_prefix('&').map_or((false, body), |b| (true, b));
                if let Some((id, _)) = body.split_once('>')
                    && is_hex(id, if role { 32 } else { 64 })
                {
                    let len = 2 + usize::from(role) + id.len() + 1;
                    let target = if role { Target::Role(id.to_ascii_lowercase()) } else { Target::Account(id.to_ascii_lowercase()) };
                    out.push(Token { start: line_start + pos, end: line_start + pos + len, target });
                    pos += len;
                    continue;
                }
            }
            pos += c.len_utf8();
        }
    }
    out
}

/// Turns the `@name` mentions typed in `text` into stored mentions. Only a name that points at exactly one roster entry is turned: where two
/// entries share a label the mention is left as text, so it names nobody rather than the wrong person (the message box offers such people as
/// `Name #1a2b`, which is unique). `special` is whether the person may mention roles, `@everyone` and `@online`.
pub fn encode_mentions(text: &str, roster: &[(String, String)], roles: &[(String, String)], special: bool) -> String {
    let found = find_mentions(text, roster, roles, special);
    if found.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + found.len() * 70);
    let mut at = 0usize;
    for f in &found {
        let (Some(before), Some(typed)) = (text.get(at..f.start), text.get(f.start..f.end)) else { continue };
        out.push_str(before);
        match &f.target {
            Target::Account(a) if accounts_named(roster, &f.label).len() == 1 => out.push_str(&account_token(a)),
            Target::Account(_) => out.push_str(typed),
            Target::Role(id) => out.push_str(&role_token(id)),
            Target::Everyone | Target::Online => out.push_str(typed),
        }
        at = f.end;
    }
    out.push_str(text.get(at..).unwrap_or_default());
    out
}

/// Rewrites every stored mention in `text` with `show(target)`, which is given the whole replacement (`@name`, or a marked or linked form).
fn rewrite_tokens(text: &str, show: &dyn Fn(&Target) -> String) -> String {
    let tokens = find_tokens(text);
    if tokens.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0usize;
    for t in &tokens {
        out.push_str(text.get(at..t.start).unwrap_or_default());
        out.push_str(&show(&t.target));
        at = t.end;
    }
    out.push_str(text.get(at..).unwrap_or_default());
    out
}

/// `label` as it is written after an `@` when typed: in brackets if it has spaces.
fn typed(label: &str) -> String {
    mention_token(label)
}

/// The text with each stored mention as the name it has now (`@name`): for a line that quotes a message, a preview, a search.
pub fn flatten_mentions(text: &str, label_of: &dyn Fn(&Target) -> String) -> String {
    rewrite_tokens(text, &|t| format!("@{}", label_of(t)))
}

/// The text as it is typed: each stored mention as `@name` or `@[name with spaces]`, which the message box turns back into the same mention
/// when it is sent (used when a message is opened for editing).
pub fn typed_mentions(text: &str, label_of: &dyn Fn(&Target) -> String) -> String {
    rewrite_tokens(text, &|t| typed(&label_of(t)))
}

/// The text with each stored mention as a Markdown link `[@name](#mention:ID)` (`#mention:role` for a role): how the Markdown view draws one.
pub fn linked_mentions(text: &str, label_of: &dyn Fn(&Target) -> String) -> String {
    rewrite_tokens(text, &|t| {
        let label = label_of(t).replace(['[', ']', '\n'], " ");
        match t {
            Target::Account(a) => format!("[@{label}](#mention:{a})"),
            _ => format!("[@{label}](#mention:role)"),
        }
    })
}

pub use cryptiom_constants::frontend::model::members::MARK_OPEN;
pub use cryptiom_constants::frontend::model::members::MARK_CLOSE;

/// The text with each stored mention as `@name` between [`MARK_OPEN`] and [`MARK_CLOSE`], so that after the text has been through Markdown the
/// places the mentions ended up can be found and colored.
pub fn marked_mentions(text: &str, label_of: &dyn Fn(&Target) -> String) -> String {
    rewrite_tokens(text, &|t| format!("{MARK_OPEN}@{}{MARK_CLOSE}", label_of(t).replace([MARK_OPEN, MARK_CLOSE, '\n'], " ")))
}

/// Gives a person who shares a label with someone else a short tail, `Name #1a2b` (the last four digits of the account), so each roster entry
/// is unique. People with a label of their own are left alone. Input and output are `(label, account)`.
pub fn disambiguate(roster: &[(String, String)]) -> Vec<(String, String)> {
    roster
        .iter()
        .map(|(label, account)| {
            let shared = roster.iter().filter(|(l, a)| l.to_lowercase() == label.to_lowercase() && a != account).count() > 0;
            if shared {
                let tail: String = account.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
                (format!("{label} #{tail}"), account.clone())
            } else {
                (label.clone(), account.clone())
            }
        })
        .collect()
}

pub use cryptiom_constants::frontend::model::members::BOT_BADGE;

/// The consent text shown before adding a bot. It names every channel the bot would read, and says
/// plainly that its operator receives the plaintext.
pub fn bot_consent(bot_name: &str, readable_channels: &[String]) -> String {
    let list = if readable_channels.is_empty() { "no channels".to_string() } else { readable_channels.iter().map(|c| format!("#{c}")).collect::<Vec<_>>().join(", ") };
    format!(
        "{bot_name} will be able to read everything in {list}. Whoever runs {bot_name} receives that text in plain form, and end-to-end encryption does not protect it from them."
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_moved_account_resolves_through_a_chain_and_loops_end() {
        let moved = vec![("a".to_owned(), "b".to_owned()), ("b".to_owned(), "c".to_owned())];
        assert_eq!(current_account(&moved, "a"), "c");
        assert_eq!(current_account(&moved, "c"), "c");
        assert_eq!(current_account(&moved, "z"), "z");
        let looped = vec![("a".to_owned(), "b".to_owned()), ("b".to_owned(), "a".to_owned())];
        let _ = current_account(&looped, "a");
    }

    use super::*;

    fn m(name: &str, bot: bool, online: bool) -> Member {
        Member { id: name.into(), name: name.into(), is_bot: bot, online }
    }

    fn account(n: char) -> String {
        std::iter::repeat_n(n, 64).collect()
    }

    #[test]
    fn a_typed_mention_is_stored_as_the_persons_account_and_survives_a_rename() {
        let (alice, bob) = (account('a'), account('b'));
        let roster = vec![("Alice".to_owned(), alice.clone()), ("Bob".to_owned(), bob.clone())];
        let stored = encode_mentions("hi @Alice and @[Bob], not @Carol or me@Alice", &roster, &[], false);
        assert_eq!(stored, format!("hi <@{alice}> and <@{bob}>, not @Carol or me@Alice"));
        // Shown, it follows whatever the person is called now.
        let who = alice.clone();
        let named = |label: &'static str| { let who = who.clone(); move |t: &Target| if *t == Target::Account(who.clone()) { label.to_owned() } else { "someone".to_owned() } };
        assert_eq!(flatten_mentions(&stored, &named("Alice")), "hi @Alice and @someone, not @Carol or me@Alice");
        assert_eq!(flatten_mentions(&stored, &named("Ali the Great")), "hi @Ali the Great and @someone, not @Carol or me@Alice");
        assert_eq!(typed_mentions(&stored, &named("Ali the Great")), "hi @[Ali the Great] and @someone, not @Carol or me@Alice");
        assert!(linked_mentions(&stored, &named("Alice")).starts_with(&format!("hi [@Alice](#mention:{alice})")));
    }

    #[test]
    fn two_people_with_the_same_name_are_told_apart_by_account_never_guessed() {
        let (one, two) = ("1".repeat(63) + "a", "2".repeat(63) + "b");
        let plain = vec![("Alex".to_owned(), one.clone()), ("Alex".to_owned(), two.clone())];
        // Typed as an ordinary name it names nobody.
        assert_eq!(encode_mentions("hello @Alex", &plain, &[], false), "hello @Alex");
        // The message box offers them with a tail, which is unique, and that resolves to exactly one.
        let told = disambiguate(&plain);
        assert_eq!(told[0].0, "Alex #111a");
        assert_eq!(told[1].0, "Alex #222b");
        assert_eq!(encode_mentions("hello @[Alex #222b]", &told, &[], false), format!("hello <@{two}>"));
        // A person with a label of their own is left alone.
        assert_eq!(disambiguate(&[("Sam".into(), one.clone())])[0].0, "Sam");
    }

    #[test]
    fn stored_mentions_are_found_only_when_whole_and_outside_code() {
        let a = account('c');
        let role = "d".repeat(32);
        let text = format!("<@{a}> <@&{role}> `<@{a}>` <@{}> <@zz> <{a}>", "e".repeat(10));
        let found = find_tokens(&text);
        assert_eq!(found.iter().map(|t| t.target.clone()).collect::<Vec<_>>(), vec![Target::Account(a.clone()), Target::Role(role.clone())]);
        assert_eq!(find_tokens("```\n<@x>\n```"), vec![]);
        // Letters of either case are the same account.
        assert_eq!(find_tokens(&format!("<@{}>", a.to_uppercase()))[0].target, Target::Account(a));
        // Marked for coloring.
        let marked = marked_mentions(&format!("x <@{}> y", "f".repeat(64)), &|_| "Eve".into());
        assert_eq!(marked, format!("x {MARK_OPEN}@Eve{MARK_CLOSE} y"));
    }

    #[test]
    fn bots_are_listed_separately_whatever_their_status() {
        let s = sections(&[m("zed", false, true), m("Amy", false, true), m("bob", false, false), m("modbot", true, true), m("auditbot", true, false)]);
        assert_eq!(s.people_online.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["Amy", "zed"]);
        assert_eq!(s.people_offline.len(), 1);
        assert_eq!(s.bots.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["auditbot", "modbot"]);
        assert!(!s.people_online.iter().chain(&s.people_offline).any(|x| x.is_bot));
    }

    #[test]
    fn mention_search_is_fuzzy_but_stays_inside_the_known_member_roster() {
        let members = [m("alice", false, true), m("alicia", false, false), m("bob", false, true)];
        let found = mention_suggestions(&members, "@alce", 8);
        assert_eq!(found.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["alice"]);
        assert_eq!(mention_suggestions(&members, "", 8).len(), 0);
        assert_eq!(mention_suggestions(&members, "not-a-member", 8).len(), 0);
    }

    #[test]
    fn the_consent_text_names_every_channel_and_the_plaintext_exposure() {
        let t = bot_consent("modbot", &["general".into(), "rules".into()]);
        assert!(t.contains("#general") && t.contains("#rules") && t.contains("plain form"));
        assert!(bot_consent("x", &[]).contains("no channels"));
    }

    #[test]
    fn the_mention_being_typed_is_found_and_completed() {
        assert_eq!(active_mention_query("hi @al"), Some((3, "al")));
        assert_eq!(active_mention_query("@"), Some((0, "")));
        assert_eq!(active_mention_query("mail me@al"), None);
        assert_eq!(active_mention_query("@al done"), None);
        assert_eq!(complete_mention("hi @al", 3, "alice"), "hi @alice ");
        assert_eq!(complete_mention("@l", 0, "Local fox"), "@[Local fox] ");
    }

    fn roster() -> Vec<(String, String)> {
        vec![("alice".into(), "a1".into()), ("Local fox".into(), "b2".into()), ("alice".into(), "c3".into())]
    }

    #[test]
    fn only_known_names_are_found_and_code_is_left_alone() {
        let r = roster();
        assert_eq!(highlight_mentions("hey @Alice, and @[Local fox]!", &r, &[]), "hey [@Alice](#mention:a1), and [@[Local fox]](#mention:b2)!");
        assert_eq!(highlight_mentions("@everyone @online hi", &r, &[]), "[@everyone](#mention:everyone) [@online](#mention:online) hi");
        assert_eq!(highlight_mentions("@alicex and a@alice and @bob", &r, &[]), "@alicex and a@alice and @bob");
        assert_eq!(highlight_mentions("`@alice`\n```\n@alice\n```\n@alice", &r, &[]), "`@alice`\n```\n@alice\n```\n[@alice](#mention:a1)");
        assert_eq!(highlight_mentions("ünï @alice", &r, &[]), "ünï [@alice](#mention:a1)");
    }

    #[test]
    fn roles_are_named_like_people_but_only_by_those_allowed() {
        let r = roster();
        let roles = vec![("Moderators".to_owned(), "r1".to_owned())];
        let found = find_mentions("ping @Moderators and @alice", &r, &roles, true);
        assert_eq!(found.iter().map(|f| f.target.clone()).collect::<Vec<_>>(), [Target::Role("r1".into()), Target::Account("a1".into())]);
        assert_eq!(find_mentions("ping @Moderators", &r, &roles, false), vec![], "a role needs the permission");
        assert_eq!(highlight_mentions("@Moderators", &r, &roles), "[@Moderators](#mention:role)");
    }

    #[test]
    fn a_message_naming_one_person_and_no_other_link_takes_that_persons_color() {
        let r = roster();
        let one = |t: &str| lone_mentioned_account(&highlight_mentions(t, &r, &[]));
        assert_eq!(one("hello @Alice, how are you"), Some("a1".to_owned()));
        assert_eq!(one("@alice and @alice again"), Some("a1".to_owned()), "the same person twice");
        assert_eq!(one("no mention here"), None);
        assert_eq!(one("@alice and @[Local fox]"), None, "two people: one color cannot be both");
        assert_eq!(one("@alice and @everyone"), None, "a non-person mention keeps the blue");
        assert_eq!(one("@alice see https://example.com"), None, "a real link would take the person's color too");
        assert_eq!(one("@alice see [this](https://example.com)"), None);
        assert_eq!(one("@alice **bold** and `code`"), Some("a1".to_owned()), "formatting is not a link");
    }

    #[test]
    fn special_mentions_are_found_only_when_allowed_and_names_can_be_shared() {
        let r = roster();
        let text = "@everyone and @online and @alice";
        assert_eq!(find_mentions(text, &r, &[], false).len(), 1, "the person may not use them");
        let all = find_mentions(text, &r, &[], true);
        assert_eq!(all.iter().map(|f| f.target.clone()).collect::<Vec<_>>(), [Target::Everyone, Target::Online, Target::Account("a1".into())]);
        assert_eq!((all[2].start, all[2].end, all[2].label.as_str()), (26, 32, "alice"));
        assert_eq!(accounts_named(&r, "Alice"), ["a1", "c3"], "two people called alice are both reached");
    }

}

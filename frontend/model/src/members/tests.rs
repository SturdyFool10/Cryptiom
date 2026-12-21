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

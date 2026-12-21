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

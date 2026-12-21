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

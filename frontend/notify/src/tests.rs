use super::*;
use natural::join_natural;

fn note(message: &str) -> Notification {
    plain(Severity::Info, "test", message)
}

fn joined(items: &[&str]) -> Notification {
    let items: Vec<String> = items.iter().map(|i| (*i).to_owned()).collect();
    let render = |items: &[String]| format!("You joined {}.", join_natural(items));
    let mut n = note(&render(&items));
    n.stack = Some(StackSpec { key: "joined".into(), items, render: Arc::new(render), remove: false });
    n
}

#[test]
fn identical_notifications_become_one_with_a_count() {
    let mut store = Store::default();
    for _ in 0..3 {
        store.absorb(note("Saved."));
    }
    store.absorb(note("Something else."));
    assert_eq!(store.entries.len(), 2);
    assert_eq!(store.entries.first().map(|e| e.count), Some(3));
    let mut other_source = note("Saved.");
    other_source.source = "elsewhere".into();
    store.absorb(other_source);
    assert_eq!(store.entries.len(), 3, "another source is another card");
}

#[test]
fn a_notification_with_buttons_never_merges_into_a_plain_one() {
    let mut store = Store::default();
    store.absorb(note("Saved."));
    let mut with_button = note("Saved.");
    with_button.actions = vec![Action::new("Undo", || {})];
    store.absorb(with_button);
    assert_eq!(store.entries.len(), 2);
}

#[test]
fn stacked_notifications_are_written_again_from_all_their_items() {
    let mut store = Store::default();
    store.absorb(joined(&["A"]));
    store.absorb(joined(&["B"]));
    store.absorb(joined(&["C"]));
    assert_eq!(store.entries.len(), 1);
    assert_eq!(store.entries.first().map(|e| e.message.as_str()), Some("You joined A, B, and C."));
    assert_eq!(store.entries.first().map(|e| e.count), Some(1));
}

#[test]
fn stacks_with_other_keys_stay_apart_and_the_newest_buttons_win() {
    let mut store = Store::default();
    let mut other = joined(&["X"]);
    if let Some(s) = other.stack.as_mut() {
        s.key = "other".into();
    }
    store.absorb(joined(&["A"]));
    store.absorb(other);
    assert_eq!(store.entries.len(), 2);
    let mut with_button = joined(&["B"]);
    with_button.actions = vec![Action::new("Open", || {})];
    store.absorb(with_button);
    let merged = store.entries.iter().find(|e| e.message.contains('A'));
    assert_eq!(merged.map(|e| e.actions.len()), Some(1));
}

#[test]
fn retracting_items_shrinks_the_stack_and_then_removes_it() {
    let mut store = Store::default();
    store.absorb(joined(&["A", "B"]));
    let retraction = |item: &str| {
        let mut n = note("");
        n.stack = Some(StackSpec { key: "joined".into(), items: vec![item.to_owned()], render: Arc::new(|_| String::new()), remove: true });
        n
    };
    // The way the stack writes itself again after a retraction is the way it was made: from its own `render`.
    store.absorb(retraction("A"));
    assert_eq!(store.entries.first().map(|e| e.message.as_str()), Some("You joined B."));
    store.absorb(retraction("missing"));
    assert_eq!(store.entries.first().map(|e| e.message.as_str()), Some("You joined B."));
    store.absorb(retraction("B"));
    assert!(store.entries.is_empty());
    store.absorb(retraction("B"));
    assert!(store.entries.is_empty(), "retracting from a stack that is not showing does nothing");
}

#[test]
fn progress_and_replacements_take_the_place_of_their_card() {
    let mut store = Store::default();
    let mut first = note("Sending 10%");
    first.progress = Some(0.1);
    first.replace_key = Some("upload".into());
    store.absorb(first);
    let mut second = note("Sending 60%");
    second.progress = Some(0.6);
    second.replace_key = Some("upload".into());
    store.absorb(second);
    let mut done = note("Sent.");
    done.replace_key = Some("upload".into());
    store.absorb(done);
    assert_eq!(store.entries.len(), 1);
    let entry = store.entries.first();
    assert_eq!((entry.map(|e| e.message.as_str()), entry.and_then(|e| e.progress)), (Some("Sent."), None));
}

#[test]
fn cards_expire_newest_first_and_no_more_than_the_limit_show() {
    let mut store = Store::default();
    let start = Instant::now();
    for n in 0..(MAX_STACK + 3) {
        let mut x = note(&format!("message {n}"));
        x.when = start + Duration::from_millis(n as u64);
        store.absorb(x);
    }
    store.tidy(start + Duration::from_secs(1), Duration::from_millis(400));
    assert_eq!(store.entries.len(), MAX_STACK);
    assert_eq!(store.entries.first().map(|e| e.message.as_str()), Some("message 10"), "the newest is on top");
    store.tidy(start + TTL + Duration::from_secs(1), Duration::from_millis(400));
    assert!(store.entries.is_empty(), "all of them are gone once their time and fade are up");
}

#[test]
fn a_card_with_buttons_stays_longer() {
    let mut store = Store::default();
    let start = Instant::now();
    let mut with_button = note("Undo?");
    with_button.actions = vec![Action::new("Undo", || {})];
    with_button.when = start;
    store.absorb(with_button);
    store.tidy(start + TTL + Duration::from_secs(1), Duration::ZERO);
    assert_eq!(store.entries.len(), 1);
    store.tidy(start + ACTION_TTL + Duration::from_secs(1), Duration::ZERO);
    assert!(store.entries.is_empty());
}

#[test]
fn texts_are_cleaned_before_they_are_shown() {
    assert_eq!(clean("  a\u{7}b\r\n\n\n\nc  "), "a b \n\nc");
    assert_eq!(clean(&"x".repeat(MAX_TEXT + 50)).chars().count(), MAX_TEXT + 1);
}

#[test]
fn the_queue_takes_posts_from_anywhere_and_shows_them_once() {
    let display = Display { fade_out: Duration::from_millis(100) };
    let key = unique_key("test.queue");
    emit_replace(Severity::Warn, "queue", "first", key.clone());
    emit_replace(Severity::Error, "queue", "second", key.clone());
    let mine: Vec<View> = visible(&display).into_iter().filter(|v| v.source == "queue").collect();
    assert_eq!(mine.len(), 1);
    assert_eq!((mine.first().map(|v| v.message.as_str()), mine.first().map(|v| v.severity)), (Some("second"), Some(Severity::Error)));
    if let Some(v) = mine.first() {
        dismiss(v.id);
    }
    assert!(visible(&display).iter().all(|v| v.source != "queue"));
}

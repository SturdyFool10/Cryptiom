//! In-app notifications: the small cards that stack in a corner of the window ("toasts"), and the queue anything in the program can post to.
//!
//! Post from any thread, with no handle to pass around:
//!
//! ```ignore
//! cryptiom_notify::info("voice", "You joined the voice channel.");
//! cryptiom_notify::error("send", format!("The message was not sent: {why}"));
//! cryptiom_notify::Builder::new(Severity::Info, "servers", "")
//!     .stack("joined", vec!["Chess Club".into()], |names| format!("You joined {}.", natural::join_natural(names)))
//!     .emit();
//! cryptiom_notify::emit_progress(Severity::Info, "upload", "Sending the picture", 0.4);
//! ```
//!
//! The window takes what has been posted (and merges it) with [`visible`] once a frame and draws the result; [`dismiss`] removes a card.
//!
//! **Stacking.** Notifications that would only repeat each other do not pile up:
//! - the same severity, source and message with no buttons become one card with a count ("Warning ×3");
//! - a notification with a [`StackSpec`] joins the card with the same key: each arrival adds its items, and the message is written again from *all* of them
//!   ([`natural`] helps: "You joined A, B, and C."), so the text stays natural instead of being appended to;
//! - a progress, spinner or replacing notification takes the place of the card with the same replace key.
//!
//! The newest card is on top, a card goes after a few seconds (longer with buttons or progress), and at most [`MAX_STACK`] show at once.

pub mod natural;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, mpsc};
use std::time::{Duration, Instant};

use cryptiom_constants::frontend::notify::{ACTION_TTL, MAX_STACK, MAX_TEXT, PROGRESS_STALE_TTL, TTL};

/// How serious a notification is, and so how it looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Severity {
    /// Something for the log that is shown quietly.
    Log,
    Info,
    Warn,
    Error,
}

impl Severity {
    /// What the card is headed with.
    pub const fn name(self) -> &'static str {
        match self {
            Severity::Log => "Log",
            Severity::Info => "Info",
            Severity::Warn => "Warning",
            Severity::Error => "Error",
        }
    }
}

/// A button on a notification. The callback runs on the window's thread when it is clicked; whatever needs the rest of the program should send it a message.
#[derive(Clone)]
pub struct Action {
    pub label: String,
    pub callback: Arc<dyn Fn() + Send + Sync>,
    /// Drawn in the danger color, for something that cannot be undone.
    pub danger: bool,
}

impl Action {
    pub fn new(label: impl Into<String>, callback: impl Fn() + Send + Sync + 'static) -> Self {
        Self { label: label.into(), callback: Arc::new(callback), danger: false }
    }

    pub fn danger(mut self) -> Self {
        self.danger = true;
        self
    }
}

impl std::fmt::Debug for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Action").field("label", &self.label).field("danger", &self.danger).finish_non_exhaustive()
    }
}

/// How a notification with details of its own merges into the ones that arrive while it is still showing.
///
/// Notifications sharing a `key` become one card. Each arrival adds its `items`, and the message is written again from all of them by `render`.
#[derive(Clone)]
pub struct StackSpec {
    pub key: String,
    pub items: Vec<String>,
    pub render: Arc<dyn Fn(&[String]) -> String + Send + Sync>,
    /// Takes `items` back out of the stack instead of adding them (see [`retract_from_stack`]).
    pub remove: bool,
}

impl std::fmt::Debug for StackSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StackSpec").field("key", &self.key).field("items", &self.items).field("remove", &self.remove).finish_non_exhaustive()
    }
}

/// One posted notification, before it is merged into the card it belongs to.
#[derive(Clone, Debug)]
pub struct Notification {
    pub severity: Severity,
    /// Where it came from, as a short word ("voice", "upload"): cards with the same words but other sources stay apart.
    pub source: String,
    pub message: String,
    pub progress: Option<f32>,
    pub spinner: bool,
    pub replace_key: Option<String>,
    pub actions: Vec<Action>,
    pub stack: Option<StackSpec>,
    pub when: Instant,
}

#[derive(Clone, Debug)]
struct Entry {
    id: u64,
    severity: Severity,
    source: String,
    message: String,
    progress: Option<f32>,
    spinner: bool,
    replace_key: Option<String>,
    actions: Vec<Action>,
    stack: Option<StackSpec>,
    count: u32,
    last_seen: Instant,
}

/// The cards that are showing.
#[derive(Default)]
struct Store {
    entries: Vec<Entry>,
    next_id: u64,
}

fn ttl(entry: &Entry) -> Duration {
    if entry.progress.is_some() || entry.spinner {
        PROGRESS_STALE_TTL
    } else if !entry.actions.is_empty() {
        ACTION_TTL
    } else {
        TTL
    }
}

impl Store {
    /// Adds `notif`, folding it into a card that is showing when it can: a progress, spinner or replacing one takes the place of the card with its key; one with a
    /// [`StackSpec`] joins the card with the same stack key (items added, message written again, the newest buttons win); an identical one with no buttons adds to the count.
    fn absorb(&mut self, notif: Notification) {
        if let Some(key) = notif.replace_key.as_deref() {
            if let Some(existing) = self.entries.iter_mut().find(|e| e.replace_key.as_deref() == Some(key)) {
                existing.severity = notif.severity;
                existing.source = notif.source;
                existing.message = notif.message;
                existing.progress = notif.progress;
                existing.spinner = notif.spinner;
                existing.count = 1;
                existing.replace_key = notif.replace_key;
                existing.last_seen = notif.when;
                return;
            }
        } else if let Some(stack) = notif.stack.as_ref() {
            if stack.remove {
                self.retract(stack);
                return;
            }
            if let Some(existing) = self.entries.iter_mut().find(|e| e.stack.as_ref().is_some_and(|s| s.key == stack.key)) {
                if let Some(held) = existing.stack.as_mut() {
                    held.items.extend(stack.items.iter().cloned());
                    existing.message = clean(&(held.render)(&held.items));
                }
                existing.severity = notif.severity;
                if !notif.actions.is_empty() {
                    existing.actions = notif.actions;
                }
                existing.last_seen = notif.when;
                return;
            }
        } else if let Some(existing) = self.entries.iter_mut().find(|e| notif.actions.is_empty() && e.actions.is_empty() && e.stack.is_none() && e.severity == notif.severity && e.source == notif.source && e.message == notif.message) {
            existing.count = existing.count.saturating_add(1);
            existing.last_seen = notif.when;
            return;
        }
        let id = self.next_id;
        self.next_id = id.saturating_add(1);
        self.entries.push(Entry { id, severity: notif.severity, source: notif.source, message: notif.message, progress: notif.progress, spinner: notif.spinner, replace_key: notif.replace_key, actions: notif.actions, stack: notif.stack, count: 1, last_seen: notif.when });
    }

    /// Takes the items of a retraction out of the card with the same stack key; the card goes when none are left.
    fn retract(&mut self, stack: &StackSpec) {
        let Some(at) = self.entries.iter().position(|e| e.stack.as_ref().is_some_and(|s| s.key == stack.key)) else { return };
        let empty = {
            let Some(entry) = self.entries.get_mut(at) else { return };
            let Some(held) = entry.stack.as_mut() else { return };
            for item in &stack.items {
                if let Some(index) = held.items.iter().position(|h| h == item) {
                    held.items.remove(index);
                }
            }
            if held.items.is_empty() {
                true
            } else {
                entry.message = clean(&(held.render)(&held.items));
                false
            }
        };
        if empty {
            self.entries.remove(at);
        }
    }

    /// Drops the cards whose time (and fade) is up, puts the newest first and keeps no more than [`MAX_STACK`].
    fn tidy(&mut self, now: Instant, fade_out: Duration) {
        self.entries.retain(|e| now.saturating_duration_since(e.last_seen) < ttl(e) + fade_out);
        self.entries.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        self.entries.truncate(MAX_STACK);
    }
}

/// A notification as plain data, for the window to draw.
#[derive(Clone, Debug)]
pub struct View {
    pub id: u64,
    pub severity: Severity,
    pub source: String,
    pub message: String,
    pub progress: Option<f32>,
    pub spinner: bool,
    /// How many identical notifications were folded into this one.
    pub count: u32,
    pub actions: Vec<Action>,
    /// 1 while it is up, falling to 0 as it fades out.
    pub opacity: f32,
    /// The share of its time that is left, for the bar along its bottom.
    pub remaining: f32,
}

struct Center {
    sender: mpsc::Sender<Notification>,
    inbox: Mutex<mpsc::Receiver<Notification>>,
    store: Mutex<Store>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn center() -> &'static Center {
    static CENTER: OnceLock<Center> = OnceLock::new();
    CENTER.get_or_init(|| {
        let (sender, receiver) = mpsc::channel();
        Center { sender, inbox: Mutex::new(receiver), store: Mutex::new(Store::default()) }
    })
}

/// A text for a card: control characters turned into spaces (a newline stays), runs of blank lines cut, trimmed, and kept to a sensible length. Messages may carry
/// words from a website or a server, which must not be able to move the card around.
fn clean(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(MAX_TEXT + 4));
    let mut newlines = 0;
    for c in text.trim().chars() {
        if out.chars().count() >= MAX_TEXT {
            out.push('…');
            break;
        }
        match c {
            '\n' => {
                newlines += 1;
                if newlines <= 2 {
                    out.push('\n');
                }
            }
            c if c.is_control() => out.push(' '),
            c => {
                newlines = 0;
                out.push(c);
            }
        }
    }
    out
}

fn log_line(severity: Severity, source: &str, message: &str) {
    match severity {
        Severity::Log => tracing::debug!(target: "notification", source, message),
        Severity::Info => tracing::info!(target: "notification", source, message),
        Severity::Warn => tracing::warn!(target: "notification", source, message),
        Severity::Error => tracing::error!(target: "notification", source, message),
    }
}

fn post(mut notif: Notification) {
    notif.source = clean(&notif.source);
    notif.message = clean(&notif.message);
    log_line(notif.severity, &notif.source, &notif.message);
    // The receiver lives as long as the program; a failure here can only be the program ending.
    let _ = center().sender.send(notif);
}

fn plain(severity: Severity, source: impl Into<String>, message: impl Into<String>) -> Notification {
    Notification { severity, source: source.into(), message: message.into(), progress: None, spinner: false, replace_key: None, actions: Vec::new(), stack: None, when: Instant::now() }
}

/// Posts a notification.
pub fn emit(severity: Severity, source: impl Into<String>, message: impl Into<String>) {
    post(plain(severity, source, message));
}

/// Posts [`Severity::Log`]: quiet, for what is worth showing for a moment and nothing more.
pub fn log(source: impl Into<String>, message: impl Into<String>) {
    emit(Severity::Log, source, message);
}

/// Posts [`Severity::Info`].
pub fn info(source: impl Into<String>, message: impl Into<String>) {
    emit(Severity::Info, source, message);
}

/// Posts [`Severity::Warn`].
pub fn warn(source: impl Into<String>, message: impl Into<String>) {
    emit(Severity::Warn, source, message);
}

/// Posts [`Severity::Error`].
pub fn error(source: impl Into<String>, message: impl Into<String>) {
    emit(Severity::Error, source, message);
}

/// Posts a notification with buttons.
pub fn emit_with_actions(severity: Severity, source: impl Into<String>, message: impl Into<String>, actions: Vec<Action>) {
    Builder::new(severity, source, message).actions(actions).emit();
}

/// Posts a progress bar (0 to 1) that is updated by posting again from the same `source`.
pub fn emit_progress(severity: Severity, source: impl Into<String>, message: impl Into<String>, progress: f32) {
    let source = source.into();
    let mut notif = plain(severity, source.clone(), message);
    notif.progress = Some(if progress.is_finite() { progress.clamp(0.0, 1.0) } else { 0.0 });
    notif.replace_key = Some(source);
    post(notif);
}

/// Posts a spinner, for work with no end in sight, that is replaced by posting again with the same `replace_key`.
pub fn emit_spinner(severity: Severity, source: impl Into<String>, message: impl Into<String>, replace_key: impl Into<String>) {
    let mut notif = plain(severity, source, message);
    notif.spinner = true;
    notif.replace_key = Some(replace_key.into());
    post(notif);
}

/// Posts a notification that takes the place of the one showing with the same `replace_key` (a "Saving..." that becomes "Saved.").
pub fn emit_replace(severity: Severity, source: impl Into<String>, message: impl Into<String>, replace_key: impl Into<String>) {
    let mut notif = plain(severity, source, message);
    notif.replace_key = Some(replace_key.into());
    post(notif);
}

/// Builds a notification with buttons, a spinner or stacking.
///
/// ```ignore
/// Builder::new(Severity::Info, "servers", "")
///     .stack("joined", vec!["Chess Club".into()], |names| format!("You joined {}.", natural::join_natural(names)))
///     .emit();
/// ```
pub struct Builder {
    notif: Notification,
}

impl Builder {
    pub fn new(severity: Severity, source: impl Into<String>, message: impl Into<String>) -> Self {
        Self { notif: plain(severity, source, message) }
    }

    pub fn actions(mut self, actions: Vec<Action>) -> Self {
        self.notif.actions = actions;
        self
    }

    /// Merges this into any card showing with the same `key`: `render` writes the message from all the items so far, and what was given to [`Builder::new`] is
    /// replaced by `render(&items)`. Buttons on a merged card are those of the latest arrival.
    pub fn stack(mut self, key: impl Into<String>, items: Vec<String>, render: impl Fn(&[String]) -> String + Send + Sync + 'static) -> Self {
        self.notif.message = render(&items);
        self.notif.stack = Some(StackSpec { key: key.into(), items, render: Arc::new(render), remove: false });
        self
    }

    /// Shows a spinner on the card.
    pub fn spinner(mut self) -> Self {
        self.notif.spinner = true;
        self
    }

    pub fn emit(self) {
        post(self.notif);
    }
}

/// Takes `items` back out of the card stacked under `key`, writing its message again, and removing it when none are left (one of several "renewing..." spinners
/// finishing, say). Does nothing if no such card is showing.
pub fn retract_from_stack(key: impl Into<String>, items: Vec<String>) {
    let mut notif = plain(Severity::Log, String::new(), String::new());
    notif.stack = Some(StackSpec { key: key.into(), items, render: Arc::new(|_| String::new()), remove: true });
    // Not logged: it is not something said.
    let _ = center().sender.send(notif);
}

/// How cards fade out.
#[derive(Clone, Copy, Debug)]
pub struct Display {
    /// How long a card takes to fade out once its time is up.
    pub fade_out: Duration,
}

/// Takes in what has been posted since the last call and returns the cards to show, newest first.
pub fn visible(display: &Display) -> Vec<View> {
    let center = center();
    let mut store = lock(&center.store);
    {
        let inbox = lock(&center.inbox);
        while let Ok(notif) = inbox.try_recv() {
            store.absorb(notif);
        }
    }
    let now = Instant::now();
    store.tidy(now, display.fade_out);
    store
        .entries
        .iter()
        .map(|e| {
            let life = ttl(e);
            let elapsed = now.saturating_duration_since(e.last_seen);
            let past = elapsed.saturating_sub(life);
            let opacity = if past.is_zero() { 1.0 } else { 1.0 - (past.as_secs_f32() / display.fade_out.as_secs_f32().max(f32::EPSILON)).clamp(0.0, 1.0) };
            View { id: e.id, severity: e.severity, source: e.source.clone(), message: e.message.clone(), progress: e.progress, spinner: e.spinner, count: e.count, actions: e.actions.clone(), opacity, remaining: (life.saturating_sub(elapsed).as_secs_f32() / life.as_secs_f32().max(f32::EPSILON)).clamp(0.0, 1.0) }
        })
        .collect()
}

/// Removes a card now (its close button).
pub fn dismiss(id: u64) {
    lock(&center().store).entries.retain(|e| e.id != id);
}

/// Removes every card.
pub fn dismiss_all() {
    lock(&center().store).entries.clear();
}

static ANONYMOUS: AtomicU64 = AtomicU64::new(0);

/// A key no other call returns, for a replace key or stack key of something that happens once.
pub fn unique_key(prefix: &str) -> String {
    format!("{prefix}.{}", ANONYMOUS.fetch_add(1, Ordering::Relaxed))
}

#[cfg(test)]
mod tests {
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
}

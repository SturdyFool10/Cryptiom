//! The message list: how far it has been seen, where it is, what was asked of the server for it and the message to flash or jump to.

use super::super::*;

/// The message list: how far it has been seen, where it is, what was asked of the server for it and the message to flash or jump to.
pub(in crate::view) struct MessageListState {
    /// How many messages of each channel or conversation were showing when it was last viewed.
    pub(in crate::view) seen: HashMap<String, usize>,
    pub(in crate::view) shown_messages: usize,
    /// Which list the message view is about, and how many more frames to put it at its end by hand (a new channel, or your own message).
    /// The engine keeps a list at its end while it grows (`set_scroll_follow_end`), but only when it was already there.
    pub(in crate::view) follow_key: String,
    pub(in crate::view) msgs_snap: u8,
    /// Older messages have been asked for: the channel, the id of its first message then, and when. Until the first message changes (they arrived) or a few seconds go by, no more are asked for.
    pub(in crate::view) older_asked: Option<(String, String, std::time::Instant)>,
    /// The message that was at the top of the list when older ones were asked for, and how far below the list's top edge: it is put back there when they arrive, so the list does
    /// not jump. The number is how many more frames it is put back for (the new rows are laid out over a frame or two).
    pub(in crate::view) older_anchor: Option<(String, f32, u8)>,
    pub(in crate::view) requested: HashSet<String>,
    /// Big pictures the person asked to see (they are not previewed by themselves).
    pub(in crate::view) asked_preview: HashSet<String>,
    /// What each link's page said about itself (`None` when it could not be read), and the links already asked about.
    pub(in crate::view) previews: HashMap<String, Option<client_model::app::PreviewSnap>>,
    pub(in crate::view) previews_asked: HashSet<String>,
    /// A message that was just jumped to, and when: it is highlighted for a moment.
    pub(in crate::view) flash: Option<(String, std::time::Instant)>,
    /// A jump waiting for the message to be laid out: the channel (or conversation) it is in, and the message id.
    pub(in crate::view) jump_to: Option<(String, String)>,
    pub(in crate::view) watch_sent: Option<Vec<String>>,
    pub(in crate::view) seen_asked: Option<(String, String, std::time::Instant)>,
}

impl MessageListState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            seen: HashMap::new(),
            shown_messages: 0,
            follow_key: String::new(),
            msgs_snap: 3,
            older_asked: None,
            older_anchor: None,
            requested: HashSet::new(),
            asked_preview: HashSet::new(),
            previews: HashMap::new(),
            previews_asked: HashSet::new(),
            flash: None,
            jump_to: None,
            watch_sent: None,
            seen_asked: None,
        }
    }
}

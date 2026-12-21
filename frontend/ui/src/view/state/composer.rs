//! The message box and what hangs from it: files waiting, replies, edits, typing, emoji and who may read.

use super::super::*;

/// The message box and what hangs from it: files waiting, replies, edits, typing, emoji and who may read.
pub(in crate::view) struct ComposerState {
    /// Files dropped on the window that go with the next message, each marked as a spoiler or not, and the channel they are for.
    pub(in crate::view) outgoing_files: Vec<composer::PendingFile>,
    /// The pictures shown as previews of the files waiting to be sent, by the file's key, and the keys already tried (a file that cannot be
    /// shown is not read again every frame).
    pub(in crate::view) pending_previews: HashMap<String, AnimatedImage>,
    pub(in crate::view) pending_tried: HashSet<String>,
    /// The waiting file whose name is being changed.
    pub(in crate::view) pending_renaming: Option<usize>,
    pub(in crate::view) pending_for: Option<(String, String)>,
    /// The guilds the app was last told are on screen, and the channel whose pings it was last asked to clear.
    /// Whether the reply being written pings the person it answers, and the servers where that starts off (saved with the settings).
    pub(in crate::view) reply_ping: bool,
    pub(in crate::view) reply_ping_off: Vec<String>,
    /// The text state of each reply line shown, by message.
    pub(in crate::view) reply_lines: HashMap<String, (TextEditState, ScrollAreaState)>,
    /// Replying to (message id, name).
    pub(in crate::view) replying: Option<(String, String)>,
    /// Editing this message id.
    pub(in crate::view) editing: Option<String>,
    /// When to tell the server we are typing, and which channel's typing is being followed.
    pub(in crate::view) typing: client_model::typing::Tracker,
    pub(in crate::view) typing_watch: Option<(String, String)>,
    /// Who else is typing in the followed channel.
    pub(in crate::view) typing_names: Vec<String>,
    /// The message box was drawn this frame (so typing in it is still going on).
    pub(in crate::view) typing_box_shown: bool,
    /// Servers whose typing indicator is turned off (saved with the appearance settings).
    pub(in crate::view) typing_hidden: Vec<String>,
    /// The emoji picker's open category (0 is the recently used), the skin tone (0 is none), and the emoji picked last, newest first.
    pub(in crate::view) emoji_tab: usize,
    pub(in crate::view) emoji_tone: usize,
    pub(in crate::view) recent_emoji: Vec<String>,
    /// The message a reaction is being picked for.
    pub(in crate::view) react_target: Option<emoji::ReactTarget>,
    pub(in crate::view) send_modes: HashMap<String, client_model::app::SendMode>,
    pub(in crate::view) plain_pending: Option<encryption::PendingPlain>,
    /// The file chooser opened by the message box's plus button, and whether the new thread form makes a private one.
    pub(in crate::view) upload_dialog: Option<sturdy::desktop::PendingFileDialog>,
    pub(in crate::view) new_thread_private: bool,
    /// Reply runs whose "move this to a thread" nudge was dismissed (by the id of the message they started from).
    pub(in crate::view) thread_prompt_dismissed: HashSet<String>,
}

impl ComposerState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            outgoing_files: Vec::new(),
            pending_previews: HashMap::new(),
            pending_tried: HashSet::new(),
            pending_renaming: None,
            pending_for: None,
            reply_ping: true,
            reply_ping_off: Vec::new(),
            reply_lines: HashMap::new(),
            replying: None,
            editing: None,
            typing: Default::default(),
            typing_watch: None,
            typing_names: Vec::new(),
            typing_box_shown: false,
            typing_hidden: Vec::new(),
            emoji_tab: 1,
            emoji_tone: 0,
            recent_emoji: Vec::new(),
            react_target: None,
            send_modes: HashMap::new(),
            plain_pending: None,
            upload_dialog: None,
            new_thread_private: false,
            thread_prompt_dismissed: HashSet::new(),
        }
    }

    /// What belongs to the person and the computer and so stays when another account is opened.
    pub(in crate::view) fn carry_over(&mut self, old: &mut Self) {
        self.typing_hidden = std::mem::take(&mut old.typing_hidden);
        self.reply_ping_off = std::mem::take(&mut old.reply_ping_off);
    }

    pub(in crate::view) fn apply_saved(&mut self, saved: &text_settings::Saved) {
        self.typing_hidden = saved.typing_hidden.clone();
        self.reply_ping_off = saved.reply_ping_off.clone();
    }

    pub(in crate::view) fn save_into(&self, saved: &mut text_settings::Saved) {
        saved.typing_hidden = self.typing_hidden.clone();
        saved.reply_ping_off = self.reply_ping_off.clone();
    }
}

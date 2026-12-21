//! What is typed and pointed: the text inputs, touch, whether the window is active and the escape key.

use super::super::*;

/// What is typed and pointed: the text inputs, touch, whether the window is active and the escape key.
pub(in crate::view) struct InputState {
    /// A finger (not a mouse) is what drives the pointer just now: controls are made bigger to be hit with it.
    pub(in crate::view) touch: bool,
    /// The engine's touch scrolling has been turned on.
    pub(in crate::view) touch_scroll_on: bool,
    /// Whether the window is the one in use: false while it is not focused, minimised or hidden (heard from the engine's window events).
    pub(in crate::view) window_active: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub(in crate::view) window_events_heard: bool,
    /// Text inputs by id. Created on first use: engine text state is not `Send`.
    pub(in crate::view) fields: HashMap<String, TextEditState>,
    /// The password boxes (by id) whose text is shown instead of dots, because their eye was clicked. A box goes back to dots when it is cleared.
    pub(in crate::view) shown_secrets: HashSet<String>,
    /// The search box (a field of its own because the model mirrors its text).
    pub(in crate::view) input: Option<TextEditState>,
    /// Escape was pressed this frame (read once, so every part of the window agrees), and whether it is held.
    pub(in crate::view) escape: bool,
    pub(in crate::view) escape_down: bool,
}

impl InputState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            touch: false,
            touch_scroll_on: false,
            window_active: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            window_events_heard: false,
            fields: HashMap::new(),
            shown_secrets: HashSet::new(),
            input: None,
            escape: false,
            escape_down: false,
        }
    }
}

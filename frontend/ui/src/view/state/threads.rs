//! Threads: whose are being edited and whether put-away ones are listed.

use super::super::*;

/// Threads: whose are being edited and whether put-away ones are listed.
pub(in crate::view) struct ThreadState {
    /// The thread window: whose members are being edited, and who is ticked; the new private thread's members; whether put-away threads show.
    pub(in crate::view) members_for: Option<String>,
    pub(in crate::view) members: HashSet<String>,
    pub(in crate::view) new_members: HashSet<String>,
    pub(in crate::view) show_archived: bool,
}

impl ThreadState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            members_for: None,
            members: HashSet::new(),
            new_members: HashSet::new(),
            show_archived: false,
        }
    }
}

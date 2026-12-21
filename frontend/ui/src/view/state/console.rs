//! The console page: which levels are shown and which stacked groups are open.

use super::super::*;

/// The console page: which levels are shown and which stacked groups are open.
pub(in crate::view) struct ConsoleState {
    /// The console page: which levels are shown and which stacked groups are open (by the id of their first line).
    pub(in crate::view) levels: [bool; 5],
    pub(in crate::view) open: HashSet<u64>,
}

impl ConsoleState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            levels: [false, false, true, true, true],
            open: HashSet::new(),
        }
    }
}

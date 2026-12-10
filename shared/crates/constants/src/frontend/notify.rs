//! Constants of the in-app notifications (`frontend/notify`).

use std::time::Duration;

/// How long a notification stays up, counted from the last time it was shown or merged into.
pub const TTL: Duration = Duration::from_secs(7);
/// How long one with buttons stays, so there is time to reach them.
pub const ACTION_TTL: Duration = Duration::from_secs(15);
/// How long a progress or spinner notification waits for its next update before it goes.
pub const PROGRESS_STALE_TTL: Duration = Duration::from_secs(14);
/// How many show at once; the oldest beyond that are dropped.
pub const MAX_STACK: usize = 8;
/// The longest a title, source or message is kept (characters).
pub const MAX_TEXT: usize = 600;

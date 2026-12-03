//! Constants of `cryptiom-app` (frontend/app), by the module they were in.

pub mod controller {
    use std::time::Duration;
    /// How often the worker looks for new messages when nothing else is happening.
    pub const POLL_EVERY: Duration = Duration::from_millis(1500);
    /// How often to ask who is typing in the channel on screen.
    pub const TYPING_LOOK_EVERY: Duration = Duration::from_millis(1500);
}
pub mod preview {
    use std::time::Duration;
    pub const MAX_BYTES: u64 = 256 * 1024;
    pub const MAX_REDIRECTS: usize = 3;
    pub const TIMEOUT: Duration = Duration::from_secs(5);
    /// The largest picture taken for a preview (embeds have big pictures, so this is generous; it is still looked at on this computer before it shows).
    pub const MAX_IMAGE_BYTES: u64 = 8 * 1024 * 1024;
    /// The largest picture taken for one a message names in its Markdown.
    pub const MAX_WEB_IMAGE_BYTES: u64 = 16 * 1024 * 1024;
    /// The largest video taken, and how long a download may take.
    pub const MAX_VIDEO_BYTES: u64 = 128 * 1024 * 1024;
    pub const VIDEO_TIMEOUT: Duration = Duration::from_secs(120);
}
pub mod scanner {
    use std::time::Duration;
    /// After the model could not be had, the next picture waits this long before it tries again, so a computer with no network is not asked
    /// to try for every picture.
    pub const RETRY_AFTER: Duration = Duration::from_secs(60);
}

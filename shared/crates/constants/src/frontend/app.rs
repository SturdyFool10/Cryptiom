//! Constants of `cryptiom-app` (frontend/app), by the module they were in.

pub mod controller {
    use std::time::Duration;
    /// How often the worker looks for new messages when nothing else is happening.
    pub const POLL_EVERY: Duration = Duration::from_millis(1500);
    /// How often a device in a call re-reads who is in it and sends its heartbeat, apart from the slower poll.
    pub const CALL_TICK: Duration = Duration::from_millis(300);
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
    /// The most of a song's preview (a clip a music site's page names) that is fetched.
    pub const MAX_PREVIEW_AUDIO_BYTES: u64 = 24 * 1024 * 1024;
    /// The biggest cover picture of a song from a music site.
    pub const MAX_COVER_BYTES: u64 = 8 * 1024 * 1024;
    /// The largest picture taken for one a message names in its Markdown.
    pub const MAX_WEB_IMAGE_BYTES: u64 = 16 * 1024 * 1024;
    /// The largest video taken, and how long a download may take.
    pub const MAX_VIDEO_BYTES: u64 = 128 * 1024 * 1024;
    /// The User-Agent sent to YouTube and the servers it serves from: an ordinary Chrome on Windows (its UA has said `Windows NT 10.0` on Windows 11 too, and freezes
    /// everything after the major version at `.0.0.0`). Update the major version when Chrome's stable has moved on.
    pub const BROWSER_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36";
    /// The tallest picture played from a video site: the small version that chat embeds show, not the site's full quality.
    pub const STREAM_MAX_HEIGHT: u32 = 360;
    pub const VIDEO_TIMEOUT: Duration = Duration::from_secs(120);
}
pub mod scanner {
    use std::time::Duration;
    /// After the model could not be had, the next picture waits this long before it tries again, so a computer with no network is not asked
    /// to try for every picture.
    pub const RETRY_AFTER: Duration = Duration::from_secs(60);
}
pub mod shutdown {
    use std::time::Duration;
    /// How long the program is given to stop by itself once the engine is shutting down, before it is ended by force.
    pub const GRACE: Duration = Duration::from_secs(3);
}

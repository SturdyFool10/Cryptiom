//! Constants of `cryptiom-client-model` (frontend/model), by the module they were in.

pub mod app {
    /// The share of packets lost (in thousandths) from which a connection is said not to keep up.
    pub const LOSS_WARNING_PERMILLE: u16 = 50;
    /// How long a new invite lasts, as the invite dialog offers (seconds; 0 is never).
    pub const EXPIRY_CHOICES: [(&str, u64); 8] = [("30 minutes", 1800), ("1 hour", 3600), ("6 hours", 21_600), ("12 hours", 43_200), ("1 day", 86_400), ("7 days", 604_800), ("30 days", 2_592_000), ("Never", 0)];
    /// How many people a new invite admits (0 is no limit).
    pub const USE_CHOICES: [(&str, u64); 10] = [("No limit", 0), ("1 use", 1), ("5 uses", 5), ("10 uses", 10), ("25 uses", 25), ("50 uses", 50), ("100 uses", 100), ("250 uses", 250), ("500 uses", 500), ("1000 uses", 1000)];
    /// Pictures over this size (100 MB) are previewed only when the person asks; smaller ones are fetched and shown by themselves.
    pub const PREVIEW_ASK_BYTES: u64 = 100_000_000;
    /// Voice bitrate, in kilobits per second (full-band mono Opus, VBR).
    pub const VOICE_KBPS: u32 = 48;
    /// How old a message must be (in microseconds) before it shows its date as well as the time.
    pub const DATED_AFTER_MICROS: i64 = 86_400 * 1_000_000;
    /// Why someone may report a message, as the report dialog offers.
    pub const REPORT_REASONS: [&str; 5] = ["Spam or scams", "Harassment or hate", "Threats or violence", "Illegal content", "Something else"];
}
pub mod audio {
    /// The most a stream can be asked to carry (kilobits per second): 20 ms of it plus the encryption and relay framing must fit one network packet.
    pub const MAX_KBPS: u32 = 384;
    pub const MIN_KBPS: u32 = 8;
    /// The most a volume can be set to by typing it: a thousand times the original. (A number past that only distorts.)
    pub const MAX_PERCENT: f32 = 100_000.0;
}
pub mod censor {
    /// Said wherever the person chooses what is hidden: the detection is best effort, using the best models that are reasonable to run on
    /// a computer, and it does not catch everything.
    pub const NUDITY_CAVEAT: &str = "Nudity detection is not bulletproof and may sometimes miss things.";
    pub const GORE_CAVEAT: &str = "Gore detection is not bulletproof and may sometimes miss things.";
    /// Said with the settings for hiding pictures: what is never looked at, and what to do about it.
    pub const VIDEO_CAVEAT: &str = "Videos are never checked. Looking at every frame of a video would take most computers over an hour and a lot of memory, so a video always plays when you click it. Animated pictures (GIFs and the like) are checked frame by frame before they show. If someone sends a video that should not be shared, report the message: reports work for videos too.";
}
pub mod clock {
    /// Largest clock offset before the user is warned (rule 2).
    pub const WARN_OFFSET_MICROS: i64 = 60 * 1_000_000;
    /// A message composed this long before it was sent is "written offline" (rule 5).
    pub const OFFLINE_MICROS: i64 = 5 * 60 * 1_000_000;
    /// A message that reached the server this long after it was sent is "delayed" (rule 5).
    pub const DELAYED_MICROS: i64 = 60 * 1_000_000;
    /// `client_composed_at` may not be more than this before `client_sent_at` (rule 4).
    pub const MAX_COMPOSE_AGE_MICROS: i64 = 30 * 86_400 * 1_000_000;
}
pub mod displayed_time {
    pub const MONTHS: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
    pub const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
}
pub mod emoji {
    /// The Unicode emoji version of the data, times ten.
    pub const DATA_VERSION: u16 = 180;
    /// The picker's categories, in Unicode's order.
    pub const GROUPS: [&str; 9] = ["Smileys & Emotion", "People & Body", "Animals & Nature", "Food & Drink", "Travel & Places", "Activities", "Objects", "Symbols", "Flags"];
    /// One emoji standing for each category, for its tab.
    pub const GROUP_ICONS: [&str; 9] = ["😀", "🧑", "🐻", "🍔", "🚗", "⚽", "💡", "🔣", "🏁"];
    /// The skin tones, light to dark, with a color to show for each.
    pub const TONE_SWATCHES: [(&str, u32); 5] = [("Light", 0xF7DEC6), ("Medium-light", 0xE6B98E), ("Medium", 0xC48E5E), ("Medium-dark", 0x8D5A33), ("Dark", 0x4B2D1B)];
}
pub mod graphics {
    pub const FRAME_LIMIT_FPS: (u32, u32) = (30, 240);
    pub const HDR_UI_WHITE_SCALE: (f32, f32) = (0.1, 8.0);
    pub const HDR_PAPER_WHITE_NITS: (u32, u32) = (0, 1000);
    pub const HDR_LIGHT_LEVEL_NITS: (u32, u32) = (50, 10_000);
}
pub mod members {
    /// The marks put round a mention's name by [`marked_mentions`].
    pub const MARK_OPEN: char = '\u{E000}';
    pub const MARK_CLOSE: char = '\u{E001}';
    pub const BOT_BADGE: &str = "BOT";
}
pub mod reply {
    /// The most characters of the answered message that a reply shows.
    pub const MAX_CHARS: usize = 120;
}
pub mod search {
    pub const KEYS: [(&str, &str); 3] = [("server", "From server"), ("user", "From user"), ("in", "In channel")];
}
pub mod shell {
    pub const MAX_SUGGESTIONS: usize = 6;
    pub const MAX_RESULTS: usize = 40;
}
pub mod spoiler {
    /// What the link of spoiler number `n` points at: `cryptiom-spoiler:n`.
    pub const SCHEME: &str = "cryptiom-spoiler:";
    /// The longest bar drawn for a hidden spoiler, so a long secret does not give away its length or fill the screen.
    pub const BAR_MAX: usize = 14;
    pub const HIDDEN_GLYPH: char = '\u{2592}';
}
pub mod theme {
    /// The contrast every Markdown color has against the panels (WCAG's level AA for text).
    pub const MARKDOWN_CONTRAST: f32 = 4.5;
}
pub mod typing {
    use std::time::Duration;
    /// How often a start is repeated while the person is still typing (the server's limit is 30 seconds).
    pub const HEARTBEAT: Duration = Duration::from_secs(25);
    /// Typing is over this long after the last keystroke or composition change, even with text still in the box.
    pub const IDLE: Duration = Duration::from_secs(8);
}
pub mod window {
    pub const UI_OPACITY_PERCENT: (u8, u8) = (0, 100);
    pub const TINT_OPACITY_PERCENT: (u8, u8) = (0, 100);
}

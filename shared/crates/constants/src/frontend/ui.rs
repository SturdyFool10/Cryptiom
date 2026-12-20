//! Constants of `cryptiom-ui` (frontend/ui), by the module they were in.

pub mod better_blur {
    use std::time::Duration;
    /// The effect's id in KWin: the name of its plugin library, which is also what `kwinrc` uses (`<id>Enabled`).
    pub const PLUGIN_ID: &str = "better_blur_dx";
    /// The Desktop Effects page, for `kcmshell6`. The effect's own settings are a plugin of that page (they install under
    /// KWin's effect configs, not as a module of their own), so they open from the effect's configure button there.
    pub const CONFIG_MODULE: &str = "kcm_kwin_effects";
    pub const RECHECK_EVERY: Duration = Duration::from_secs(5);
    /// The window class (Wayland app id) the effect matches the window by.
    pub const WINDOW_CLASS: &str = "org.sturdyfool10.Cryptiom";
    /// The effect's settings group in `kwinrc`.
    pub const CONFIG_GROUP: &str = "Effect-better-blur-dx";
}
pub mod chrome {
    pub const BAR_HEIGHT: f32 = 36.0;
    /// Width of each window button.
    pub const BUTTON_WIDTH: f32 = 46.0;
    /// Invisible resize border inside each edge, in logical pixels.
    pub const RESIZE_BORDER: u32 = 6;
    /// The smallest window we lay out for.
    pub const MIN_SIZE: (u32, u32) = (900, 560);
    pub const BAR_ID: &str = "chrome.bar";
    pub const MINIMIZE_ID: &str = "chrome.minimize";
    pub const MAXIMIZE_ID: &str = "chrome.maximize";
    pub const CLOSE_ID: &str = "chrome.close";
    /// The title area at the left of the bar. The OS swallows every click in a drag region (SDL hands them to the window
    /// manager, so the app never sees them), which means a double-click can only be counted where the OS is *not* dragging.
    /// This zone is that place: double-click it to maximize or restore. The rest of the bar drags the window natively.
    pub const TITLE_ID: &str = "chrome.title";
    pub const TITLE_ZONE_WIDTH: f32 = 220.0;
    /// Everything in the bar that must stay clickable instead of dragging the window. Anything added to the bar later
    /// (a menu, a search box, a status area) goes here too.
    pub const CONTROL_IDS: [&str; 4] = [TITLE_ID, MINIMIZE_ID, MAXIMIZE_ID, CLOSE_ID];
    /// The window buttons, right-aligned in the bar.
    pub const BUTTON_IDS: [&str; 3] = [MINIMIZE_ID, MAXIMIZE_ID, CLOSE_ID];
}
pub mod fonts {
    /// Color emoji installed on the computer, first match wins (used only if the bundled one cannot be).
    pub const EMOJI: &[&str] = &["Noto Color Emoji", "Segoe UI Emoji", "Apple Color Emoji", "Twemoji Mozilla", "EmojiOne Color"];
    /// What is on when the person has not named any: kerning, ligatures, contextual alternates, old-style and proportional numbers.
    pub const DEFAULT_FEATURES: &str = "kern, liga, calt, onum, pnum";
}
pub mod paste {
    /// Picture kinds the clipboard may offer, best first, with the ending the name gets.
    pub const IMAGES: [(&str, &str); 5] = [("image/png", "png"), ("image/jpeg", "jpg"), ("image/webp", "webp"), ("image/gif", "gif"), ("image/bmp", "bmp")];
}
pub mod text_settings {
    pub const SIZE_RANGE: (u16, u16) = (10, 32);
    pub const HEADING_SCALE_RANGE: (f32, f32) = (0.8, 3.0);
    pub const GAP_RANGE: (u16, u16) = (0, 32);
    pub const INDENT_RANGE: (u16, u16) = (8, 60);
    pub const DEFAULT_SCALES: [f32; 6] = [1.8, 1.5, 1.3, 1.15, 1.05, 1.0];
    /// The biggest theme file that is read, and the most that are: a folder of hundreds is fine, a runaway one is not.
    pub const MAX_THEME_FILE: u64 = 256 * 1024;
    pub const MAX_THEMES: usize = 10_000;
}
pub mod view {
    pub const RAIL_W: f32 = 72.0;
    /// The navigation panel's width to begin with, and the least it is ever given: about where everything in it (the group headings, the call controls, a long channel name) can be shown whole.
    pub const SIDEBAR_MIN_W: f32 = 300.0;
    pub const SIDEBAR_W: f32 = SIDEBAR_MIN_W;
    /// The least width one of the call card's buttons is given: the sidebar is never narrower than that many of them need.
    pub const CALL_BUTTON_MIN: f32 = 34.0;
    pub const ICON: f32 = 48.0;
    pub mod applications {
        /// Most questions the server can ask (the same limit the guild enforces).
        pub const MAX_QUESTIONS: usize = 5;
    }
    pub mod channels {
        pub const ROW_H: f32 = 30.0;
    }
    pub mod composer {
        /// The most files one message can carry.
        pub const MAX_PENDING: usize = 10;
        /// A picture bigger than this is not read just to show its preview.
        pub const PREVIEW_READ_MAX: u64 = 32 * 1024 * 1024;
        pub const PREVIEW_W: f32 = 180.0;
        pub const PREVIEW_H: f32 = 130.0;
        /// The box grows to this many lines and then scrolls.
        pub const MAX_LINES: u32 = 3;
        pub const PAD_X: i32 = 10;
        pub const PAD_Y: i32 = 8;
    }
    pub mod debug_overlay {
        /// Frames of history the graph and the FPS average cover.
        pub const HISTORY: usize = 180;
        /// The frame time one 60 Hz display refresh allows, for the budget line.
        pub const BUDGET_MS: f32 = 1000.0 / 60.0;
        pub const PANEL_WIDTH: f32 = 400.0;
        pub const MARGIN: f32 = 12.0;
        pub const HISTORY_HEIGHT: f32 = 48.0;
        pub const BAR_WIDTH: f32 = 150.0;
        pub const BAR_HEIGHT: f32 = 8.0;
        /// The most rows shown per list; the rest are summed into one "more" row.
        pub const MAX_ROWS: usize = 14;
        /// The frame graph's pass lists are re-read at this interval so the numbers stay legible.
        pub const TIMINGS_REFRESH_SECONDS: f32 = 0.1;
    }
    pub mod emoji {
        pub const COLUMNS: usize = 9;
        pub const CELL: f32 = 36.0;
        pub const GRID_H: f32 = 252.0;
        /// Most recent picks kept.
        pub const RECENT_MAX: usize = 36;
        /// The tab of the emoji you used last; the categories follow it.
        pub const RECENT_TAB: usize = 0;
    }
    pub mod encryption {
        /// The warning shown before every unencrypted message.
        pub const PLAIN_WARNING: &str = "Unencrypted mode means that the server can see what you say, if you are OK with the server program being able to see the content of your message then go ahead";
    }
    pub mod expressions {
        /// Rows of the list shown at once.
        pub const PAGE: usize = 25;
        /// How tall an emoji is drawn in text, and in a message that is only emoji.
        pub const SMALL: f32 = 22.0;
        pub const JUMBO: f32 = 48.0;
    }
    pub mod info {
        /// How long the pointer rests on the (i) before it explains.
        pub const INFO_DELAY: f32 = 0.2;
    }
    pub mod layout {
        pub const HANDLE_W: f32 = 6.0;
        /// Half the height it had.
        pub const TOP_BAR_H: f32 = 20.0;
        pub const PANEL_MIN: f32 = 180.0;
        pub const PANEL_MAX: f32 = 440.0;
        /// How long a value glides to its target, in seconds (the engine's tween, eased in and out).
        pub const GLIDE_SECONDS: f32 = 0.25;
    }
    pub mod mentionrich {
        /// More drawn messages than this are kept for, before the cache starts over.
        pub const KEEP: usize = 3000;
    }
    pub mod mentions {
        pub const MAX_SUGGESTIONS: usize = 6;
    }
    pub mod menu {
        pub const ROW_H: f32 = 30.0;
        pub const MENU_W: f32 = 290.0;
        pub const UNFOLD: f32 = 0.16;
    }
    pub mod musicplayer {
        pub const BAR_W: f32 = 500.0;
        pub const BAR_H: f32 = 76.0;
        pub const CARD_W: f32 = 420.0;
        pub const COVER: f32 = 340.0;
        /// Past this many seconds into a song, "previous" goes to its start instead of the song before.
        pub const RESTART_AFTER: f64 = 3.0;
    }
    pub mod replies {
        /// The height of the line.
        pub const LINE: f32 = 18.0;
        /// More reply lines than this are kept for, before the cache starts over.
        pub const KEEP: usize = 2000;
    }
    pub mod serverprofile {
        pub const TRAIT_FIELDS: usize = 5;
        /// The longest description the server accepts (the same limit the client enforces).
        pub const MAX_DESCRIPTION: usize = 300;
    }
    pub mod settings {
        pub const NAV_WIDTH: f32 = 232.0;
    }
    pub mod soundpanel {
        use std::time::Duration;
        /// How old the list of devices may get before opening a page or card that shows it reads it again. Reading it opens devices, which on Linux makes every plugin behind a
        /// device's name speak up in the console when it is not there, so it is not done in the background: the Refresh button reads it again at once.
        pub const RESCAN: Duration = Duration::from_secs(300);
        /// How long a test chime plays.
        pub const CHIME: Duration = Duration::from_millis(900);
    }
    pub mod spoilers {
        /// How much a hidden word is blurred: enough that no letter can be read.
        pub const TEXT_BLUR: f32 = 7.0;
        /// How a hidden picture is blurred depends on the graphics setting (`BlurQuality`): low is one cheap, very wide blur; medium puts a true
        /// Gaussian over that to smooth away the blockiness; high is one Gaussian 45 pixels wide. Whatever the blur, the result is slightly
        /// darkened and made a little richer so it looks like frosted glass and not a smear, and the picture is drawn larger than its box so the
        /// blur's soft edges fall outside it.
        pub const OVERSCAN: f32 = 1.35;
        pub const OUTLINE: f32 = 1.5;
        /// The warning sign behind the words, as wide and as tall as this.
        pub const WARNING_SIZE: f32 = 96.0;
        /// The layers of a hidden picture, bottom to top: the blurred picture, the warning sign, the words (and their outline).
        pub const SIGN_Z: i16 = 20;
        pub const WORDS_Z: i16 = 60;
        /// A hidden word stands in for no more than this many characters, so a long secret does not make a giant shape.
        pub const MAX_HIDDEN_CHARS: usize = 120;
    }
    pub mod team {
        /// The most questions the application form may have, and the most origins passkeys accept (the server enforces both too).
        pub const MAX_QUESTIONS: usize = 8;
        pub const MAX_ORIGINS: usize = 8;
    }
    pub mod themes {
        /// How tall a card of the list is, how big the square showing the theme is, and how much of the list shows at once.
        pub const ROW: f32 = 68.0;
        pub const CARD_SQUARE: f32 = 56.0;
        pub const LIST_HEIGHT: f32 = 340.0;
        pub const DROP_WIDTH: f32 = 360.0;
    }
    pub mod threads {
        /// How long a new poll takes votes, as the form offers (seconds; 0 is until closed by nobody: never).
        pub const POLL_LENGTHS: [(&str, u64); 4] = [("Never closes", 0), ("1 hour", 3600), ("1 day", 86_400), ("1 week", 604_800)];
        /// Options the form has room for (the most a poll holds is ten).
        pub const POLL_FIELDS: usize = 6;
        /// How many replies in a row it takes to offer a thread.
        pub const REPLY_RUN: usize = 3;
    }
    pub mod typography {
        /// The bullet sets to choose from (one character per list level, cycling).
        pub const BULLET_SETS: [&str; 5] = ["\u{2022}\u{25E6}\u{25AA}", "-*+", "\u{25AA}\u{25AB}", "\u{2192}\u{21D2}", "\u{25CF}\u{25CB}\u{25C6}"];
        /// The color settings, in the groups they are shown in: (id, title).
        pub const COLOR_GROUPS: [(&str, &str); 4] = [("text", "Text and links"), ("blocks", "Blocks"), ("alerts", "Alerts"), ("code", "Code")];
    }
    pub mod toasts {
        use std::time::Duration;
        /// The width of a notification card, the space between the window's edge and the stack, and the padding inside a card.
        pub const WIDTH: f32 = 360.0;
        pub const MARGIN: f32 = 16.0;
        pub const PADDING: u16 = 14;
        /// How long a notification takes to fade out once its time is up.
        pub const FADE_OUT: Duration = Duration::from_millis(400);
    }
    pub mod videoplayer {
        use std::time::Duration;
        /// How long the controls stay after the pointer last moved, while it plays.
        pub const CONTROLS_STAY: Duration = Duration::from_millis(2500);
        /// Two clicks this close together are a double click.
        pub const DOUBLE_CLICK: Duration = Duration::from_millis(320);
        /// How far a double tap on the left or right third of the picture (and an arrow key) seeks, in seconds.
        pub const SKIP_SECONDS: f64 = 10.0;
        /// How long the mark of such a seek stays on the picture, and the time within which another tap on the same side seeks again.
        pub const SKIP_SHOWN: Duration = Duration::from_millis(700);
        /// How long a web video may spend loading before it is given up on.
        pub const LOAD_LIMIT: Duration = Duration::from_secs(45);
    }
    pub mod viewer {
        use std::time::Duration;
        /// The most the picture is magnified, as pixels shown per pixel of the picture; and the least it is shrunk to, as a share of fitting the window.
        pub const MAX_SCALE: f32 = 32.0;
        pub const MIN_ZOOM: f32 = 0.2;
        /// Two clicks this close in time are a double click.
        pub const DOUBLE_CLICK: Duration = Duration::from_millis(350);
        /// A press and release this close together is a click, not a drag.
        pub const CLICK_SLOP: f32 = 4.0;
        /// How much of the picture stays on screen however far it is moved.
        pub const KEEP_IN_VIEW: f32 = 80.0;
    }
}

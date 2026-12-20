//! The app's icons, compiled into the binary.
//!
//! Every icon is a 24x24 outline SVG from [Tabler Icons](https://tabler.io/icons) (MIT licence, see
//! [`LICENSE`]); the files live in `assets/` and are embedded with `include_str!`, so there is nothing to find
//! or load at run time and a missing file is a compile error. [`Icon::tinted`] gives an SVG in a chosen color
//! (the files draw with `currentColor`, which a renderer that does not know the surrounding text color cannot
//! resolve). To add an icon: put the file in `assets/` under its Tabler name, add a line to the list below, and
//! add its row to `ICONS.md`; the tests fail until all three agree.

/// The Tabler licence text; show it wherever the app lists third-party notices.
pub const LICENSE: &str = include_str!("../LICENSE-TABLER.txt");

pub use cryptiom_constants::shared::icons::NOTICE;

macro_rules! icons {
    ($($variant:ident => $file:literal, $purpose:literal;)+) => {
        /// An icon. See each variant's [`purpose`](Icon::purpose) for where it is used.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Icon {
            $($variant),+
        }

        impl Icon {
            /// Every icon, in declaration order.
            pub const ALL: &'static [Icon] = &[$(Icon::$variant),+];

            /// The Tabler icon name (and the file name in `assets/`, without `.svg`).
            pub const fn name(self) -> &'static str {
                match self {
                    $(Icon::$variant => $file),+
                }
            }

            /// The SVG text, embedded at compile time.
            pub const fn svg(self) -> &'static str {
                match self {
                    $(Icon::$variant => include_str!(concat!("../assets/", $file, ".svg"))),+
                }
            }

            /// What this icon is for in Cryptiom.
            pub const fn purpose(self) -> &'static str {
                match self {
                    $(Icon::$variant => $purpose),+
                }
            }
        }
    };
}

icons! {
    Adjustments => "adjustments", "Settings sliders: appearance and audio levels";
    AlertSquare => "alert-square", "Errors";
    AlertTriangle => "alert-triangle", "Warnings: wrong clock, unverified sender, risky file";
    AntennaBars1 => "antenna-bars-1", "Voice connection quality: very poor";
    AntennaBars2 => "antenna-bars-2", "Voice connection quality: poor";
    AntennaBars3 => "antenna-bars-3", "Voice connection quality: fair";
    AntennaBars4 => "antenna-bars-4", "Voice connection quality: good";
    AntennaBars5 => "antenna-bars-5", "Voice connection quality: excellent";
    AntennaBarsOff => "antenna-bars-off", "Voice connection lost";
    ArrowsMaximize => "arrows-maximize", "Expand an image or panel";
    ArrowsMinimize => "arrows-minimize", "Collapse an image or panel";
    Bell => "bell", "Inbox and notification settings";
    BellRinging => "bell-ringing", "Inbox with something unread";
    Books => "books", "Files shared in a channel (gallery)";
    Browser => "browser", "Open a link in the system browser";
    Check => "check", "Confirm, accepted, saved";
    ChevronDown => "chevron-down", "Open a drop-down; expanded category";
    ChevronRight => "chevron-right", "Collapsed category; next";
    ChevronUp => "chevron-up", "Close a drop-down";
    Copy => "copy", "Copy an invite link or an id";
    CopyFilled => "copy-filled", "Copy, active state";
    Download => "download", "Save an attached file";
    Edit => "edit", "Edit your message";
    Eye => "eye", "Show a passphrase";
    EyeOff => "eye-off", "Hide a passphrase";
    Folder => "folder", "Files and the Downloads folder";
    Gamepad => "gamepad", "Game activity shown";
    GamepadOff => "gamepad-off", "Game activity hidden";
    Gavel => "gavel", "Moderation: kick, ban, roles";
    Headphones => "headphones", "Hearing the call (not deafened)";
    HeadphonesOff => "headphones-off", "Deafened";
    Home => "home", "Direct messages home";
    InfoCircle => "info-circle", "Information notices";
    Link => "link", "An invite link";
    LockCancel => "lock-cancel", "Access lost: removed, banned, keys destroyed on this device";
    LockKey => "lock-key", "End-to-end encrypted; passphrase prompts";
    Menu2 => "menu-2", "Menu in a narrow window";
    Microphone => "microphone", "Microphone on";
    MicrophoneOff => "microphone-off", "Muted";
    Minus => "minus", "Remove; zoom out";
    Paint => "paint", "Appearance and themes (free for everyone)";
    Plus => "plus", "The add / discover menu; zoom in";
    Refresh => "refresh", "Reconnect or retry";
    Search => "search", "Search: find or start a conversation";
    Settings => "settings", "Settings (next to your account)";
    Share => "share", "Share an invite";
    StarFilled => "star-filled", "Favourite or pinned";
    TextScan2 => "text-scan-2", "Audit log and diagnostics (planned)";
    BrandSteam => "brand-steam", "Linked game account badge (reserved: no Steam integration yet; a third-party mark with its own terms)";
    CreditCard => "credit-card", "Available asset only: Cryptiom has no store, payments or premium tier, so no screen uses it";
    Dice6 => "dice-6", "A random picker or roll command (reserved)";
    GiftCard => "gift-card", "Available asset only: Cryptiom has no gifting or store, so no screen uses it";
    PlayerPlay => "player-play", "Play a video (and the button over a video's picture)";
    PlayerStop => "player-stop", "Stop playback (reserved)";
    PlayerPause => "player-pause", "Pause a video";
    Repeat => "repeat", "Play a video again when it ends";
    ChevronLeft => "chevron-left", "Back, in a menu of the video player";
    PlayerSkipBack => "player-skip-back", "Previous song in the music player";
    PlayerSkipForward => "player-skip-forward", "Next song in the music player";
    Music => "music", "A song with no cover picture; the music player";
    RepeatOnce => "repeat-once", "Play this song again when it ends";
    ArrowsShuffle => "arrows-shuffle", "Play the songs of a list in a random order, in the music player";
    BadgeCc => "badge-cc", "Captions of a video";
    PictureInPicture => "picture-in-picture", "Keep a video playing in a small window while you use the app";
    ShoppingCart => "shopping-cart", "Available asset only: Cryptiom has no store, so no screen uses it";
    SquareRotated => "square-rotated", "A diamond badge for a role or status (reserved)";
    Switch3 => "switch-3", "Switch account or server (reserved)";
    Terminal => "terminal", "A command or code-block marker (reserved)";
    Terminal2 => "terminal-2", "Bot badge in the member list";
    TriangleLeft => "triangle-left", "The pointer on the side of a profile card that opens beside the account button";
    TrashX => "trash-x", "Delete a message or channel";
    Unlink => "unlink", "Revoke an invite link";
    User => "user", "A person or your profile";
    Users => "users", "Show or hide the member list of a server";
    UsersGroup => "users-group", "The member list; group conversations";
    VolumeOff => "volume-off", "Speakers off";
    Volume => "volume", "Voice channel; speakers on";
    VolumePriority => "volume-priority", "Priority speaking in a call (the volume icon with an up arrow; drawn for Cryptiom in the Tabler style)";
    PhoneX => "phone-x", "Leave the call";
    DeviceTv => "device-tv", "Go live in a call";
    Video => "video", "Camera on in a call";
    VideoOff => "video-off", "Camera off in a call";
    Crown => "crown", "A person's standing in the member list: the owner, someone with admin rights, someone with elevated rights (Tabler's filled crown, upright in the file and turned to the facing the person chose by `Icon::turned`)";
    Hash => "hash", "A text channel (the slanted # reads as italic)";
    ArrowBackUp => "arrow-back-up", "Reply to a message";
    MoodSmile => "mood-smile", "Add a reaction";
    Dots => "dots", "More actions on a message";
    UserPlus => "user-plus", "Invite people to a server";
    BrandApple => "brand-apple", "Platform badge for an Apple device (reserved; a third-party mark with its own terms)";
    BrandQq => "brand-qq", "Linked account badge (reserved: no QQ integration; a third-party mark with its own terms)";
    BrandWindows => "brand-windows", "Platform badge for a Windows device (reserved; a third-party mark with its own terms)";
    DeviceGamepad2 => "device-gamepad-2", "Game activity or controller (reserved)";
    DeviceMobile => "device-mobile", "A phone among your devices; the phone passkey flow (reserved)";
    DevicesPc => "devices-pc", "A computer among your devices (reserved)";
    Keyboard => "keyboard", "Typing indicator shown for this server (toggle on)";
    KeyboardOff => "keyboard-off", "Typing indicator hidden for this server (toggle off)";
    X => "x", "Close, cancel, remove a chip or a reply";
}

impl Icon {
    /// The SVG with `currentColor` replaced by `#rrggbb`, for a renderer that has no text color to inherit.
    pub fn tinted(self, rgb: [u8; 3]) -> String {
        self.svg().replace("currentColor", &format!("#{:02x}{:02x}{:02x}", rgb[0], rgb[1], rgb[2]))
    }

    /// The SVG tinted as [`tinted`](Self::tinted) and turned clockwise by `degrees` about its centre: the one file drawn at any angle, with no copy for each. The drawing is
    /// wrapped in a group that carries the turn, so the file itself is never edited.
    pub fn turned(self, rgb: [u8; 3], degrees: u16) -> String {
        let tinted = self.tinted(rgb);
        let degrees = degrees % 360;
        if degrees == 0 {
            return tinted;
        }
        match (tinted.find('>'), tinted.rfind("</svg>")) {
            (Some(open), Some(close)) if open < close => format!("{}<g transform=\"rotate({degrees} 12 12)\">{}</g>{}", &tinted[..=open], &tinted[open + 1..close], &tinted[close..]),
            _ => tinted,
        }
    }

    /// A stable asset name for a tinted and turned copy.
    pub fn turned_name(self, rgb: [u8; 3], degrees: u16) -> String {
        format!("{}-r{}", self.tinted_name(rgb), degrees % 360)
    }

    /// A stable asset name for a tinted copy, so a renderer that caches by name keeps one raster per color.
    pub fn tinted_name(self, rgb: [u8; 3]) -> String {
        format!("{}-{:02x}{:02x}{:02x}", self.name(), rgb[0], rgb[1], rgb[2])
    }

    /// The icon for a voice connection quality from 0 (lost) to 5 (excellent).
    pub fn signal(quality: u8) -> Icon {
        match quality {
            0 => Icon::AntennaBarsOff,
            1 => Icon::AntennaBars1,
            2 => Icon::AntennaBars2,
            3 => Icon::AntennaBars3,
            4 => Icon::AntennaBars4,
            _ => Icon::AntennaBars5,
        }
    }

    /// Microphone or muted-microphone icon.
    pub fn microphone(muted: bool) -> Icon {
        if muted { Icon::MicrophoneOff } else { Icon::Microphone }
    }

    /// Camera icon: the camera is on, or off (crossed out).
    pub fn camera(on: bool) -> Icon {
        if on { Icon::Video } else { Icon::VideoOff }
    }

    /// Headphones or deafened-headphones icon.
    pub fn headphones(deafened: bool) -> Icon {
        if deafened { Icon::HeadphonesOff } else { Icon::Headphones }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    fn assets() -> BTreeSet<String> {
        std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("assets"))
            .expect("assets directory")
            .map(|e| e.expect("entry").file_name().into_string().expect("utf-8 name"))
            .collect()
    }

    #[test]
    fn every_file_in_assets_is_registered_and_every_registered_icon_has_its_file() {
        let on_disk: BTreeSet<String> = assets().into_iter().map(|f| f.strip_suffix(".svg").unwrap_or_else(|| panic!("{f} is not an .svg")).to_owned()).collect();
        let registered: BTreeSet<String> = Icon::ALL.iter().map(|i| i.name().to_owned()).collect();
        assert_eq!(on_disk, registered, "assets/ and the icon list must agree");
        assert_eq!(registered.len(), Icon::ALL.len(), "no icon is listed twice");
    }

    #[test]
    fn every_icon_is_a_24px_svg_that_cannot_run_or_fetch_anything() {
        for i in Icon::ALL {
            let s = i.svg();
            assert!(s.trim_start().starts_with("<svg"), "{}", i.name());
            assert!(s.contains("viewBox=\"0 0 24 24\""), "{} is not 24x24", i.name());
            let lower = s.to_ascii_lowercase();
            for bad in ["<script", "<foreignobject", "<image", "<style", "<use", "href=", "onload", "onclick", "javascript:", "<!entity", "<!doctype"] {
                assert!(!lower.contains(bad), "{} contains {bad}", i.name());
            }
            assert!(s.len() < 4096, "{} is suspiciously large", i.name());
            assert!(!i.purpose().is_empty());
        }
    }

    #[test]
    fn every_icon_is_documented_in_icons_md() {
        let doc = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("ICONS.md")).expect("ICONS.md");
        for i in Icon::ALL {
            assert!(doc.contains(&format!("`{}`", i.name())), "ICONS.md has no row for {}", i.name());
        }
    }

    #[test]
    fn tinting_replaces_the_inherited_color_and_names_are_stable() {
        let t = Icon::Bell.tinted([0xf2, 0xf3, 0xf5]);
        assert!(!t.contains("currentColor") && t.contains("#f2f3f5"));
        assert_eq!(Icon::Bell.tinted_name([1, 2, 3]), "bell-010203");
        // The filled variants and the outline ones all tint.
        for i in Icon::ALL {
            assert!(!i.tinted([0, 0, 0]).contains("currentColor"), "{}", i.name());
        }
    }

    #[test]
    fn one_file_is_turned_to_any_angle_and_never_copied() {
        // The file holds the crown upright, with no turn of its own.
        assert!(!Icon::Crown.svg().contains("rotate"));
        let up = Icon::Crown.turned([1, 2, 3], 0);
        assert_eq!(up, Icon::Crown.tinted([1, 2, 3]), "no turn is the file as it is");
        let right = Icon::Crown.turned([1, 2, 3], 90);
        assert!(right.contains("rotate(90 12 12)") && right.starts_with("<svg") && right.ends_with("</svg>"));
        // The drawing is the same bytes, only inside a group that turns it.
        let inner = |s: &str| s.split_once('>').unwrap().1.rsplit_once("</svg>").unwrap().0.to_owned();
        assert_eq!(inner(&right), format!("<g transform=\"rotate(90 12 12)\">{}</g>", inner(&up)));
        assert_eq!(Icon::Crown.turned([1, 2, 3], 450), Icon::Crown.turned([1, 2, 3], 90), "a whole turn is none");
        assert_ne!(Icon::Crown.turned_name([1, 2, 3], 90), Icon::Crown.turned_name([1, 2, 3], 180));
        for i in Icon::ALL {
            assert!(i.turned([0, 0, 0], 270).contains("rotate(270 12 12)"), "{}", i.name());
        }
    }

    #[test]
    fn state_helpers_pick_the_right_icon() {
        assert_eq!(Icon::signal(0), Icon::AntennaBarsOff);
        assert_eq!(Icon::signal(3), Icon::AntennaBars3);
        assert_eq!(Icon::signal(9), Icon::AntennaBars5);
        assert_eq!((Icon::microphone(true), Icon::microphone(false)), (Icon::MicrophoneOff, Icon::Microphone));
        assert_eq!((Icon::headphones(true), Icon::headphones(false)), (Icon::HeadphonesOff, Icon::Headphones));
        assert_eq!((Icon::camera(true), Icon::camera(false)), (Icon::Video, Icon::VideoOff));
    }

    #[test]
    fn the_licence_ships_with_the_icons() {
        assert!(LICENSE.contains("The Tabler Authors") && LICENSE.contains("Permission is hereby granted"));
        assert!(NOTICE.contains("MIT"));
    }
}

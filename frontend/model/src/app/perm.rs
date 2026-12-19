//! Permission bits (the same values the guild state uses).

/// A heading and the permissions under it: (bit, label, what it means).
pub type Group = (&'static str, &'static [(u64, &'static str, &'static str)]);

pub const SEND_SIGN_ONLY: u64 = 1 << 3;
pub const MENTION_EVERYONE: u64 = 1 << 6;
pub const MANAGE_MESSAGES: u64 = 1 << 7;
pub const MODERATE_REPORTS: u64 = 1 << 16;
pub const CREATE_INVITE: u64 = 1 << 10;
pub const KICK: u64 = 1 << 12;
pub const BAN: u64 = 1 << 13;
pub const MANAGE_CHANNELS: u64 = 1 << 14;
pub const MANAGE_ROLES: u64 = 1 << 15;
pub const ADMINISTRATOR: u64 = 1 << 18;
pub const MODERATE_MEMBERS: u64 = 1 << 26;
pub const MANAGE_EXPRESSIONS: u64 = 1 << 21;
pub const CREATE_EXPRESSIONS: u64 = 1 << 22;
pub const USE_SOUNDBOARD: u64 = 1 << 41;
pub const CREATE_PRIVATE_THREADS: u64 = 1 << 29;
pub const MANAGE_THREADS: u64 = 1 << 30;
pub const MUTE_MEMBERS: u64 = 1 << 36;
pub const DEAFEN_MEMBERS: u64 = 1 << 37;
pub const MOVE_MEMBERS: u64 = 1 << 38;
pub const CREATE_EVENTS: u64 = 1 << 45;
pub const MANAGE_EVENTS: u64 = 1 << 46;
pub const SEND_IN_THREADS: u64 = 1 << 27;
pub const CREATE_PUBLIC_THREADS: u64 = 1 << 28;
pub const CREATE_POLLS: u64 = 1 << 35;
pub const CHANGE_NICKNAME: u64 = 1 << 24;
pub const MANAGE_NICKNAMES: u64 = 1 << 25;
pub const ADMIT_MEMBERS: u64 = 1 << 11;
pub const MANAGE_GUILD: u64 = 1 << 17;
pub const MANAGE_WEBHOOKS: u64 = 1 << 19;
/// What every role needs to be useful: see and talk.
pub const BASIC: u64 = 1 | (1 << 1) | (1 << 2) | (1 << 4) | (1 << 5) | (1 << 8) | (1 << 9);

/// Every permission, in the groups Discord shows them in: (bit, label, what it means).
pub const GROUPS: [Group; 8] = [
    ("General", &[
        (1 << 0, "View channels", "See channels and read what is in them"),
        (1 << 14, "Manage channels", "Create, edit and delete channels and categories"),
        (1 << 15, "Manage roles", "Create and edit roles below their own highest role"),
        (1 << 21, "Manage expressions", "Edit and remove emoji, stickers and sounds"),
        (1 << 22, "Create expressions", "Add emoji, stickers and sounds"),
        (1 << 20, "View audit log", "See the record of changes made to the server"),
        (1 << 23, "View server insights", "See how the server is used"),
        (1 << 19, "Manage webhooks", "Create, edit and remove webhooks"),
        (1 << 17, "Manage server", "Change the server's name and settings"),
    ]),
    ("Membership", &[
        (1 << 10, "Create invites", "Invite people to the server"),
        (1 << 11, "Admit members", "Review applications and let people in"),
        (1 << 24, "Change nickname", "Change their own nickname"),
        (1 << 25, "Manage nicknames", "Change other people's nicknames"),
        (1 << 12, "Kick members", "Remove people from the server"),
        (1 << 13, "Ban members", "Remove people and keep them out"),
        (1 << 26, "Timeout members", "Stop someone from sending, reacting and speaking for a while"),
    ]),
    ("Text", &[
        (1 << 2, "Send messages", "Send encrypted messages"),
        (1 << 3, "Send unencrypted messages", "Send messages that are signed but not encrypted"),
        (1 << 27, "Send messages in threads", "Write in threads"),
        (1 << 28, "Create public threads", "Start threads anyone in the channel can read"),
        (1 << 29, "Create private threads", "Start threads only invited people can read"),
        (1 << 31, "Embed links", "Show a preview of links they post"),
        (1 << 4, "Attach files", "Upload files and pictures"),
        (1 << 5, "Add reactions", "React to messages"),
        (1 << 32, "Use external emoji", "Use emoji from other servers"),
        (1 << 33, "Use external stickers", "Use stickers from other servers"),
        (1 << 6, "Mention @everyone, @online and all roles", "Notify everyone, everyone online, or any role"),
        (1 << 7, "Manage messages", "Delete other people's messages and pin them"),
        (1 << 30, "Manage threads", "Rename, close and delete threads"),
        (1 << 1, "Read message history", "Read what was said before they opened the channel"),
        (1 << 34, "Send voice messages", "Send recorded voice messages"),
        (1 << 35, "Create polls", "Ask the channel a question to vote on"),
    ]),
    ("Voice", &[
        (1 << 8, "Connect", "Join voice channels"),
        (1 << 9, "Speak", "Talk in voice channels"),
        (1 << 44, "Video", "Turn on a camera"),
        (1 << 43, "Share screen", "Share a screen or window"),
        (1 << 41, "Use soundboard", "Play sounds in voice channels"),
        (1 << 42, "Use external sounds", "Play sounds from other servers"),
        (1 << 39, "Use voice activity", "Talk without pressing a key"),
        (1 << 40, "Priority speaker", "Be heard over others"),
        (1 << 36, "Mute members", "Mute others in voice channels"),
        (1 << 37, "Deafen members", "Deafen others in voice channels"),
        (1 << 38, "Move members", "Move others between voice channels"),
    ]),
    ("Stage", &[
        (1 << 47, "Request to speak", "Ask to speak in a stage channel"),
    ]),
    ("Events", &[
        (1 << 45, "Create events", "Schedule events"),
        (1 << 46, "Manage events", "Edit and cancel anyone's events"),
    ]),
    ("Moderation", &[
        (1 << 16, "Handle reports", "Read and act on reports from members"),
    ]),
    ("Advanced", &[
        (1 << 18, "Administrator", "Everything, and not limited by channel settings. Give this very carefully"),
    ]),
];

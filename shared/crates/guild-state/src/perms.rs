//! Permission bits (RFC 0001 section 9.2).

use bitflags::bitflags;

bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
    pub struct Permissions: u64 {
        const VIEW_CHANNEL = 1 << 0;
        const READ_HISTORY = 1 << 1;
        const SEND_ENCRYPTED = 1 << 2;
        const SEND_SIGN_ONLY = 1 << 3;
        const ATTACH_FILES = 1 << 4;
        const ADD_REACTIONS = 1 << 5;
        const MENTION_EVERYONE = 1 << 6;
        const MANAGE_MESSAGES = 1 << 7;
        const CONNECT_VOICE = 1 << 8;
        /// Speak, video, and screen share.
        const SPEAK = 1 << 9;
        const CREATE_INVITE = 1 << 10;
        const ADMIT_MEMBERS = 1 << 11;
        const KICK = 1 << 12;
        const BAN = 1 << 13;
        const MANAGE_CHANNELS = 1 << 14;
        const MANAGE_ROLES = 1 << 15;
        const MODERATE_REPORTS = 1 << 16;
        const MANAGE_GUILD = 1 << 17;
        /// Create and revoke incoming webhooks.
        const MANAGE_WEBHOOKS = 1 << 19;
        /// Everything except ownership transfer and guild deletion.
        const ADMINISTRATOR = 1 << 18;
        // The rest follow Discord's list. Where Cryptiom has the feature they are enforced; the others are held
        // and shown so a role set up now keeps meaning the same thing when the feature arrives.
        const VIEW_AUDIT_LOG = 1 << 20;
        const MANAGE_EXPRESSIONS = 1 << 21;
        const CREATE_EXPRESSIONS = 1 << 22;
        const VIEW_INSIGHTS = 1 << 23;
        const CHANGE_NICKNAME = 1 << 24;
        const MANAGE_NICKNAMES = 1 << 25;
        /// Time members out: take permissions away from them for a while.
        const MODERATE_MEMBERS = 1 << 26;
        const SEND_IN_THREADS = 1 << 27;
        const CREATE_PUBLIC_THREADS = 1 << 28;
        const CREATE_PRIVATE_THREADS = 1 << 29;
        const MANAGE_THREADS = 1 << 30;
        const EMBED_LINKS = 1 << 31;
        const USE_EXTERNAL_EMOJI = 1 << 32;
        const USE_EXTERNAL_STICKERS = 1 << 33;
        const SEND_VOICE_MESSAGES = 1 << 34;
        const CREATE_POLLS = 1 << 35;
        const MUTE_MEMBERS = 1 << 36;
        const DEAFEN_MEMBERS = 1 << 37;
        const MOVE_MEMBERS = 1 << 38;
        const USE_VOICE_ACTIVITY = 1 << 39;
        const PRIORITY_SPEAKER = 1 << 40;
        const USE_SOUNDBOARD = 1 << 41;
        const USE_EXTERNAL_SOUNDS = 1 << 42;
        const STREAM = 1 << 43;
        const VIDEO = 1 << 44;
        const CREATE_EVENTS = 1 << 45;
        const MANAGE_EVENTS = 1 << 46;
        const REQUEST_TO_SPEAK = 1 << 47;
    }
}

impl Permissions {
    /// Ordinary member defaults for `@everyone`.
    pub const DEFAULT_EVERYONE: Self = Self::VIEW_CHANNEL
        .union(Self::READ_HISTORY)
        .union(Self::SEND_ENCRYPTED)
        .union(Self::ATTACH_FILES)
        .union(Self::ADD_REACTIONS)
        .union(Self::CONNECT_VOICE)
        .union(Self::SPEAK)
        .union(Self::CHANGE_NICKNAME)
        .union(Self::SEND_IN_THREADS)
        .union(Self::CREATE_PUBLIC_THREADS)
        .union(Self::EMBED_LINKS)
        .union(Self::USE_EXTERNAL_EMOJI)
        .union(Self::USE_EXTERNAL_STICKERS)
        .union(Self::SEND_VOICE_MESSAGES)
        .union(Self::CREATE_POLLS)
        .union(Self::USE_VOICE_ACTIVITY)
        .union(Self::USE_SOUNDBOARD)
        .union(Self::USE_EXTERNAL_SOUNDS)
        .union(Self::STREAM)
        .union(Self::VIDEO)
        .union(Self::REQUEST_TO_SPEAK);

    /// Decodes a wire value, rejecting unknown bits (a receiver must not guess at a permission).
    pub fn from_wire(bits: u64) -> Option<Self> {
        Self::from_bits(bits)
    }
}

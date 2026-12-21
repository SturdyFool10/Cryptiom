//! Conversations and messages as the window draws them.

use super::*;

/// Whether you have compared a safety number with someone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SafetyState {
    #[default]
    Unverified,
    Verified,
    /// You verified a different number: this is not the account you checked.
    Changed,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DmSnap {
    pub safety: SafetyState,
    /// Hex account id of the other person.
    pub peer: String,
    pub name: String,
    /// False while the person is only a request.
    pub accepted: bool,
    pub messages: Vec<MessageSnap>,
}

/// What a person tells everyone they are doing. They choose it; nothing is guessed from activity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Status {
    #[default]
    Online,
    Idle,
    DoNotDisturb,
    /// Looks offline to everyone.
    Invisible,
}

impl Status {
    pub const ALL: [Status; 4] = [Status::Online, Status::Idle, Status::DoNotDisturb, Status::Invisible];

    pub fn label(self) -> &'static str {
        match self {
            Self::Online => "Online",
            Self::Idle => "AFK",
            Self::DoNotDisturb => "Do not disturb",
            Self::Invisible => "Invisible",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileSnap {
    pub id: String,
    pub name: String,
    pub media_type: String,
    pub size: u64,
    /// The sender marked it as a spoiler.
    pub spoiler: bool,
}

impl FileSnap {
    /// Pictures the window can show inline (any size: see [`FileSnap::asks_before_preview`]).
    pub fn is_inline_image(&self) -> bool {
        matches!(self.media_type.as_str(), "image/png" | "image/jpeg" | "image/gif" | "image/webp")
    }

    /// A video the player can open (FFmpeg reads far more than these; the sender's own file type decides what is offered).
    pub fn is_video(&self) -> bool {
        self.media_type.starts_with("video/")
    }

    /// A sound file the music player can open (MP3, Ogg, FLAC, WAV, M4A and the like).
    pub fn is_audio(&self) -> bool {
        self.media_type.starts_with("audio/")
    }

    /// A picture this big is not downloaded to be previewed until the person says so.
    pub fn asks_before_preview(&self) -> bool {
        self.size > PREVIEW_ASK_BYTES
    }
}

/// "1.5 MB"-style size.
pub fn human_size(bytes: u64) -> String {
    match bytes {
        0..=1023 => format!("{bytes} B"),
        1024..=1_048_575 => format!("{:.1} KB", bytes as f64 / 1024.0),
        _ => format!("{:.1} MB", bytes as f64 / 1_048_576.0),
    }
}

/// A safe file name for saving: no directories, no leading dots, nothing odd.
pub fn safe_file_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base.chars().map(|c| if c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|') { '_' } else { c }).collect();
    let cleaned = cleaned.trim_start_matches('.').trim().to_owned();
    if cleaned.is_empty() { "file".into() } else { cleaned.chars().take(120).collect() }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReactionSnap {
    pub emoji: String,
    pub count: usize,
    /// Whether you are one of them.
    pub mine: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MessageSnap {
    /// The sender's avatar id (hex hash of the picture), when their card has one. What every message of one person repeats (this, `sender` and `name`) is shared between them.
    pub avatar: Option<std::sync::Arc<str>>,
    pub seq: u64,
    /// Hex message id (empty for direct messages).
    pub id: String,
    pub edited: bool,
    pub deleted: bool,
    /// What this replies to, when it does (most messages do not, so it is kept apart and costs a pointer).
    pub reply: Option<Box<ReplySnap>>,
    pub reactions: Vec<ReactionSnap>,
    pub files: Vec<FileSnap>,
    /// Hex account id of the sender.
    pub sender: std::sync::Arc<str>,
    pub name: std::sync::Arc<str>,
    pub mine: bool,
    pub text: String,
    /// False for messages sent before this device joined.
    pub readable: bool,
    pub at_micros: i64,
    /// Posted through a webhook: plain text nobody signed, shown as unverified.
    pub webhook: bool,
    /// How this message was protected, for the lock beside it.
    pub protection: Protection,
    /// Set when someone other than the sender made it visible to you with a report.
    pub disclosure: Option<Box<DisclosureSnap>>,
    /// The message names you (by your tag, or `@everyone` / `@online`), so it is shown highlighted.
    pub mentions_me: bool,
    /// The thread this was written in (hex id of the message it hangs from); empty for the channel itself.
    pub thread: String,
    /// How many messages hang in the thread that starts from this one.
    pub thread_replies: usize,
    /// Set when this message is a poll.
    pub poll: Option<Box<PollSnap>>,
    /// Whether the sender may have their links previewed (the right to embed links).
    pub may_embed: bool,
}

impl MessageSnap {
    /// Hex id of the message that this one replies to (empty when it is not a reply).
    pub fn reply_to(&self) -> &str {
        self.reply.as_ref().map_or("", |r| &r.to)
    }
}

/// The message another one replies to, as the reply line above it shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplySnap {
    /// Who wrote it, as they are called, and the start of what they wrote.
    pub name: String,
    pub quoted: String,
    /// Its hex id.
    pub to: String,
    /// Hex account id of its author (empty when unknown), and whether the reply pinged them.
    pub author: String,
    pub pinged: bool,
}

/// One thread of a channel, as the thread list shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ThreadSnap {
    /// Hex id: the message a public thread hangs from, or a private thread's own.
    pub id: String,
    pub name: String,
    pub private: bool,
    /// Put away: hidden from the list until opened again.
    pub archived: bool,
    /// Whether it has been named (a thread that only hangs from a message has not).
    pub named: bool,
    /// Hex account of the one who started it.
    pub owner: String,
    /// A private thread's members (hex accounts), the owner among them.
    pub members: Vec<String>,
    pub replies: usize,
    /// You may rename it, put it away, or (if private) change who is in it.
    pub can_manage: bool,
}

/// A poll as shown: its options with the votes they have.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PollSnap {
    pub options: Vec<PollOptionSnap>,
    pub multi: bool,
    /// Unix microseconds when voting closes; 0 never.
    pub ends_at: i64,
    /// How many people have voted.
    pub voters: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PollOptionSnap {
    pub text: String,
    pub votes: usize,
    /// You picked this one.
    pub mine: bool,
}

/// How one message travelled and is stored, as the lock beside it explains.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Protection {
    /// A channel message: end-to-end encrypted under the channel's MLS group, signed by the sender's device.
    #[default]
    Channel,
    /// A direct message: end-to-end encrypted between the two accounts, signed by the sender's device.
    Direct,
    /// Encrypted so that only people the sender chose can read it, and you are one of them (or the sender).
    Chosen,
    /// Encrypted, but this device never held the key.
    NoKey,
    /// Sent unencrypted by a member: signed by their device, readable by the server.
    Unencrypted,
    /// Someone other than the sender decrypted and re-encrypted it for you with a report; see the message's `disclosure`.
    Disclosed,
    /// A webhook post: plain text, unsigned.
    Webhook,
}

impl Protection {
    pub fn headline(self) -> &'static str {
        match self {
            Self::Channel | Self::Direct => "End-to-end encrypted",
            Self::Chosen => "Encrypted for chosen people only",
            Self::NoKey => "Encrypted: no key on this device",
            Self::Unencrypted => "Not encrypted (signed)",
            Self::Disclosed => "Shown to you by a report",
            Self::Webhook => "Not encrypted, not signed",
        }
    }

    pub fn detail(self) -> &'static str {
        match self {
            Self::Channel => "Sealed on the sender's device with this channel's MLS group keys (ChaCha20-Poly1305) and signed by their device. Servers store only ciphertext and cannot read it.",
            Self::Direct => "Sealed on the sender's device for this conversation and signed by their device. Both servers only carry ciphertext and cannot read it.",
            Self::Chosen => "Sealed on the sender's device under a one-off key that was wrapped only for the people the sender chose. Everyone else in the channel receives it but cannot open it, and neither can the server.",
            Self::NoKey => "This device was not able to open this message: it was sent before this device was in the channel, or the sender left this person out. The server holds only ciphertext.",
            Self::Disclosed => "Someone other than the sender has decrypted and re-encrypted this for you to see.",
            Self::Unencrypted => "The sender chose to send this without encryption. It is signed by their device, so it is really theirs, but the server program can read it.",
            Self::Webhook => "Posted through a webhook: the text travelled and is stored readable by the server, and nobody signed it.",
        }
    }
}

/// The lock on a voice channel, explained with the call as it is now: the format and bitrate this computer sends, the size of its packets and the delay they
/// add, how each way of the connection is doing, and how the sound is sealed.
pub fn call_protection(epoch: u64, live: &CallQuality) -> String {
    let format = live.format;
    // The bitrate is that of each channel: a stereo microphone sends two at it.
    let rate = if format.is_lossless() {
        "lossless, with no bitrate (about 0.3 to 1.5 megabits a second for each channel)".to_owned()
    } else if live.send_channels >= 2 {
        format!("{} kbit/s a channel, {} in all", live.bitrate_kbps, live.bitrate_kbps * 2)
    } else {
        format!("{} kbit/s", live.bitrate_kbps)
    };
    let channels = match live.send_channels {
        0 => "",
        1 => ", mono",
        _ => ", stereo",
    };
    // Two channels that are the same are heard as mono however they are sent: say so, so the cause is known (the microphone gives one sound on both sides, or not).
    let width = match (live.send_channels, live.send_width) {
        (2, Some(w)) if w < 50 => " (the two channels are the same: the microphone gives one sound on both sides, so it is heard as mono)",
        (2, Some(_)) => " (the two channels differ)",
        _ => "",
    };
    let hearing = match (live.heard_stereo, live.heard_mono) {
        (0, 0) => String::new(),
        (s, 0) => format!(" Of the people you hear, {s} arrive in stereo."),
        (0, m) => format!(" Of the people you hear, {m} arrive as the same sound on both sides (mono)."),
        (s, m) => format!(" Of the people you hear, {s} arrive in stereo and {m} as the same sound on both sides (mono)."),
    };
    let loss = |permille: u16| if permille == 0 { "none lost".to_owned() } else { format!("{}.{}% lost", permille / 10, permille % 10) };
    format!(
        "End-to-end encrypted voice. You send {}: {rate}{channels}{width}, {} ms packets, about {:.0} ms before the sound leaves this computer. Sending: {}. Receiving: {}.{hearing} The voice server is {}, and this computer is {}. Sealed on each speaker's device with SFrame (ChaCha20-Poly1305) under keys from the channel's MLS group, epoch {epoch}. The relay forwards ciphertext and cannot hear anything.",
        format.label(),
        format.frame_samples() / 48,
        format.encoder_delay_ms(),
        loss(live.my_up_loss),
        loss(live.down_loss),
        if live.relay_overloaded { "too busy to keep up" } else { "keeping up" },
        if live.computer_behind { "too slow to keep up" } else { "keeping up" },
    )
}

//! Pings and how much a guild may notify.


/// How much a guild may ping you.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NotifyLevel {
    Nothing,
    #[default]
    Mentions,
    All,
}

impl NotifyLevel {
    pub const ALL: [NotifyLevel; 3] = [NotifyLevel::All, NotifyLevel::Mentions, NotifyLevel::Nothing];

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All messages",
            Self::Mentions => "Only what mentions me",
            Self::Nothing => "Nothing",
        }
    }
}

/// Why a ping was sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PingKind {
    #[default]
    Mention,
    Role,
    Everyone,
    Online,
    Message,
}

impl PingKind {
    /// What to say after the sender's name.
    pub fn says(self) -> &'static str {
        match self {
            Self::Mention => "mentioned you",
            Self::Role => "mentioned a role you have",
            Self::Everyone => "mentioned everyone",
            Self::Online => "mentioned everyone who is online",
            Self::Message => "sent a message",
        }
    }
}

/// One ping, for the inbox. It is a hint from a server: it says where to look, and nothing of the message is shown from it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PingSnap {
    pub guild: String,
    pub guild_name: String,
    pub channel: String,
    pub channel_name: String,
    /// Hex account id of the sender, and the name to show.
    pub sender: String,
    pub sender_name: String,
    pub kind: PingKind,
    pub at_micros: i64,
}

//! What a guild server hands over and what is sent to it: sessions, presence, messages and the rest of the plain data.

use super::*;

/// A guild login: the bearer token for this Guild Server.
#[derive(Clone, Debug)]
pub struct GuildSession {
    pub token: String,
}

/// The status a person declares. The client says it; nothing is inferred from activity by the server.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Presence {
    #[default]
    Online,
    Idle,
    DoNotDisturb,
    /// Shows as offline to everyone: the client declares nothing.
    Invisible,
}

impl Presence {
    pub(super) fn code(self) -> Option<u64> {
        match self {
            Self::Online => Some(0),
            Self::Idle => Some(1),
            Self::DoNotDisturb => Some(2),
            Self::Invisible => None,
        }
    }

    pub(super) fn from_code(c: u64) -> Option<Self> {
        Some(match c {
            0 => Self::Online,
            1 => Self::Idle,
            2 => Self::DoNotDisturb,
            _ => return None,
        })
    }
}

/// What someone choosing the options of a new invite decides, as on Discord.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InviteSettings {
    /// `None` never expires.
    pub expires_in: Option<Duration>,
    /// 0 is unlimited.
    pub max_uses: u64,
    /// People who use the link apply and wait for someone to let them in.
    pub requires_approval: bool,
    /// A role everyone who joins through the link gets (one the creator may hand out).
    pub role: Option<[u8; 16]>,
}

impl Default for InviteSettings {
    /// A week, no use limit, no approval: Discord's default.
    fn default() -> Self {
        Self { expires_in: Some(Duration::from_secs(7 * 86_400)), max_uses: 0, requires_approval: false, role: None }
    }
}

/// What a message does when it arrives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageKind {
    Text,
    /// Replaces the text of an earlier message by the same sender.
    Edit { target: String },
    Reaction { target: String, emoji: String, add: bool },
    /// Removes a message: by its author, or by someone allowed to manage messages.
    Delete { target: String },
    /// A question with options to vote on; the question is the message's text.
    Poll { options: Vec<String>, multi: bool, ends_at: i64 },
    /// A note between the channel's members that is not a message: what is in it says what it is (see `StoredSystem`).
    System { body: Value },
    /// Someone's vote on a poll: the options they picked (replacing any earlier vote of theirs).
    Vote { target: String, choices: Vec<u32> },
}

/// Something to send into a channel.
pub enum Outgoing<'a> {
    Text { text: &'a str, name: &'a str, reply_to: Option<[u8; 16]> },
    Edit { target: [u8; 16], text: &'a str },
    Reaction { target: [u8; 16], emoji: &'a str, add: bool },
    Delete { target: [u8; 16] },
    /// A text message that is signed but not encrypted: the server can read it (RFC 0001 section 11.3).
    Plain { text: &'a str, name: &'a str, reply_to: Option<[u8; 16]> },
    /// A poll: a question and its options. `ends_at` is Unix microseconds, 0 for never.
    Poll { question: &'a str, name: &'a str, options: &'a [String], multi: bool, ends_at: i64 },
    /// A vote on a poll.
    Vote { target: [u8; 16], choices: &'a [u32] },
    /// A note between the channel's members (an event's place, a thread's name), encrypted like a message.
    System { body: &'a Value },
    /// A message carrying one encrypted file. The file must already be uploaded (see `upload_attachment`).
    File { files: &'a [AttachmentRef], caption: &'a str, name: &'a str },
}

/// A sealed report as the server holds it.
pub struct RawReport {
    pub id: [u8; 16],
    pub reporter: AccountRef,
    pub ciphertext: Vec<u8>,
    pub at: UtcMicros,
}

/// Someone in a voice or stage channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Participant {
    pub account: AccountRef,
    pub device: DeviceId,
    /// The number the relay shows on this person's packets.
    pub slot: u32,
    pub muted: bool,
    pub deafened: bool,
    /// May transmit (holds SPEAK; on a stage, has been given the floor).
    pub speaker: bool,
    /// A moderator muted or deafened them (the relay holds them to it).
    pub server_muted: bool,
    pub server_deafened: bool,
    /// Holds priority speaker: others are turned down while they talk.
    pub priority: bool,
    /// Broadcasting: the red LIVE mark.
    pub live: bool,
    /// Their camera is on.
    pub camera: bool,
    /// When the call began, in Unix microseconds by THIS computer's clock (0 when the server did not say): the server's start, moved by how far its clock was from
    /// this one's when the roster arrived. The same for everyone in the call, give or take the network's delay.
    pub call_started_local_micros: i64,
}

/// What the media relay needs, from the Guild Server.
#[derive(Clone, Debug)]
pub struct MediaGrant {
    pub relay_address: String,
    pub slot: u32,
    pub session_key: [u8; 32],
    pub ticket: Vec<u8>,
    pub session_until: UtcMicros,
}

/// One decrypted message, with the proof the server accepted it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// Hex of the message id (the target of edits, reactions, replies and deletes).
    pub id: String,
    pub kind: MessageKind,
    pub reply_to: Option<String>,
    /// Files attached to the message; the keys to open them are inside.
    pub files: Vec<AttachmentRef>,
    pub channel_seq: u64,
    pub sender: AccountRef,
    pub device: DeviceId,
    pub text: String,
    /// The name the sender put in the message. It is signed by their device, but it is their own claim.
    pub name: String,
    /// The server's signed acceptance; its signature and chain position have been checked.
    pub accepted_at: UtcMicros,
    /// False when this device never held the key (the message predates this device's membership).
    pub readable: bool,
    /// How the sender protected it.
    pub sealing: Sealing,
    /// The key this message was opened with (`msg_key[n]`, RFC 0001 section 10.5), kept so that the person who read it can
    /// disclose it to moderators by reporting it. It opens this one message and nothing else.
    pub msg_key: Option<[u8; 32]>,
    /// For a message sealed for chosen people only: the key of that inner seal.
    pub inner_key: Option<[u8; 32]>,
    /// The message names you: your own mention tag is in it, or `@everyone` from someone who may use it.
    pub mentions_you: bool,
    /// The accounts this message names in its header (hex), so a reply can tell whether it pinged the person it answers.
    pub mentions: Vec<String>,
    /// The thread this message was written in (hex id of the message the thread hangs from), if any.
    pub thread: Option<String>,
}

/// How a message was protected by whoever sent it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sealing {
    /// Encrypted under the channel's keys, readable by everyone in the channel.
    #[default]
    Channel,
    /// Encrypted so that only the people the sender chose can read it.
    Restricted,
    /// Not encrypted: signed by the sender's device, readable by the server.
    Plain,
}

impl Sealing {
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Channel => 0,
            Self::Restricted => 1,
            Self::Plain => 2,
        }
    }

    pub fn from_u8(n: u8) -> Self {
        match n {
            1 => Self::Restricted,
            2 => Self::Plain,
            _ => Self::Channel,
        }
    }
}

/// This device's MLS identity, built from its certificate in the account log.
/// How the log a server gave relates to the log this device saw before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogCheck {
    /// Same events, or the server has more after them: normal.
    Consistent,
    /// The server's log is a prefix of ours with `missing` events we saw cut off: it was rolled back.
    Behind { missing: usize },
    /// The server's log disagrees with ours at event `at`: it is showing a different history.
    Fork { at: u64 },
}

/// A post made through a webhook: unsigned and unencrypted, so it is shown as unverified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookPostView {
    pub seq: u64,
    pub webhook: WebhookId,
    pub text: String,
    pub at: UtcMicros,
}

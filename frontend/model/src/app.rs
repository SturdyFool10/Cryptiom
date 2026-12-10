//! The messages between the UI and the client controller, and the data the UI draws.
//!
//! The UI never talks to a server. It sends [`Command`]s and draws the latest [`Snapshot`]; a worker
//! thread owns the client and answers with [`Event`]s. Keeping this boundary plain data makes the whole
//! flow testable without a window.

use crate::search::{ChannelEntry, ConversationEntry, Directory, MessageHit, MessageIndex, PersonEntry, ServerEntry};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    CreateAccount { home_link: String, handle: String, password: String, realm_invite: Option<String>, application: Vec<String>, passphrase: String },
    /// Stop another computer of this account for good.
    RevokeDevice { device: String },
    /// Show a pairing code so another computer can be added to this account (this computer waits for it).
    AddComputer,
    /// Make this computer another device of an existing account: type the pairing code the other computer shows.
    RecoverAccount { home_link: String, handle: String, recovery_code: String, new_password: String, passphrase: String },
    JoinAccount { home_link: String, handle: String, password: String, pairing: String, passphrase: String, passkey: PasskeyChoice },
    /// Make a passkey and add it to the account: on a security key (or this computer's own passkey support), or on a
    /// phone by scanning a QR code.
    AddPasskey { phone: bool },
    /// The security key asked for its PIN.
    PasskeyPin { pin: String },
    /// Change the realm account password (needs the current one).
    ChangePassword { current: String, new: String },
    Unlock { passphrase: String },
    CreateGuild { server_link: String, name: String },
    /// Add a channel or category, last in the category `parent` (hex id) or at the top level.
    CreateChannel { guild: String, name: String, kind: LayoutKind, parent: Option<String> },
    /// Drag and drop in the channel list: `(channel, category, place)` for every item that moved (see [`layout::plan_move`]).
    MoveChannels { guild: String, moves: Vec<(String, Option<String>, u32)> },
    DeleteChannel { guild: String, channel: String },
    /// `expires_secs` 0 never expires; `max_uses` 0 is unlimited.
    CreateInvite { guild: String, expires_secs: u64, max_uses: u64, requires_approval: bool, role: String },
    /// Sends an application with one answer per question.
    Apply { link: String, answers: Vec<String> },
    SetQuestions { guild: String, questions: Vec<String> },
    AcceptApplication { guild: String, member: String },
    RejectApplication { guild: String, member: String },
    RevokeInvite { guild: String, invite: String },
    /// Show the safety number shared with a person; with `Some`, also record that you did or did not verify it.
    Safety { peer: String, verified: Option<bool> },
    CreateWebhook { guild: String, channel: String, name: String },
    RevokeWebhook { guild: String, webhook: String },
    /// What this client tells the servers it is in.
    SetStatus { status: Status },
    /// The person is typing in a channel (`typing`) or has stopped. Sent when they begin, every 25 seconds while they go on, and
    /// when they send, clear the box or leave; the server takes it as stopped 30 seconds after the last one.
    Typing { guild: String, channel: String, typing: bool },
    /// Which channel's typing to follow (the one on screen), or `None` for none (nothing open, or typing is turned off for it).
    WatchTyping { channel: Option<(String, String)> },
    /// Hide (or stop hiding) someone's messages from you. Nobody is told.
    Ignore { account: String, on: bool },
    /// Block (or unblock) someone: hidden like an ignore, their direct messages are refused (and they are told), and your own
    /// messages are sealed so they cannot read them.
    Block { account: String, on: bool },
    /// Change what you show others. `avatar_path` is a picture file to use (empty: keep the current one); `clear_avatar` removes it.
    SaveCard { display_name: String, status_text: String, about: String, accent: u32, avatar_path: String, clear_avatar: bool },
    /// Publish the current profile fields as this one guild's public persona.
    SaveGuildPersona { guild: String, display_name: String, status_text: String, about: String, accent: u32 },
    ClearGuildPersona { guild: String },
    Join { link: String },
    /// Send a message. `reply_ping` says whether, as a reply, it tells the author of the message it answers (it does not matter otherwise).
    Send { guild: String, channel: String, text: String, reply_to: Option<String>, reply_ping: bool, mode: SendMode },
    EditMessage { guild: String, channel: String, message: String, text: String },
    DeleteMessage { guild: String, channel: String, message: String },
    React { guild: String, channel: String, message: String, emoji: String, add: bool },
    /// Encrypt a file from disk and send it to a channel.
    /// The guilds on screen. Only these are looked at all the time; every other guild is heard from through pings, and looked at now and
    /// then. Sent whenever it changes.
    Watch { guilds: Vec<String> },
    /// The person has seen this channel: its unread pings are cleared.
    SeenChannel { guild: String, channel: String },
    /// How much a guild may ping this account.
    SetPingLevel { guild: String, level: NotifyLevel },
    /// What the device is to hide on its own: images with these features (by level) and, if `gore`, gore. See `censor`.
    SetCensor { level: crate::censor::Level, gore: bool },
    /// Send these files in one message, each marked as a spoiler or not (`true`), with a caption that may be empty.
    /// `files` are `(path on disk, the name to send it under, spoiler)`; `pasted` are pictures that only exist in memory (from the clipboard): `(name, bytes, spoiler)`. They are
    /// never written to disk.
    SendFiles { guild: String, channel: String, files: Vec<(String, String, bool)>, pasted: Vec<(String, Vec<u8>, bool)>, caption: String },
    /// Download and decrypt a file so the UI can show it (images).
    FetchFile { guild: String, file_id: String },
    /// Download a file into the Downloads folder.
    SaveFile { guild: String, file_id: String, name: String },
    JoinCall { guild: String, channel: String },
    LeaveCall,
    /// Replaces what a channel or category allows and denies each party.
    SetChannelPermissions { guild: String, channel: String, overwrites: Vec<OverwriteSnap> },
    /// Makes a channel's permissions the same as its category's.
    SyncChannelPermissions { guild: String, channel: String },
    SetCallState { muted: bool, deafened: bool, live: bool, priority: bool },
    /// Where sound goes and how loud each person in a call is (see `audio`). Sent at start and whenever it changes; a call in progress follows it.
    SetAudio { audio: crate::audio::Audio },
    /// Sets the bitrate of a voice channel (kilobits per second; 0 for the default) and whether lossless voice (FLAC for Musicians) is allowed in it. Needs
    /// permission to manage the channel.
    SetVoiceBitrate { guild: String, channel: String, kbps: u32, lossless: bool },
    Kick { guild: String, member: String },
    Ban { guild: String, member: String },
    Unban { guild: String, member: String },
    /// Makes a role (`role` is `None`) or changes one.
    SaveRole { guild: String, role: Option<String>, name: String, color: u32, permissions: u64, default: bool },
    /// Takes sending, reacting and speaking away from a member for this many seconds.
    Timeout { guild: String, member: String, secs: u64 },
    EndTimeout { guild: String, member: String },
    SetNickname { guild: String, member: String, nickname: String },
    /// Changes the server's name, description, tags and default notification level (`None` is only @mentions).
    /// Something the identity server's team does (see [`TeamCommand`]).
    Team(TeamCommand),
    /// Back to the sign-in screen (the auto-lock). Nothing is deleted; the passphrase is asked for again.
    Lock,
    /// Sets (or with `None` removes) the duress password. `passphrase` is this account's own, asked again so a passer-by cannot set it.
    SetDuress { passphrase: String, duress: Option<String> },
    SaveServerProfile { guild: String, name: String, description: String, traits: Vec<String>, default_notify: Option<NotifyLevel> },
    /// Adds a custom emoji (`sound` false) or soundboard sound from a file on this computer.
    AddExpression { guild: String, sound: bool, name: String, path: String },
    RenameExpression { guild: String, id: String, name: String },
    DeleteExpression { guild: String, id: String },
    /// Fetches an emoji's picture (answered with `FileReady` under `expr.<hash>`).
    FetchExpression { guild: String, hash: String },
    /// Plays a sound into the call you are in; `None` stops the one playing.
    PlaySound { guild: String, hash: Option<String> },
    /// Starts a thread with a name: public (hanging from `root`) or private (only `members` and you can read it).
    CreateThread { guild: String, channel: String, name: String, private: bool, members: Vec<String>, root: Option<String> },
    /// Changes a thread: its name, whether it is put away, or a private thread's members.
    UpdateThread { guild: String, channel: String, thread: String, name: Option<String>, archived: Option<bool>, members: Option<Vec<String>> },
    /// A moderator's action on someone in a call: `what` is "mute", "unmute", "deafen", "undeafen" or "move" (to `to`).
    VoiceModerate { guild: String, channel: String, member: String, what: String, to: Option<String> },
    /// Fetches what a web page says about itself, from this computer. Answered with `Event::Preview`.
    Preview { url: String },
    /// Fetches a picture a message names in its Markdown (`![alt](address)`), from this computer, when the settings allow it. Answered with `Event::WebImage`.
    WebImage { url: String },
    /// Fetches a video file a page names, from this computer, to play it. Answered with `Event::WebVideo`.
    WebVideo { url: String },
    /// Gets a song from a music site (a whole song, or its short preview), to play it in the music player. Answered with `Event::WebAudio`.
    WebAudio { url: String },
    /// Plans an event (`id` is `None`) or changes one; times are Unix microseconds.
    SaveEvent { guild: String, id: Option<String>, title: String, description: String, starts_at: i64, ends_at: i64, place: String, channel: Option<String> },
    DeleteEvent { guild: String, id: String },
    EventInterest { guild: String, id: String, interested: bool },
    /// Asks a channel a question (2 to 10 options). `ends_secs` 0 never closes it.
    SendPoll { guild: String, channel: String, question: String, options: Vec<String>, multi: bool, ends_secs: u64 },
    /// Votes on a poll; no choices takes the vote back.
    Vote { guild: String, channel: String, poll: String, choices: Vec<u32> },
    /// Writes in the thread that hangs from `root`.
    SendInThread { guild: String, channel: String, root: String, text: String },
    DeleteRole { guild: String, role: String },
    SetRole { guild: String, member: String, role: String, assign: bool },
    StartDm { handle: String },
    /// A conversation with someone from a member list (any realm), by account id.
    StartDmWith { account: String },
    SendDm { peer: String, text: String },
    AcceptDm { peer: String },
    DeclineDm { peer: String },
    Quit,
    /// Report a message to the server's moderators, showing them that message (and only that one).
    ReportMessage { guild: String, channel: String, message: String, reason: String, note: String },
    /// Remove a report that has been dealt with.
    DismissReport { guild: String, report: String },
    /// Look for new reports now.
    RefreshReports,
    /// Leave this account (it is locked again) and unlock another one kept on this computer, by id.
    SwitchAccount { id: String },
    /// Leave this account and set up another one on this computer.
    AddAccount,
    /// Delete an account's profile from this computer (its keys and stored messages here). The account stays on its server.
    RemoveAccount { id: String },
}

/// Who may read a message you are about to send.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SendMode {
    /// Everyone in the channel: the normal way.
    #[default]
    Everyone,
    /// Only these people (hex account ids) and everyone holding any of these roles (hex role ids), and you.
    Only { accounts: Vec<String>, roles: Vec<String> },
    /// Not encrypted: signed by you, but the server can read it.
    Unencrypted,
}

/// One account kept on this computer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountEntry {
    pub id: String,
    /// Its username, or a placeholder for one that is still being set up.
    pub label: String,
    /// Whether `label` is the account's real username (it is learned the first time the account is unlocked).
    pub named: bool,
    /// Unlocked in this window right now (so it keeps receiving messages while another account is shown).
    pub signed_in: bool,
    /// Something arrived for it while another account was shown.
    pub news: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The accounts on this computer and which one is open (or about to be).
    Accounts { list: Vec<AccountEntry>, current: String },
    /// Another already-unlocked account is about to be shown: forget what the window held, a `Ready` follows.
    Reset,
    /// First thing the controller says: is there a profile to unlock, or must one be created?
    Start { profile_exists: bool },
    /// A long operation (key derivation, network) is running.
    Busy(String),
    /// The server asks these questions before it considers a new account: show them on the sign-up screen.
    ApplicationQuestions(Vec<String>),
    /// Something failed, in words for the person.
    Error(String),
    /// Shown once after creating an account; the person must write these down.
    RecoveryCodes(Vec<String>),
    /// This account was the first on its identity server, so it owns it.
    OwnerWelcome,
    /// Whether a duress password is set on this computer.
    DuressSet(bool),
    /// The duress password was typed: every account on this computer is gone and the app is a fresh install. Forget everything.
    Wiped,
    /// Signed in. Replaces the snapshot.
    Ready(Snapshot),
    /// Something changed (new messages, a new channel, a joined guild).
    Snapshot(Snapshot),
    /// A conversation was opened (by username lookup); the UI should show it.
    OpenDm { peer: String },
    /// A fetched file's decrypted bytes.
    FileReady { file_id: String, bytes: Vec<u8> },
    /// The call this device is in (or none). Sent often while in a call so speaking indicators stay live.
    Call(Option<CallSnap>),
    /// What this device made of a picture it fetched (see `censor::Verdict`). Sent before the picture's bytes are shown.
    FileScan { file_id: String, verdict: crate::censor::Verdict },
    /// A short message for the person that is not an error.
    Notice(String),
    /// What the web page at `url` says about itself, or `None` when it could not be read (see `Command::Preview`).
    Preview { url: String, page: Option<PreviewSnap> },
    /// The answer to `Command::WebImage`: the id the picture is known by (a `FileReady` with that id came first), or `None` if it could not be had.
    WebImage { url: String, id: Option<String> },
    /// The answer to `Command::WebVideo`: the id the video is known by (a `FileReady` with that id came first), or `None` if it could not be had.
    WebVideo { url: String, id: Option<String> },
    /// The answer to `Command::WebAudio`: the id the song is known by (`webm.` for a preview, whose bytes came first in a `FileReady`; `webs.` for a song read as it plays), the
    /// other songs of its album or playlist as (address, title) when it is one (empty otherwise), or no id if it could not be had.
    WebAudio { url: String, id: Option<String>, queue: Vec<(String, String)> },
    /// The invite needs an application: the server's name and what it asks.
    Apply { link: String, guild_name: String, description: String, traits: Vec<String>, questions: Vec<String> },
    /// Who is typing in the followed channel (names, not counting you). Sent when it changes.
    Typing { guild: String, channel: String, names: Vec<String> },
    /// Progress of adding another computer to this account.
    Pairing(PairingUpdate),
    /// Progress of a passkey ceremony, to show while the person touches a key or scans a code.
    Passkey(PasskeyUpdate),
    /// The safety number shared with a person, and where it stands.
    Safety { peer: String, number: String, state: SafetyState },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// What this account may do on its identity server, and who else is on the team. None for an ordinary account.
    pub team: Option<TeamSnap>,
    /// Hex account ids you ignore and block.
    pub ignored: Vec<String>,
    pub blocked: Vec<String>,
    /// The same people with the names to show for them.
    pub ignored_people: Vec<PersonSnap>,
    pub blocked_people: Vec<PersonSnap>,
    /// Reports addressed to you (as someone who handles reports), newest first.
    pub reports: Vec<ReportSnap>,
    /// Reports you have sent, newest first.
    pub sent_reports: Vec<SentReportSnap>,
    /// What you show others.
    pub my_card: CardSnap,
    pub handle: String,
    pub status: Status,
    pub guilds: Vec<GuildSnap>,
    /// Recent pings, newest first (the inbox).
    pub inbox: Vec<PingSnap>,
    pub dms: Vec<DmSnap>,
    /// The computers this account is signed in on.
    pub devices: Vec<DeviceSnap>,
}

/// Rights on an identity server (the same bits the server uses).
pub mod team_rights {
    pub const APPROVE: u64 = 1 << 0;
    pub const ACCOUNTS: u64 = 1 << 1;
    pub const CODES: u64 = 1 << 2;
    pub const TEAM: u64 = 1 << 3;
    pub const ADMIN: u64 = 1 << 4;
    pub const ALL: u64 = (1 << 5) - 1;
    /// (bit, name) in the order they are listed.
    pub const LIST: [(u64, &str); 4] = [(APPROVE, "Approve registrations"), (ACCOUNTS, "Suspend and delete accounts"), (CODES, "Make registration codes"), (TEAM, "Manage the team and its roles")];
}

/// The team that runs the identity server this account is on, as far as this account may see it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TeamSnap {
    pub owner: bool,
    pub rights: u64,
    pub roles: Vec<TeamRoleSnap>,
    pub members: Vec<TeamMemberSnap>,
    /// Registrations waiting for approval.
    pub pending: Vec<WaitingSnap>,
    /// How people may register now; only for those who make codes.
    pub registration: Option<RegistrationSnap>,
    /// Whether passkeys are on for this server, and for what; only for those who run the team.
    pub passkeys: Option<PasskeyPolicySnap>,
    /// The registration code made last (shown once).
    pub code: Option<String>,
}

/// Whether an identity server lets people use passkeys, and for which domain. `suggested_*` is what to offer when they are turned on: the domain of the
/// server's own address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PasskeyPolicySnap {
    pub enabled: bool,
    pub rp_id: String,
    pub origins: Vec<String>,
    pub suggested_id: String,
    pub suggested_origin: String,
}

/// A registration waiting for approval, with what the person answered on the application form.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WaitingSnap {
    pub account: String,
    pub name: String,
    pub answers: Vec<String>,
}

/// How an identity server lets people register: `invite-only`, `public` (no code, no approval) or `approval`, and the application form's
/// questions (none means no form).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegistrationSnap {
    pub mode: String,
    pub questions: Vec<String>,
}

impl TeamSnap {
    pub fn can(&self, right: u64) -> bool {
        self.owner || self.rights & (right | team_rights::ADMIN) != 0
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TeamRoleSnap {
    pub id: String,
    pub name: String,
    pub rights: u64,
    pub rank: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TeamMemberSnap {
    pub account: String,
    pub name: String,
    pub roles: Vec<String>,
}

/// What a person with a role on the identity server can ask for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TeamCommand {
    /// Look again (the page was opened).
    Refresh,
    /// A registration code good for this many days and uses (0 for either: no end date, no limit on people).
    MakeCode { days: u32, uses: u32 },
    /// Change how people may register, and the application form (no questions: no form).
    SetRegistration { mode: String, questions: Vec<String> },
    /// Turns passkeys on or off for the server, or changes their relying-party id and accepted origins.
    SetPasskeys { enabled: bool, rp_id: String, origins: Vec<String> },
    /// `suspend`, `unsuspend`, `delete`, `approve` or `reject`, on a username or account id.
    Act { who: String, action: String },
    SaveRole { id: Option<String>, name: String, rights: u64, rank: u32 },
    RemoveRole { id: String },
    Assign { who: String, role: String, on: bool },
}

/// Someone, by account id and the name to show.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersonSnap {
    pub account: String,
    pub name: String,
}

/// One reported message, as the moderator's own checks found it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportItemSnap {
    /// Hex message id, the same id the message has in its channel.
    pub message: String,
    pub channel_name: String,
    pub sender: String,
    pub sender_name: String,
    /// Unix microseconds, when the server accepted it.
    pub at: i64,
    pub text: Option<String>,
    /// True when the original sender's signature was verified through the chain of trust.
    pub verified: bool,
    /// Every check: its name, whether it passed, and why not.
    pub checks: Vec<(String, bool, Option<String>)>,
    pub statement: Option<String>,
}

/// A report addressed to you, with everything in it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportSnap {
    pub id: String,
    pub guild: String,
    pub guild_name: String,
    pub reporter: String,
    pub reporter_name: String,
    pub reporter_verified: bool,
    /// Unix microseconds.
    pub at: i64,
    pub reason: String,
    pub note: Option<String>,
    pub reported: Vec<ReportItemSnap>,
    pub context: Vec<ReportItemSnap>,
    pub openable: bool,
}

/// A report you sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SentReportSnap {
    pub guild_name: String,
    pub channel_name: String,
    /// Unix microseconds.
    pub at: i64,
    pub reason: String,
    pub note: String,
    pub message: String,
    pub sender_name: String,
    pub preview: String,
}

/// A message made visible by a report, and how far it can be trusted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DisclosureSnap {
    /// Green: the original sender's signature was verified. Otherwise red.
    pub verified: bool,
    /// Why it is not verified.
    pub detail: String,
    pub reporter: String,
}

/// One computer of this account.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceSnap {
    pub id: String,
    pub this_computer: bool,
    /// Unix seconds.
    pub added_at: i64,
    pub revoked: bool,
}

impl DeviceSnap {
    /// "This computer", or "Another computer, added 3 days ago", with "(revoked)" when it has been stopped.
    pub fn describe(&self, now: i64) -> String {
        if self.this_computer {
            return "This computer".into();
        }
        let age = duration_words((now - self.added_at).max(0));
        format!("Another computer, added {age} ago{}", if self.revoked { " (revoked)" } else { "" })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemberSnap {
    pub card: Option<CardSnap>,
    pub account: String,
    pub name: String,
    pub is_owner: bool,
    pub is_me: bool,
    pub roles: Vec<String>,
    /// What this guild calls them, if they have a nickname (`name` is then that).
    pub nickname: Option<String>,
    /// What their highest colored role gives their name (`0xRRGGBB`), or 0 for none.
    pub color: u32,
    /// When a timeout on them ends (microseconds since 1970), if one is running.
    pub timed_out_until: Option<i64>,
    pub can_moderate: bool,
    /// `None` is offline.
    pub status: Option<Status>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoleSnap {
    pub id: String,
    pub name: String,
    pub permissions: u64,
    pub is_everyone: bool,
    pub color: u32,
    /// Given to everyone who is admitted.
    pub default: bool,
}

/// What a web page says about itself, for the preview under a message that links to it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PreviewSnap {
    pub title: String,
    pub description: String,
    pub site: String,
    /// The id the page's picture is known by (`preview.<hash>`), when one was fetched. It is handled like any picture sent in a message:
    /// looked at on this computer, and hidden by the same settings.
    pub image: Option<String>,
    /// The page's own color (`theme-color`), `0xRRGGBB`: the bar down the card's side, as in Discord.
    pub color: Option<u32>,
    /// The page asked for a large picture (`twitter:card` is `summary_large_image`); otherwise the picture is a small one beside the text.
    pub large_image: bool,
    /// What the page says its picture shows (`og:image:alt`).
    pub image_alt: String,
    /// What the page's oEmbed says it is: `video`, `photo`, `rich` or `link`; empty when it has none.
    pub kind: String,
    /// Who made it (oEmbed's `author_name`): the channel of a video.
    pub author: String,
    /// How long a video runs, in seconds (`og:video:duration`, or the page's `duration`); 0 when not said.
    pub duration_secs: u32,
    /// The video file itself, when the page names one this app can play (`og:video` of a video type), as a full address.
    pub video_url: Option<String>,
}

/// A custom emoji or soundboard sound.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpressionSnap {
    pub id: String,
    pub sound: bool,
    pub name: String,
    pub media_type: String,
    pub size: u64,
    /// Hex SHA-256 of the file; a picture is kept under `expr.<hash>`.
    pub hash: String,
    pub creator: String,
    pub can_edit: bool,
}

/// A planned event.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventSnap {
    pub id: String,
    pub title: String,
    pub description: String,
    pub starts_at: i64,
    pub ends_at: i64,
    /// Where it is, if this device has been told (it is sent to the event's channel, encrypted).
    pub place: Option<String>,
    pub creator: String,
    pub interested: usize,
    pub i_am_interested: bool,
    pub can_edit: bool,
}

/// Someone who applied to join and waits to be let in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApplicationSnap {
    pub account: String,
    pub name: String,
    pub answers: Vec<String>,
}

/// Permission bits (the same values the guild state uses).
pub mod perm {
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
}

/// A profile card as shown: what a person chose to show about themselves.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CardSnap {
    pub display_name: String,
    pub status_text: String,
    pub about: String,
    /// 0xRRGGBB, or 0 to pick a color from the account.
    pub accent: u32,
    /// Hex hash of the avatar picture; its bytes arrive as `FileReady` with the id `avatar.<hash>`.
    pub avatar: Option<String>,
}

/// The text of the recovery-codes file: one code per line, nothing else, so it pastes cleanly into a password manager.
pub fn recovery_file_text(codes: &[String]) -> String {
    let mut out = codes.join("\n");
    out.push('\n');
    out
}

/// A color for someone with no chosen accent: the same one every time for the same account.
pub fn accent_for(account: &str, chosen: u32) -> u32 {
    if chosen != 0 {
        return chosen;
    }
    const PALETTE: [u32; 8] = [0x5865F2, 0x3BA55D, 0xED4245, 0xFAA61A, 0xEB459E, 0x00B0F4, 0x9B59B6, 0x1ABC9C];
    let sum = account.bytes().fold(0usize, |a, b| a.wrapping_mul(31).wrapping_add(usize::from(b)));
    PALETTE.get(sum % PALETTE.len()).copied().unwrap_or(0x5865F2)
}

/// What an entry of the channel list is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LayoutKind {
    #[default]
    Text,
    Voice,
    Category,
}

/// One entry of the channel list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LayoutSnap {
    pub id: String,
    pub name: String,
    pub kind: LayoutKind,
    /// The category it sits in.
    pub parent: Option<String>,
    pub position: u32,
    /// You may manage channels here (for a category: inside it).
    pub can_manage: bool,
    /// For a voice channel: the bitrate everyone in its call sends at, in kilobits per second; 0 is the default (see `audio::VoiceFormat`).
    pub bitrate_kbps: u32,
    /// For a voice channel: lossless voice (FLAC for Musicians) is allowed.
    pub lossless: bool,
    /// What this channel (or category) allows and denies, per everyone, role and person: its own permissions.
    pub overwrites: Vec<OverwriteSnap>,
}

/// Whom a channel's permission applies to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OverwriteWho {
    Everyone,
    /// A role, by hex id.
    Role(String),
    /// A person, by account (hex).
    Member(String),
}

/// What one channel allows and denies one party (`perm::` bits). A bit in neither is left to what the server's roles say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverwriteSnap {
    pub who: OverwriteWho,
    pub allow: u64,
    pub deny: u64,
}

/// Whether two sets of overwrites say the same thing, in whatever order they are kept.
pub fn same_overwrites(a: &[OverwriteSnap], b: &[OverwriteSnap]) -> bool {
    let key = |o: &&OverwriteSnap| format!("{:?}", o.who);
    let (mut a, mut b): (Vec<&OverwriteSnap>, Vec<&OverwriteSnap>) = (a.iter().filter(|o| o.allow != 0 || o.deny != 0).collect(), b.iter().filter(|o| o.allow != 0 || o.deny != 0).collect());
    a.sort_by_key(key);
    b.sort_by_key(key);
    a == b
}

impl GuildSnap {
    /// You may make channels and categories at the top level.
    pub fn can_make_channels(&self) -> bool {
        self.can(perm::MANAGE_CHANNELS)
    }

    pub fn can(&self, bit: u64) -> bool {
        self.my_permissions & (bit | perm::ADMINISTRATOR) != 0
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParticipantSnap {
    pub account: String,
    pub name: String,
    pub muted: bool,
    pub deafened: bool,
    /// A moderator muted or deafened them.
    pub server_muted: bool,
    pub server_deafened: bool,
    pub priority: bool,
    /// Broadcasting: the red LIVE mark.
    pub live: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallSnap {
    pub guild: String,
    pub channel: String,
    pub muted: bool,
    pub deafened: bool,
    pub error: Option<String>,
    /// Hex accounts heard speaking just now.
    pub speaking: Vec<String>,
    /// The MLS epoch the call's media keys come from.
    pub epoch: u64,
    /// How the connections of the call are doing.
    pub quality: CallQuality,
    /// When the call began, in Unix microseconds by this computer's clock (0 if not known). The server keeps the start; the length is this computer's to work out.
    pub started_micros: i64,
}

pub use cryptiom_constants::frontend::model::app::LOSS_WARNING_PERMILLE;

/// How the call is doing, as far as this computer can tell: what the voice server reports about itself and about what reaches it, what reaches this computer,
/// and whether this computer keeps up with the work.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallQuality {
    /// The voice server is too busy to pass everything on in time.
    pub relay_overloaded: bool,
    /// This computer is too slow to decode and play the call on time.
    pub computer_behind: bool,
    /// What share of what the voice server sends to this computer does not arrive, in thousandths.
    pub down_loss: u16,
    /// By hex account (this device's own under its own account): what share of what each person sends does not reach the voice server, in thousandths. Only those losing any.
    pub up_loss: Vec<(String, u16)>,
    /// The bitrate of the call, in kilobits per second (0 for lossless).
    pub bitrate_kbps: u32,
    /// The format this computer is sending in just now (after the channel's rules: lossless falls back to Opus where the channel does not allow it).
    pub format: crate::audio::VoiceFormat,
    /// In how many channels the microphone is sent (1 mono, 2 stereo); 0 before the first frame.
    pub send_channels: u8,
    /// What share of what this computer sends does not reach the voice server, in thousandths.
    pub my_up_loss: u16,
    /// How different the two channels this computer sends are, in thousandths (0: the same on both sides, a mono sound; 1000: nothing in common); `None` for one channel.
    pub send_width: Option<u16>,
    /// How many of the people who have sounded in the last few seconds arrive in stereo (their two sides differ), and how many arrive the same on both sides.
    pub heard_stereo: u8,
    pub heard_mono: u8,
}

impl CallQuality {
    /// Why there is a warning next to `account` in the call, one line each (none when all is well). `is_me` is whether they are this person.
    pub fn reasons(&self, account: &str, is_me: bool) -> Vec<String> {
        let mut out = Vec::new();
        let rate = if self.bitrate_kbps == 0 { String::new() } else { format!(" at {} kbit/s", self.bitrate_kbps) };
        if self.relay_overloaded {
            out.push("The voice server cannot keep up, so the call may stutter or drop out for everyone.".to_owned());
        }
        if self.computer_behind {
            out.push("Your computer cannot keep up with the call: it is too slow to decode and play the sound on time. A lower bitrate or closing other programs may help.".to_owned());
        }
        if self.down_loss >= LOSS_WARNING_PERMILLE {
            out.push(format!("Your connection is losing {}% of what the call sends you: not enough download bandwidth for the call{rate}, or a poor connection.", self.down_loss / 10));
        }
        if let Some((_, loss)) = self.up_loss.iter().find(|(a, loss)| a == account && *loss >= LOSS_WARNING_PERMILLE) {
            out.push(if is_me {
                format!("Your connection is losing {}% of what you send: not enough upload bandwidth for the call{rate}, or a poor connection. Others hear you break up.", loss / 10)
            } else {
                format!("Their connection is losing {}% of what they send: not enough upload bandwidth for the call{rate}, or a poor connection. They break up when you hear them.", loss / 10)
            });
        }
        out
    }
}

/// How an account's passkey is reached, when signing in on a new computer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PasskeyChoice {
    /// The account has no passkey.
    #[default]
    None,
    /// A security key.
    Key,
    /// A phone, by QR code.
    Phone,
}

/// Adding another computer to this account, as the existing computer sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingUpdate {
    /// Type this on the other computer.
    Code(String),
    Done(String),
    Failed(String),
}

/// What a passkey ceremony needs the person to see or do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasskeyUpdate {
    /// Words for the person (touch the key, approve on the phone...).
    Message(String),
    /// Show this text as a QR code for a phone to scan.
    Qr { url: String },
    /// Take the QR code away (the phone was found).
    HideQr,
    /// The key wants its PIN: answer with `Command::PasskeyPin`.
    NeedPin,
    /// Finished; the text says what happened.
    Done(String),
    /// Did not work; the text says why and what to try.
    Failed(String),
}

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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuildSnap {
    pub id: String,
    pub name: String,
    pub members: Vec<MemberSnap>,
    pub roles: Vec<RoleSnap>,
    pub banned: Vec<MemberSnap>,
    /// Your own permission bits here (see [`perm`]).
    pub my_permissions: u64,
    /// Accounts that moved to another identity server, as (old account, current account), so old mentions still find them.
    pub moved: Vec<(String, String)>,
    pub invites: Vec<InviteSnap>,
    pub webhooks: Vec<WebhookSnap>,
    /// What an applicant is asked, and who has applied and waits.
    pub questions: Vec<String>,
    pub applications: Vec<ApplicationSnap>,
    pub events: Vec<EventSnap>,
    /// Custom emoji and sounds: as many as the server has.
    pub expressions: Vec<ExpressionSnap>,
    /// What the server says about itself: a description, up to five tags, and the notification level members start with.
    pub description: String,
    pub traits: Vec<String>,
    pub default_notify: Option<NotifyLevel>,
    /// A standing problem with the server's copy of this community's history (a restore that lost changes, or a
    /// history that disagrees with what you saw).
    pub warning: Option<String>,
    pub channels: Vec<ChannelSnap>,
    /// Pings in this guild you have not seen, in all its channels.
    pub pings: u32,
    /// How much this guild may ping you.
    pub notify: NotifyLevel,
    /// The channel list as the guild's signed state has it: categories and channels, in order.
    pub layout: Vec<LayoutSnap>,
}

/// One incoming webhook.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebhookSnap {
    pub id: String,
    pub name: String,
    /// Hex channel id it posts into.
    pub channel: String,
    pub created_by: String,
    /// The secret URL; only on the device that made it.
    pub url: Option<String>,
    pub can_revoke: bool,
}

/// One working invite link.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InviteSnap {
    pub id: String,
    pub created_by: String,
    /// Only for links this device made.
    pub link: Option<String>,
    /// Unix seconds; `None` never expires.
    pub expires_at: Option<i64>,
    /// 0 is unlimited.
    pub max_uses: u64,
    pub uses: u64,
    pub can_revoke: bool,
}

impl InviteSnap {
    /// "Expires in 2 days, used 3 of 25 times" and the like.
    pub fn describe(&self, now: i64) -> String {
        let left = match self.expires_at {
            None => "Never expires".to_owned(),
            Some(t) => format!("Expires in {}", duration_words((t - now).max(0))),
        };
        let uses = if self.max_uses == 0 { format!("used {} times", self.uses) } else { format!("used {} of {}", self.uses, self.max_uses) };
        format!("{left}, {uses}")
    }
}

pub fn duration_words(secs: i64) -> String {
    let (n, unit) = match secs {
        s if s < 90 => return "under a minute".into(),
        s if s < 3600 * 2 => (s / 60, "minute"),
        s if s < 86_400 * 2 => (s / 3600, "hour"),
        s => (s / 86_400, "day"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

pub use cryptiom_constants::frontend::model::app::EXPIRY_CHOICES;
pub use cryptiom_constants::frontend::model::app::USE_CHOICES;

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
pub struct ChannelSnap {
    pub id: String,
    pub name: String,
    pub voice: bool,
    /// Who is in a voice channel's call.
    pub participants: Vec<ParticipantSnap>,
    pub messages: Vec<MessageSnap>,
    /// Everything written in this channel's threads (each message says which thread).
    pub thread_messages: Vec<MessageSnap>,
    /// The threads you can see in this channel.
    pub threads: Vec<ThreadSnap>,
    /// Who holds this channel's keys; `None` until checked.
    pub keyed: Option<KeyedSnap>,
    /// Pings in this channel you have not seen.
    pub pings: u32,
}

/// Who can read a channel, from its own key group (see the client's `KeyedView`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyedSnap {
    /// People holding the keys, with their device counts.
    pub keyed: Vec<(String, usize)>,
    /// Members who should hold them and do not yet.
    pub waiting: Vec<String>,
    /// People holding the keys who should not, with their device counts.
    pub unexpected: Vec<(String, usize)>,
    pub unverified_devices: usize,
}

impl KeyedSnap {
    /// True when something is wrong: a person or device holds keys that should not.
    pub fn alarming(&self) -> bool {
        !self.unexpected.is_empty() || self.unverified_devices > 0
    }

    /// The one line shown above a channel.
    pub fn summary(&self) -> String {
        let devices = self.keyed.iter().chain(&self.unexpected).map(|(_, n)| n).sum::<usize>() + self.unverified_devices;
        let people = self.keyed.len() + self.unexpected.len();
        let plural = |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
        if self.alarming() {
            let mut why = vec![];
            if !self.unexpected.is_empty() {
                why.push(format!("{} should not be able to read this channel", self.unexpected.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(", ")));
            }
            if self.unverified_devices > 0 {
                why.push(format!("{} could not be matched to any person", plural(self.unverified_devices, "device", "devices")));
            }
            return format!("WARNING: {} hold the keys on {}, and {}. Someone may be listening in.", plural(people, "person", "people"), plural(devices, "device", "devices"), why.join(" and "));
        }
        let mut line = format!("End-to-end encrypted for {} on {}", plural(people, "person", "people"), plural(devices, "device", "devices"));
        if !self.waiting.is_empty() {
            line.push_str(&format!("; {} not keyed in yet", self.waiting.join(", ")));
        }
        line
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

pub use cryptiom_constants::frontend::model::app::PREVIEW_ASK_BYTES;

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
    /// The sender's avatar id (hex hash of the picture), when their card has one.
    pub avatar: Option<String>,
    pub seq: u64,
    /// Hex message id (empty for direct messages).
    pub id: String,
    pub edited: bool,
    pub deleted: bool,
    /// Who and what this replies to, when it does.
    pub reply: Option<(String, String)>,
    /// Hex id of the message that this one replies to (empty when it is not a reply).
    pub reply_to: String,
    /// Hex account id of the author of the message this one replies to (empty when unknown), and whether the reply pinged them.
    pub reply_author: String,
    pub reply_pinged: bool,
    pub reactions: Vec<ReactionSnap>,
    pub files: Vec<FileSnap>,
    /// Hex account id of the sender.
    pub sender: String,
    pub name: String,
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
    pub disclosure: Option<DisclosureSnap>,
    /// The message names you (by your tag, or `@everyone` / `@online`), so it is shown highlighted.
    pub mentions_me: bool,
    /// The thread this was written in (hex id of the message it hangs from); empty for the channel itself.
    pub thread: String,
    /// How many messages hang in the thread that starts from this one.
    pub thread_replies: usize,
    /// Set when this message is a poll.
    pub poll: Option<PollSnap>,
    /// Whether the sender may have their links previewed (the right to embed links).
    pub may_embed: bool,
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

pub use cryptiom_constants::frontend::model::app::VOICE_KBPS;

impl Snapshot {
    pub fn dm(&self, peer: &str) -> Option<&DmSnap> {
        self.dms.iter().find(|d| d.peer == peer)
    }

    pub fn guild(&self, id: &str) -> Option<&GuildSnap> {
        self.guilds.iter().find(|g| g.id == id)
    }

    /// What the one-stop search knows: guilds, their channels, and people seen in messages.
    pub fn directory(&self) -> Directory {
        let mut people: Vec<PersonEntry> = Vec::new();
        let mut servers = Vec::new();
        let mut channels = Vec::new();
        for g in &self.guilds {
            let mut members = Vec::new();
            for c in &g.channels {
                channels.push(ChannelEntry { id: c.id.clone(), server_id: g.id.clone(), name: c.name.clone() });
                for m in &c.messages {
                    if !members.contains(&m.sender) {
                        members.push(m.sender.clone());
                    }
                    if !people.iter().any(|p| p.id == m.sender) {
                        people.push(PersonEntry { id: m.sender.clone(), name: if m.name.is_empty() { short(&m.sender) } else { m.name.clone() } });
                    }
                }
            }
            servers.push(ServerEntry { id: g.id.clone(), name: g.name.clone(), members });
        }
        let conversations = self.dms.iter().filter(|d| d.accepted).map(|d| ConversationEntry { id: d.peer.clone(), title: if d.name.is_empty() { short(&d.peer) } else { d.name.clone() }, with: vec![d.peer.clone()] }).collect();
        for d in &self.dms {
            if !people.iter().any(|p| p.id == d.peer) {
                people.push(PersonEntry { id: d.peer.clone(), name: if d.name.is_empty() { short(&d.peer) } else { d.name.clone() } });
            }
        }
        Directory { servers, channels, people, conversations }
    }
}

/// Lower-cases one character at a time, so positions in the result are positions in the original.
fn fold(text: &str) -> Vec<char> {
    text.chars().map(|c| c.to_lowercase().next().unwrap_or(c)).collect()
}

/// A line of `text` around where `words` first appear, with `...` where it was cut.
fn snippet(text: &str, words: &[Vec<char>]) -> String {
    let chars: Vec<char> = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let lower = fold(text);
    let at = words.iter().filter_map(|w| lower.windows(w.len().max(1)).position(|win| win == w.as_slice()).map(|p| (p, w.len()))).min();
    let (start, end) = match at {
        Some((p, n)) => (p.saturating_sub(30), (p + n + 70).min(chars.len())),
        None => (0, chars.len().min(100)),
    };
    format!("{}{}{}", if start > 0 { "…" } else { "" }, chars.get(start..end).unwrap_or_default().iter().collect::<String>().trim(), if end < chars.len() { "…" } else { "" })
}

/// The messages this window already holds, searched as they are: nothing is sent anywhere to look for them.
impl MessageIndex for Snapshot {
    fn search(&self, text: &str, limit: usize) -> Vec<MessageHit> {
        let words: Vec<Vec<char>> = text.split_whitespace().map(fold).collect();
        if words.is_empty() {
            return Vec::new();
        }
        let matches = |m: &MessageSnap| {
            if m.deleted || !m.readable || m.text.is_empty() {
                return false;
            }
            let hay = fold(&m.text);
            words.iter().all(|w| hay.windows(w.len().max(1)).any(|win| win == w.as_slice()))
        };
        let author = |m: &MessageSnap| if m.mine { "You".to_owned() } else { m.name.clone() };
        let mut found: Vec<MessageHit> = Vec::new();
        for g in &self.guilds {
            for ch in g.channels.iter().filter(|c| !c.voice) {
                for m in ch.messages.iter().filter(|m| !m.id.is_empty() && matches(m)) {
                    found.push(MessageHit { id: m.id.clone(), channel_id: ch.id.clone(), server_id: Some(g.id.clone()), author_id: m.sender.clone(), snippet: snippet(&crate::spoiler::hide(&m.text), &words), author: author(m), location: format!("#{} in {}", ch.name, g.name), at_micros: m.at_micros });
                }
            }
        }
        for d in &self.dms {
            let with = if d.name.is_empty() { short(&d.peer) } else { d.name.clone() };
            for m in d.messages.iter().filter(|m| !m.id.is_empty() && matches(m)) {
                found.push(MessageHit { id: m.id.clone(), channel_id: d.peer.clone(), server_id: None, author_id: m.sender.clone(), snippet: snippet(&crate::spoiler::hide(&m.text), &words), author: author(m), location: format!("a direct message with {with}"), at_micros: m.at_micros });
            }
        }
        found.sort_by_key(|h| std::cmp::Reverse(h.at_micros));
        found.truncate(limit);
        found
    }
}

/// How many messages from other people arrived after the first `seen` messages.
pub fn unread(messages: &[MessageSnap], seen: usize) -> usize {
    messages.iter().skip(seen).filter(|m| !m.mine && !m.deleted).count()
}

/// A short stand-in for a person with no name: the first characters of their id.
pub fn short(id: &str) -> String {
    id.chars().take(8).collect()
}

/// Which time zone times are shown in. Per thread: the window draws on one thread, and tests on others are left alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Zone {
    /// UTC, with no offset (the default until the window says otherwise).
    #[default]
    Utc,
    /// What this computer's clock is set to, daylight saving included.
    System,
    /// A fixed offset from UTC, in minutes (east is positive).
    Fixed(i32),
}

/// Asks the computer for its offset from UTC at a moment.
type OffsetFn = fn(i64) -> i32;

thread_local! {
    static ZONE: std::cell::Cell<Zone> = const { std::cell::Cell::new(Zone::Utc) };
    static SYSTEM_OFFSET: std::cell::Cell<Option<OffsetFn>> = const { std::cell::Cell::new(None) };
    static DISPLAY: std::cell::RefCell<crate::displayed_time::DisplayedTime> = std::cell::RefCell::new(crate::displayed_time::DisplayedTime::default());
    static NOW_MICROS: std::cell::Cell<Option<i64>> = const { std::cell::Cell::new(None) };
}

use cryptiom_constants::frontend::model::app::DATED_AFTER_MICROS;

/// Chooses how dates and times are written (on this thread).
pub fn set_displayed_time(display: crate::displayed_time::DisplayedTime) {
    DISPLAY.with(|d| *d.borrow_mut() = display);
}

pub fn displayed_time() -> crate::displayed_time::DisplayedTime {
    DISPLAY.with(|d| d.borrow().clone())
}

/// Says what the time is now (Unix microseconds), so old messages can be told from new ones. The model does not touch the platform. Until it is set, every message shows the time only.
pub fn set_now_micros(now: i64) {
    NOW_MICROS.with(|n| n.set(Some(now)));
}

/// Chooses the zone times are shown in (on this thread).
pub fn set_zone(zone: Zone) {
    ZONE.with(|z| z.set(zone));
}

pub fn zone() -> Zone {
    ZONE.with(std::cell::Cell::get)
}

/// Says how to ask the computer for its offset from UTC, in seconds, at a moment (Unix microseconds). The model does not touch the platform.
pub fn set_system_offset(f: fn(i64) -> i32) {
    SYSTEM_OFFSET.with(|s| s.set(Some(f)));
}

/// How far the shown zone is from UTC at `at_micros`, in seconds.
pub fn offset_secs(at_micros: i64) -> i32 {
    match zone() {
        Zone::Utc => 0,
        Zone::Fixed(minutes) => minutes.saturating_mul(60),
        Zone::System => SYSTEM_OFFSET.with(std::cell::Cell::get).map_or(0, |f| f(at_micros)),
    }
}

/// The zone's name at a moment: `UTC`, `UTC+2` or `UTC-3:30`.
pub fn zone_label(at_micros: i64) -> String {
    let off = offset_secs(at_micros) / 60;
    if off == 0 {
        return "UTC".to_owned();
    }
    let (sign, off) = (if off < 0 { '-' } else { '+' }, off.abs());
    if off % 60 == 0 { format!("UTC{sign}{}", off / 60) } else { format!("UTC{sign}{}:{:02}", off / 60, off % 60) }
}

/// Local seconds (Unix seconds plus the shown zone's offset) for Unix microseconds.
pub fn local_secs(at_micros: i64) -> i64 {
    at_micros.div_euclid(1_000_000) + i64::from(offset_secs(at_micros))
}

/// When a message was sent, from Unix microseconds, in the chosen zone and format: the time alone (`14:05` by default) for the last day, and the date and time (`2026-11-22 14:05`) after that.
pub fn clock(at_micros: i64) -> String {
    let local = local_secs(at_micros);
    DISPLAY.with(|d| {
        let d = d.borrow();
        match NOW_MICROS.with(std::cell::Cell::get) {
            Some(now) if now.saturating_sub(at_micros) > DATED_AFTER_MICROS => d.format_both(local),
            _ => d.format_time(local),
        }
    })
}

/// The other way round: `2026-11-22 14:05` (in the chosen zone; a trailing zone name is allowed) as Unix microseconds.
pub fn parse_date_time(words: &str) -> Option<i64> {
    let words = words.trim();
    let words = words.rsplit_once(' ').filter(|(_, last)| last.starts_with("UTC")).map_or(words, |(rest, _)| rest).trim();
    let (date, time) = words.split_once([' ', 'T'])?;
    let mut d = date.split('-');
    let (y, mo, da): (i64, i64, i64) = (d.next()?.parse().ok()?, d.next()?.parse().ok()?, d.next()?.parse().ok()?);
    let mut tm = time.trim().split(':');
    let (h, mi): (i64, i64) = (tm.next()?.parse().ok()?, tm.next()?.parse().ok()?);
    if d.next().is_some() || tm.next().is_some_and(|s| s.parse::<i64>().is_err()) || !(1..=12).contains(&mo) || !(1..=31).contains(&da) || !(0..24).contains(&h) || !(0..60).contains(&mi) || !(1970..=9999).contains(&y) {
        return None;
    }
    // Days since 1970-01-01 from the civil date (Howard Hinnant's algorithm).
    let y = if mo <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + da - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    // Reject dates like February 30th, which would roll over into the next month.
    let back = civil(days);
    if back != (y + i64::from(mo <= 2), mo, da) {
        return None;
    }
    let local = (days * 86_400 + h * 3600 + mi * 60) * 1_000_000;
    // The offset depends on the moment, which is what is being found: take it at the local reading as a first guess, then at the result.
    let guess = local - i64::from(offset_secs(local)) * 1_000_000;
    Some(local - i64::from(offset_secs(guess)) * 1_000_000)
}

/// (year, month, day) and the second of the day, from days since 1970-01-01.
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Date and time from Unix microseconds, as `2026-11-22 14:05 UTC` (or the chosen zone's name).
pub fn date_time(at_micros: i64) -> String {
    let secs = at_micros.div_euclid(1_000_000) + i64::from(offset_secs(at_micros));
    let (days, day) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil(days);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} {}", day / 3600, day % 3600 / 60, zone_label(at_micros))
}

pub use cryptiom_constants::frontend::model::app::REPORT_REASONS;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_shown_and_read_in_the_chosen_zone() {
        let noon_utc = 951_782_400_000_000 + 12 * 3_600_000_000; // 2000-02-29 12:00 UTC
        assert_eq!(date_time(noon_utc), "2000-02-29 12:00 UTC");
        set_zone(Zone::Fixed(150));
        assert_eq!(date_time(noon_utc), "2000-02-29 14:30 UTC+2:30");
        assert_eq!(clock(noon_utc), "14:30");
        assert_eq!(parse_date_time("2000-02-29 14:30"), Some(noon_utc), "what is typed is in the zone that is shown");
        assert_eq!(parse_date_time("2000-02-29 14:30 UTC+2:30"), Some(noon_utc));
        set_zone(Zone::Fixed(-480));
        assert_eq!(date_time(noon_utc), "2000-02-29 04:00 UTC-8");
        assert_eq!(parse_date_time("2000-02-29 04:00"), Some(noon_utc));
        // The system's zone moves with the date (daylight saving): the offset is asked for at each moment.
        set_system_offset(|at| if at < 1_000_000_000_000_000 { 3600 } else { 7200 });
        set_zone(Zone::System);
        assert_eq!(clock(noon_utc), "13:00");
        assert_eq!(clock(1_100_000_000_000_000), "13:33", "later, two hours ahead (11:33 UTC)");
        assert_eq!(parse_date_time("2000-02-29 13:00"), Some(noon_utc));
        set_zone(Zone::Utc);
        assert_eq!(clock(noon_utc), "12:00");
    }

    #[test]
    fn messages_older_than_a_day_show_their_date() {
        use crate::displayed_time::{ClockStyle, DateFormat, DisplayedTime};
        let at = 951_782_400_000_000 + 12 * 3_600_000_000; // 2000-02-29 12:00 UTC
        let day = 86_400 * 1_000_000;
        set_zone(Zone::Utc);
        set_now_micros(at + day);
        assert_eq!(clock(at), "12:00", "exactly a day old is still time only");
        set_now_micros(at + day + 1);
        assert_eq!(clock(at), "2000-02-29 12:00");
        set_now_micros(at - day * 2);
        assert_eq!(clock(at), "12:00", "a time in the future (clock skew) is time only");
        set_now_micros(at + 2 * day);
        set_displayed_time(DisplayedTime { date_format: DateFormat::Europe, clock: ClockStyle::Hour12, ..Default::default() });
        assert_eq!(clock(at), "29/02/2000 12:00 PM");
        set_zone(Zone::Fixed(720));
        assert_eq!(clock(at), "01/03/2000 12:00 AM", "the zone can carry the date over midnight");
        set_zone(Zone::Utc);
        set_displayed_time(DisplayedTime::default());
        NOW_MICROS.with(|n| n.set(None));
    }

    #[test]
    fn dates_typed_in_parse_back_to_what_is_shown() {
        for words in ["2026-11-22 14:05", "1970-01-01 00:00", "2024-02-29 23:59", "2000-03-01 12:30 UTC"] {
            let at = parse_date_time(words).unwrap();
            assert_eq!(date_time(at), format!("{} UTC", words.trim_end_matches(" UTC")), "{words}");
        }
        for bad in ["2026-02-30 10:00", "2026-13-01 10:00", "2026-11-22 24:00", "2026-11-22", "tomorrow", "2026-11-22 10:61"] {
            assert_eq!(parse_date_time(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_message_index_finds_every_word_anywhere_newest_first_and_skips_what_cannot_be_read() {
        let m = |id: &str, text: &str, at: i64| MessageSnap { id: id.into(), text: text.into(), name: "alice".into(), readable: true, at_micros: at, ..Default::default() };
        let mut hidden = m("h", "borrow secret", 9);
        hidden.readable = false;
        let mut gone = m("g", "borrow deleted", 8);
        gone.deleted = true;
        let s = Snapshot {
            guilds: vec![GuildSnap { id: "s1".into(), name: "Rustaceans".into(), channels: vec![ChannelSnap { id: "c1".into(), name: "general".into(), messages: vec![m("a", "The BORROW checker is strict", 1), m("b", "borrow me a pen", 3), hidden, gone, m("e", "nothing here", 5)], ..Default::default() }], ..Default::default() }],
            dms: vec![DmSnap { peer: "p1".into(), name: "bob".into(), accepted: true, messages: vec![m("d", "did you borrow my pen?", 2)], ..Default::default() }],
            ..Default::default()
        };
        let hits = MessageIndex::search(&s, "borrow", 10);
        assert_eq!(hits.iter().map(|h| h.id.as_str()).collect::<Vec<_>>(), ["b", "d", "a"], "newest first, across servers and direct messages");
        assert_eq!(hits[1].server_id, None);
        assert_eq!((hits[1].channel_id.as_str(), hits[1].location.as_str()), ("p1", "a direct message with bob"));
        assert_eq!(MessageIndex::search(&s, "pen borrow", 10).len(), 2, "every word must be there, in any order");
        assert!(MessageIndex::search(&s, "  ", 10).is_empty());
        assert_eq!(MessageIndex::search(&s, "borrow", 1).len(), 1);
        let long = format!("{} needle {}", "x".repeat(80), "y".repeat(120));
        let one = Snapshot { guilds: vec![GuildSnap { id: "s".into(), name: "S".into(), channels: vec![ChannelSnap { id: "c".into(), name: "c".into(), messages: vec![m("l", &long, 1)], ..Default::default() }], ..Default::default() }], ..Default::default() };
        let snip = &MessageIndex::search(&one, "needle", 1)[0].snippet;
        assert!(snip.starts_with('…') && snip.ends_with('…') && snip.contains("needle") && snip.chars().count() < 130, "{snip}");
    }

    #[test]
    fn dates_are_written_in_full() {
        assert_eq!(date_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(date_time(1_700_000_000_000_000), "2023-11-14 22:13 UTC");
        assert_eq!(date_time(951_782_400_000_000 + 3_600_000_000 * 5), "2000-02-29 05:00 UTC");
    }

    fn msg(sender: &str, name: &str) -> MessageSnap {
        MessageSnap { seq: 1, sender: sender.into(), name: name.into(), mine: false, text: "hi".into(), readable: true, at_micros: 0, ..Default::default() }
    }

    #[test]
    fn the_directory_comes_from_what_the_client_has() {
        let s = Snapshot { team: None, inbox: vec![], ignored: vec![], blocked: vec![], ignored_people: vec![], blocked_people: vec![], reports: vec![], sent_reports: vec![], my_card: Default::default(), devices: vec![],
            handle: "me".into(),
            status: Status::Online,
            dms: vec![DmSnap { peer: "dd".into(), name: "dan".into(), accepted: true, messages: vec![], safety: Default::default() }, DmSnap { peer: "ee".into(), name: "eve".into(), accepted: false, messages: vec![], safety: Default::default() }],
            guilds: vec![GuildSnap { pings: 0, notify: NotifyLevel::Mentions, id: "g1".into(), name: "Rust".into(), members: vec![], roles: vec![], banned: vec![], my_permissions: 0, moved: vec![], invites: vec![], webhooks: vec![], questions: vec![], applications: vec![], events: vec![], expressions: vec![], description: String::new(), traits: vec![], default_notify: None, warning: None, layout: vec![], channels: vec![ChannelSnap { thread_messages: vec![], threads: vec![], pings: 0, keyed: None, id: "c1".into(), name: "general".into(), voice: false, participants: vec![], messages: vec![msg("aaaaaaaa11", "alice"), msg("bbbbbbbb22", ""), msg("aaaaaaaa11", "alice")] }] }],
        };
        let d = s.directory();
        assert_eq!(d.servers[0].members, ["aaaaaaaa11", "bbbbbbbb22"]);
        assert_eq!(d.channels[0].name, "general");
        assert_eq!(d.people.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["alice", "bbbbbbbb", "dan", "eve"], "nameless people show a short id");
        assert!(s.guild("g1").is_some() && s.guild("nope").is_none());
        assert_eq!(d.conversations.iter().map(|c| c.title.as_str()).collect::<Vec<_>>(), ["dan"], "requests are not conversations until accepted");
        assert!(d.people.iter().any(|p| p.name == "eve") && s.dm("ee").is_some());
    }

    #[test]
    fn unread_counts_only_other_peoples_new_messages() {
        let mk = |mine, deleted| MessageSnap { mine, deleted, ..Default::default() };
        let ms = [mk(false, false), mk(true, false), mk(false, false), mk(false, true)];
        assert_eq!(unread(&ms, 0), 2);
        assert_eq!(unread(&ms, 2), 1);
        assert_eq!(unread(&ms, 3), 0, "deleted messages do not count");
        assert_eq!(unread(&ms, 99), 0);
    }

    #[test]
    fn permission_helpers() {
        let g = GuildSnap { my_permissions: perm::KICK, ..Default::default() };
        assert!(g.can(perm::KICK) && !g.can(perm::BAN));
        let admin = GuildSnap { my_permissions: perm::ADMINISTRATOR, ..Default::default() };
        assert!(admin.can(perm::BAN), "administrators can do everything");
        let bits: Vec<u64> = perm::GROUPS.iter().flat_map(|(_, items)| items.iter().map(|(bit, ..)| *bit)).collect();
        assert!(bits.iter().all(|bit| bit.count_ones() == 1));
        let mut seen = bits.clone();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), bits.len(), "no permission is listed twice");
    }

    #[test]
    fn file_helpers() {
        assert_eq!(human_size(10), "10 B");
        assert_eq!(human_size(1536), "1.5 KB");
        assert_eq!(human_size(3 * 1_048_576), "3.0 MB");
        assert_eq!(safe_file_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_file_name("C:\\x\\evil.exe"), "evil.exe");
        assert_eq!(safe_file_name(".bashrc"), "bashrc");
        assert_eq!(safe_file_name("a:b*c.txt"), "a_b_c.txt");
        assert_eq!(safe_file_name(""), "file");
        let img = FileSnap { media_type: "image/png".into(), size: 100, ..Default::default() };
        assert!(img.is_inline_image());
        assert!(!img.asks_before_preview(), "a small picture is fetched and shown by itself");
        assert!(!FileSnap { size: 100_000_000, ..img.clone() }.asks_before_preview(), "up to 100 MB is still automatic");
        let big = FileSnap { size: 100_000_001, ..img.clone() };
        assert!(big.is_inline_image() && big.asks_before_preview(), "a picture over 100 MB can be previewed, once the person asks");
        assert!(!FileSnap { media_type: "application/pdf".into(), ..img }.is_inline_image());
    }

    #[test]
    fn the_recovery_file_is_one_code_per_line() {
        let codes = vec!["AAAAA-BBBBB".to_owned(), "CCCCC-DDDDD".to_owned()];
        assert_eq!(recovery_file_text(&codes), "AAAAA-BBBBB\nCCCCC-DDDDD\n");
        assert_eq!(recovery_file_text(&[]), "\n");
    }

    #[test]
    fn clock_is_hh_mm_utc() {
        assert_eq!(clock(0), "00:00");
        assert_eq!(clock((13 * 3600 + 5 * 60) * 1_000_000), "13:05");
        assert_eq!(clock(-60 * 1_000_000), "23:59");
    }

    #[test]
    fn an_invite_says_when_it_ends_and_how_much_is_left() {
        let i = InviteSnap { id: "a".into(), created_by: "x".into(), link: None, expires_at: Some(1_000 + 2 * 86_400 + 5), max_uses: 25, uses: 3, can_revoke: true };
        assert_eq!(i.describe(1_000), "Expires in 2 days, used 3 of 25");
        let forever = InviteSnap { expires_at: None, max_uses: 0, uses: 1, ..i.clone() };
        assert_eq!(forever.describe(0), "Never expires, used 1 times");
        let soon = InviteSnap { expires_at: Some(1_030), ..i };
        assert_eq!(soon.describe(1_000), "Expires in under a minute, used 3 of 25");
    }

    #[test]
    fn the_keyed_line_counts_people_and_devices_and_warns_about_extras() {
        let ok = KeyedSnap { keyed: vec![("alice".into(), 1), ("bob".into(), 2)], ..Default::default() };
        assert_eq!(ok.summary(), "End-to-end encrypted for 2 people on 3 devices");
        assert!(!ok.alarming());
        let solo = KeyedSnap { keyed: vec![("alice".into(), 1)], ..Default::default() };
        assert_eq!(solo.summary(), "End-to-end encrypted for 1 person on 1 device");
        let waiting = KeyedSnap { waiting: vec!["carol".into()], ..ok.clone() };
        assert!(waiting.summary().ends_with("; carol not keyed in yet") && !waiting.alarming());
        let spy = KeyedSnap { unexpected: vec![("mallory".into(), 1)], ..ok.clone() };
        assert!(spy.alarming());
        assert!(spy.summary().starts_with("WARNING: 3 people hold the keys on 4 devices") && spy.summary().contains("mallory should not"), "{}", spy.summary());
        let ghost = KeyedSnap { unverified_devices: 1, ..ok };
        assert!(ghost.alarming() && ghost.summary().contains("1 device could not be matched"));
    }

    #[test]
    fn warnings_say_why_for_each_person() {
        let q = CallQuality { relay_overloaded: false, computer_behind: false, down_loss: 20, up_loss: vec![("ann".into(), 120), ("me".into(), 49)], bitrate_kbps: 96, ..CallQuality::default() };
        assert!(q.reasons("ann", false).iter().any(|r| r.starts_with("Their connection is losing 12%") && r.contains("96 kbit/s")));
        assert!(q.reasons("bob", false).is_empty(), "20 in a thousand down and nothing from bob: all well");
        assert!(q.reasons("me", true).is_empty(), "49 in a thousand is under the line");
        let bad = CallQuality { relay_overloaded: true, computer_behind: true, down_loss: 80, up_loss: vec![("me".into(), 500)], bitrate_kbps: 0, ..CallQuality::default() };
        let all = bad.reasons("me", true);
        assert_eq!(all.len(), 4);
        assert!(all[0].contains("voice server") && all[1].contains("Your computer") && all[2].contains("8%") && all[3].starts_with("Your connection is losing 50% of what you send"));
        assert!(!all[2].contains("kbit/s"), "no bitrate known, none said");
    }

    #[test]
    fn computers_are_described_by_age_and_state() {
        let d = DeviceSnap { id: "a".into(), this_computer: false, added_at: 1_000, revoked: false };
        assert_eq!(d.describe(1_000 + 3 * 86_400), "Another computer, added 3 days ago");
        assert_eq!(DeviceSnap { revoked: true, ..d.clone() }.describe(1_000 + 7200), "Another computer, added 2 hours ago (revoked)");
        assert_eq!(DeviceSnap { this_computer: true, ..d }.describe(0), "This computer");
    }
}

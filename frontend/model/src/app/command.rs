//! What the window asks the worker to do.

use super::*;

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
    SaveCard { display_name: String, status_text: String, about: String, accent: u32, clan_tag: String, avatar_path: String, clear_avatar: bool },
    /// Publish the current profile fields as this one guild's public persona.
    SaveGuildPersona { guild: String, display_name: String, status_text: String, about: String, accent: u32, clan_tag: String },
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
    /// How a camera is used: which one, how big, how fast, and how it is encoded (see `video`). Sent when a call starts and whenever it changes; a camera already on keeps
    /// the settings it started with until it is turned off and on again.
    SetVideo { video: crate::video::Video },
    /// Turns this device's camera on or off in the call it is in.
    SetCamera { on: bool },
    /// Turns the camera on to try it out (settings), or off again: shown at the size and rate chosen, sent nowhere.
    TestCamera { on: bool },
    /// Looks for cameras and tries each way of encoding, then answers with `Event::VideoAbilities`.
    ProbeVideo,
    /// Where sound goes and how loud each person in a call is (see `audio`). Sent at start and whenever it changes; a call in progress follows it.
    SetAudio { audio: crate::audio::Audio },
    /// Sets the bitrate of a voice channel (kilobits per second; 0 for the default) and whether lossless voice (FLAC for Musicians) is allowed in it. Needs
    /// permission to manage the channel.
    SetVoiceBitrate { guild: String, channel: String, kbps: u32, lossless: bool },
    Kick { guild: String, member: String },
    Ban { guild: String, member: String },
    Unban { guild: String, member: String },
    /// Sets how long a channel's messages live before the server deletes them, in seconds (0 for ever; otherwise a minute up to less than six months). Needs permission to
    /// manage the channel.
    SetExpiry { guild: String, channel: String, secs: u32 },
    /// Loads the next chunk of older messages of a channel (the person scrolled back to the top of what is shown). Does nothing when there are none.
    LoadOlder { guild: String, channel: String },
    /// Leaves a guild (not the call in it: see `LeaveCall`). Refused for the owner.
    LeaveGuild { guild: String },
    /// Goes to the guild at a server address the person knows (it moved or closed and nothing told this computer). Checked against the guild's own history first.
    ReconnectGuild { guild: String, link: String },
    /// Lists where a guild is to be put back up if its server goes away (links; four at most; none clears the list). Needs the Administrator permission.
    SetFallbacks { guild: String, links: Vec<String> },
    /// Hands a guild to another member (hex account). Only its owner can; an owner cannot leave until they have.
    TransferGuild { guild: String, member: String },
    /// Ends this account for good, on its identity server (the password is asked for again). Refused while it owns a guild or the identity server. This computer forgets the
    /// account afterwards.
    DeleteMyAccount { password: String },
    /// Moves a server to another guild server (its link), with everything in it: members follow by themselves. Needs the Administrator permission; invites made before
    /// the move stop working.
    MoveGuild { guild: String, to_link: String },
    /// Moves this account to another identity server (its link), keeping its keys, servers and conversations. `invite` is the new server's invite code, if it asks for one.
    /// Answers with new recovery codes, to be shown once.
    MoveAccount { to_link: String, password: String, invite: String },
    /// Makes a role (`role` is `None`) or changes one.
    SaveRole { guild: String, role: Option<String>, name: String, color: u32, gradient: NameGradient, bloom: u8, hoist: bool, icon: String, permissions: u64, default: bool },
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
    /// Look at the list of users again: names containing `query` (nothing: everyone), from the `offset`th.
    Users { query: String, offset: u64 },
    /// Hands the identity server to another account (username or account id). Only the owner can.
    TransferOwner { who: String },
}

//! What the window is shown: the plain data types the client hands out (members, roles, channels, calls, the guild's admin view).

use super::*;

/// What the role editor sets on a role.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoleSpec {
    pub name: String,
    /// `0xRRGGBB`, or 0 for none.
    pub color: u32,
    /// A gradient that moves along the name instead of one color (no colors for none; its first color is `color`).
    pub gradient: cryptiom_client_model::app::NameGradient,
    /// A glow around the name, in percent of the usual glow (0 for none; see `clean_bloom`).
    pub bloom: u8,
    /// Its members are listed apart from the others in the member list, under the role's name.
    pub hoist: bool,
    /// The hash (hex) of one of the server's custom emoji, drawn after the name: it can move and be see-through. Empty for none.
    pub icon: String,
    pub permissions: u64,
    /// Given to everyone who is admitted.
    pub default: bool,
}

/// What a guild says about itself, kept in the guild's settings record: its name, what it is about, up to five short tags, and how much
/// members are pinged by default. This record is the one thing a person sees before they join (the application form shows it), so it is
/// readable by the guild's server, like the name always was.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerProfile {
    pub name: String,
    pub description: String,
    pub traits: Vec<String>,
    /// 0 nothing, 1 only what names you, 2 every message: for members who have not chosen for themselves. `None` is "only what names you".
    pub default_notify: Option<u8>,
}

pub use cryptiom_constants::frontend::client::client::MAX_SERVER_DESCRIPTION;

pub use cryptiom_constants::frontend::client::client::MAX_SERVER_TRAIT;

pub use cryptiom_constants::frontend::client::client::MAX_SERVER_TRAITS;

pub use cryptiom_constants::frontend::client::client::MAX_SERVER_NAME;

/// One member as the member list shows them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberView {
    /// Hex of issuer || subject.
    pub account: String,
    pub name: String,
    pub is_owner: bool,
    pub is_me: bool,
    /// What the guild calls them, when they have a nickname (then `name` is it).
    pub nickname: Option<String>,
    /// Whether they may have links previewed under their messages.
    pub embed_links: bool,
    /// Names of the roles they hold (not counting @everyone).
    pub roles: Vec<String>,
    /// The color of their highest role that has one (`0xRRGGBB`), or 0: what their name is drawn in.
    pub color: u32,
    /// The gradient of their highest role that has a color or a gradient, when it is a gradient (then `color` is its first), and whether it glows.
    pub gradient: cryptiom_client_model::app::NameGradient,
    pub bloom: u8,
    /// The id (hex) of the highest role they hold that is shown separately in the member list, or empty.
    pub hoisted: String,
    /// The icon (the hash of a custom emoji) of their highest role that has one, or empty.
    pub icon: String,
    /// When they were last admitted to the guild (microseconds since 1970); 0 when the log has no admission for them (the owner who made it).
    pub joined_at: i64,
    /// Their standing in the guild: 3 the owner, 2 admin rights, 1 elevated rights that are not admin rights (managing or moderating), 0 none.
    pub rank: u8,
    /// When a timeout on them ends (microseconds since 1970), if one is running.
    pub timed_out_until: Option<i64>,
    /// Whether you may kick or ban this person right now (permission and rank).
    pub can_moderate: bool,
    /// Whether you may change which roles this person holds: you may manage roles and they rank at or below you (or they are you; never another owner).
    pub can_edit_roles: bool,
    /// What they declared; `None` is offline (or invisible).
    pub status: Option<Presence>,
    /// Their profile card, if they have published one that checks out.
    pub card: Option<crate::card::CardView>,
}

/// Who may read a message you send.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SendMode {
    /// Everyone in the channel (the normal way).
    #[default]
    Everyone,
    /// Only these people (hex account ids) and everyone holding any of these roles (hex role ids), and you.
    Only {
        accounts: Vec<String>,
        roles: Vec<String>,
    },
    /// Not encrypted: signed by you, readable by the server.
    Unencrypted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleView {
    /// Hex role id.
    pub id: String,
    pub name: String,
    pub permissions: u64,
    pub position: u32,
    pub is_everyone: bool,
    /// `0xRRGGBB`, or 0 for none.
    pub color: u32,
    /// See [`RoleSpec::gradient`].
    pub gradient: cryptiom_client_model::app::NameGradient,
    pub bloom: u8,
    pub hoist: bool,
    /// See [`RoleSpec::icon`].
    pub icon: String,
    /// Given to everyone who is admitted.
    pub default: bool,
    /// Whether you may give this role to someone: you may manage roles, it does not rank above your highest role (so nobody is lifted above you), and you hold every
    /// permission it carries. Whose roles you may change is `MemberView::can_edit_roles`, except for a pure role.
    pub can_assign: bool,
    /// Whether you may take this role from someone: you may manage roles. Whose roles you may change is `MemberView::can_edit_roles`.
    pub can_remove: bool,
    /// The role grants no permissions: it is only a name, a color and an icon, and may be given to anyone (see `can_assign`).
    pub pure: bool,
}

/// What kind of thing the channel list can hold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NewChannel {
    #[default]
    Text,
    Voice,
    Category,
}

/// One entry of a guild's channel list, from its verified state: channels and categories in the order they are shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutView {
    /// Hex channel id.
    pub id: String,
    pub name: String,
    pub kind: NewChannel,
    /// Hex id of the category it sits in.
    pub parent: Option<String>,
    pub position: u32,
    /// Whether you may manage channels here (for a category: inside it).
    pub can_manage: bool,
    /// For a voice channel: the bitrate its call sends at, in kilobits per second; 0 when none was set.
    pub bitrate_kbps: u32,
    /// For a voice channel: lossless voice is allowed in its call.
    pub lossless: bool,
    /// How long its messages live before the server deletes them, in seconds; 0 for ever.
    pub expire_secs: u32,
    /// What it allows and denies, per everyone, role and person.
    pub overwrites: Vec<cryptiom_client_model::app::OverwriteSnap>,
}

/// What the members and roles panels show for one guild.
/// The team that runs the identity server this account is on, as far as this account may see it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TeamView {
    pub owner: bool,
    /// Rights (bit 0 approve registrations, 1 manage accounts, 2 registration codes, 3 manage the team, 4 administrator).
    pub rights: u64,
    /// `(id, name, rights, rank)`, highest rank first.
    pub roles: Vec<(String, String, u64, u32)>,
    /// `(account, username, role ids)`.
    pub members: Vec<(String, String, Vec<String>)>,
    /// Registrations waiting for approval: `(account, username, answers to the application form)`.
    pub pending: Vec<(String, String, Vec<String>)>,
    /// How people may register now (`invite-only`, `public` or `approval`) and the application form's questions; only for those who make codes.
    pub registration: Option<(String, Vec<String>)>,
    /// Whether passkeys are on for this server, and for what; only for those who run the team.
    pub passkeys: Option<crate::identity::PasskeyPolicyView>,
    /// The registration code made last, shown once.
    pub code: Option<String>,
    /// One page of the accounts on the server, for those who manage accounts, with how many match what was searched for in all, and what was searched for and from where.
    pub users: Vec<UserView>,
    pub users_total: u64,
    pub users_query: String,
    pub users_offset: u64,
}

/// One account on the identity server, as the team's list shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserView {
    /// Hex issuer and subject.
    pub account: String,
    pub name: String,
    /// `active`, `suspended`, `deleted` or `pending`.
    pub status: String,
    /// When it registered, in Unix microseconds.
    pub created_micros: i64,
    pub is_owner: bool,
    pub is_me: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuildAdmin {
    /// The channel list: categories, and channels with their category and order.
    pub layout: Vec<LayoutView>,
    pub members: Vec<MemberView>,
    pub roles: Vec<RoleView>,
    pub banned: Vec<MemberView>,
    /// Accounts that moved to another identity server: (the account hex they had, the one they have now). Old mentions follow it.
    pub moved: Vec<(String, String)>,
    /// Your own permission bits in this guild.
    pub my_permissions: u64,
    /// Your permission bits in each channel (hex id), where they differ from the guild's.
    pub channel_permissions: Vec<(ChannelId, u64)>,
    pub invites: Vec<InviteView>,
    pub webhooks: Vec<WebhookView>,
    /// Planned events, soonest first.
    pub events: Vec<EventView>,
    /// Custom emoji and sounds, by name.
    pub expressions: Vec<ExpressionView>,
    /// What the server says about itself.
    pub profile: ServerProfile,
    /// The questions an applicant answers, and who has applied and is waiting.
    pub questions: Vec<String>,
    pub applications: Vec<applications::ApplicationView>,
    /// A standing problem with the server's copy of this community's history.
    pub warning: Option<String>,
}

/// One custom emoji or soundboard sound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpressionView {
    /// Hex expression id.
    pub id: String,
    pub sound: bool,
    pub name: String,
    pub media_type: String,
    pub size: u64,
    /// Hex SHA-256 of the file: how it is fetched, and the id its picture is kept under.
    pub hash: String,
    pub creator: String,
    /// You may rename or remove it.
    pub can_edit: bool,
}

/// One planned event as the events list shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventView {
    /// Hex event id.
    pub id: String,
    pub title: String,
    pub description: String,
    /// Unix microseconds.
    pub starts_at: i64,
    /// Unix microseconds, 0 when it has no set end.
    pub ends_at: i64,
    /// Where it is, if this device has been told (the place is sent to the event's channel, encrypted; the guild's server never has it).
    pub place: Option<String>,
    /// Hex id of the channel its place was sent to.
    pub channel: Option<String>,
    pub creator: String,
    pub interested: usize,
    pub i_am_interested: bool,
    /// Whether you may change or cancel it.
    pub can_edit: bool,
}

/// One incoming webhook as the settings list shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookView {
    pub id: String,
    pub name: String,
    pub channel: String,
    pub created_by: String,
    /// The URL path a script POSTs to; present only on the device that made it, since the log keeps just a hash.
    pub url: Option<String>,
    pub can_revoke: bool,
}

/// A safety number and where it stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyView {
    pub number: String,
    pub status: SafetyStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SafetyStatus {
    Unverified,
    Verified,
    /// You verified a different number before: this is not the account you checked.
    Changed,
}

/// One computer of this account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceView {
    pub id: String,
    pub this_computer: bool,
    /// Unix seconds.
    pub added_at: i64,
    pub revoked: bool,
    pub expired: bool,
}

/// One invite as the invite list shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteView {
    pub id: String,
    pub created_by: String,
    /// Present for invites this device made; nobody else has the secret.
    pub link: Option<String>,
    /// Unix seconds; `None` never expires.
    pub expires_at: Option<i64>,
    /// 0 is unlimited.
    pub max_uses: u64,
    pub uses: u64,
    pub can_revoke: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelView {
    pub id: ChannelId,
    pub name: String,
    pub voice: bool,
    /// For a voice channel: who is in the call.
    pub participants: Vec<ParticipantView>,
    /// Who holds this channel's keys. `None` until the first check.
    pub keyed: Option<KeyedView>,
    /// There are older messages that have not been loaded yet.
    pub older: bool,
}

/// Who can read a channel, so a person can tell whether anyone extra is listening in. Built from the channel's
/// own key group, not from anything the server says: every device certificate in it is checked against its
/// owner's account key log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyedView {
    /// People holding the keys through at least one verified device, with how many devices each has there.
    pub keyed: Vec<(String, usize)>,
    /// People who should hold them (members who can view the channel) but do not yet: usually someone who just joined.
    pub waiting: Vec<String>,
    /// People holding the keys who should not: not a member, or not allowed to view the channel.
    pub unexpected: Vec<(String, usize)>,
    /// Devices in the key group whose certificate does not verify against any account's key log.
    pub unverified_devices: usize,
}

impl KeyedView {
    pub fn devices(&self) -> usize {
        self.keyed
            .iter()
            .chain(&self.unexpected)
            .map(|(_, n)| n)
            .sum::<usize>()
            + self.unverified_devices
    }
    /// True when the people holding keys are exactly who should, and every device checks out.
    pub fn matches(&self) -> bool {
        self.unexpected.is_empty() && self.unverified_devices == 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParticipantView {
    /// Hex of issuer || subject.
    pub account: String,
    pub name: String,
    pub speaking: bool,
    pub muted: bool,
    pub deafened: bool,
    /// A moderator muted or deafened them.
    pub server_muted: bool,
    pub server_deafened: bool,
    /// Holds priority speaker.
    pub priority: bool,
    /// Broadcasting: the red LIVE mark.
    pub live: bool,
    /// Their camera is on.
    pub camera: bool,
}

/// The call this device is in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallView {
    pub guild: GuildId,
    pub channel: ChannelId,
    pub muted: bool,
    pub deafened: bool,
    pub error: Option<String>,
    /// Hex accounts heard speaking in the last moment.
    pub speaking: Vec<String>,
    /// The MLS epoch the call's media keys come from.
    pub epoch: u64,
    /// How the connections of the call are doing.
    pub quality: cryptiom_client_model::app::CallQuality,
    /// When the call began by this computer's clock (Unix microseconds; 0 if unknown): the server keeps the start, and this works out the length from it.
    pub started_micros: i64,
    /// This device has a camera on in the call.
    pub camera: bool,
    /// How the camera is being encoded (`None` while it starts, or off), and why it stopped when it did.
    pub camera_encoder: Option<String>,
    pub camera_error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuildView {
    pub id: GuildId,
    pub name: String,
    pub channels: Vec<ChannelView>,
    /// Whether its server answers, or where it went.
    pub standing: Standing,
}

/// How a guild is doing as far as reaching it goes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Standing {
    #[default]
    Fine,
    /// The server has not answered since `since` (Unix microseconds), and last did at `last_ok` (0: not known).
    Unreachable { since: i64, last_ok: i64 },
    /// The server answers but has no such guild any more.
    Gone { last_ok: i64 },
    /// The guild said it moved to `to` and this device is waiting for the new server to be ready.
    Moving { to: String },
}

/// New messages found by a poll.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    pub guild: GuildId,
    pub channel: ChannelId,
    pub messages: Vec<StoredMessage>,
}

//! A guild as the window draws it: members, roles, channels, invites, events and what each may do.

use super::*;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemberSnap {
    pub card: Option<Box<CardSnap>>,
    pub account: String,
    pub name: String,
    pub is_owner: bool,
    pub is_me: bool,
    pub roles: Vec<String>,
    /// What this guild calls them, if they have a nickname (`name` is then that).
    pub nickname: Option<String>,
    /// What their highest colored role gives their name (`0xRRGGBB`), or 0 for none.
    pub color: u32,
    /// The gradient that moves along their name, when their highest colored role has one (then `color` is its first color), and whether the name glows.
    pub gradient: NameGradient,
    /// How strongly the name glows, in percent of the usual glow (0 for none).
    pub bloom: u8,
    /// The role they are listed under in the member list, when they hold a role that is shown separately: the highest such role's id. Empty for none.
    pub hoisted: String,
    /// The icon drawn after their name: the hash of a custom emoji of this server, from their highest role that has one; empty for none.
    pub icon: String,
    /// When they joined (microseconds since 1970); 0 when not known.
    pub joined_at: i64,
    /// Their standing: 3 the owner (gold crown), 2 admin rights (silver), 1 elevated rights (copper), 0 none.
    pub rank: u8,
    /// When a timeout on them ends (microseconds since 1970), if one is running.
    pub timed_out_until: Option<i64>,
    pub can_moderate: bool,
    /// Whether you may change which roles they hold: you may manage roles and they are at or below you (a pure role may be given to anyone: `RoleSnap::may_give`).
    pub can_edit_roles: bool,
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
    /// A gradient that moves along the name instead of `color` (no colors for none).
    pub gradient: NameGradient,
    /// How strongly the name glows, in percent of the usual glow (0 for none).
    pub bloom: u8,
    /// Its members are listed apart from the others in the member list, under the role's name.
    pub hoist: bool,
    /// The hash of the custom emoji drawn after the name of everyone who holds the role; empty for none.
    pub icon: String,
    /// Given to everyone who is admitted.
    pub default: bool,
    /// Whether you may give this role to someone, and whether you may take it from someone (it ranks below your highest role; giving also needs every permission it has).
    pub can_assign: bool,
    pub can_remove: bool,
    /// The role grants no permissions, so it may be given to anyone (by someone who may give it).
    pub pure: bool,
}

impl RoleSnap {
    /// Whether you may give this role to `member`: you may give the role, and they are at or below you, or the role is pure.
    pub fn may_give(&self, member: &MemberSnap) -> bool {
        !self.is_everyone && self.can_assign && (member.can_edit_roles || self.pure)
    }

    /// Whether you may take this role from `member`: you may manage roles, and they are at or below you.
    pub fn may_take(&self, member: &MemberSnap) -> bool {
        !self.is_everyone && self.can_remove && member.can_edit_roles
    }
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
    /// A short calling card (up to six letters or digits) drawn in a box after the name and role icon; empty for none.
    pub clan_tag: String,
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
    /// How long a message lives in this channel, in seconds, before the server deletes it; 0 for ever.
    pub expire_secs: u32,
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

/// The most standby servers a guild lists.
pub const MAX_FALLBACKS: usize = 4;

/// Whether a guild's server answers, as the window says it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum StandingSnap {
    #[default]
    Fine,
    /// Has not answered since `since` (Unix microseconds); last answered at `last_ok` (0: not known).
    Unreachable { since: i64, last_ok: i64 },
    /// The server answers but has no such guild any more.
    Gone { last_ok: i64 },
    /// Moved to another server; this computer is waiting for it to be ready.
    Moving,
}

impl StandingSnap {
    /// What to tell the person, if anything is wrong. `now` is Unix microseconds.
    pub fn message(&self, now: i64, name: &str) -> Option<String> {
        let name = if name.is_empty() { "This server" } else { name };
        let ago = |from: i64| if from > 0 { format!(" for {}", duration_words((now - from) / 1_000_000)) } else { String::new() };
        match self {
            Self::Fine => None,
            Self::Unreachable { since, last_ok } => Some(format!(
                "{name}'s server is not answering{}. Your messages and keys are kept here. If it moved or closed, this computer is taken to wherever it went once it learns (a note from the people who run it, or a standby server they listed). If you know where it went, you can paste its new address.",
                ago(if *last_ok > 0 { *last_ok } else { *since })
            )),
            Self::Gone { last_ok } => Some(format!(
                "{name} is no longer on its server: the server answers, but it has no such community any more (it was deleted there, or it moved and left no forwarding){}. Your history stays on this computer. If you know where it went, you can paste its new address.",
                if *last_ok > 0 { format!(". It last answered {} ago", duration_words((now - last_ok) / 1_000_000)) } else { String::new() }
            )),
            Self::Moving => Some(format!("{name} moved to a new server. This computer is waiting for it to be ready, and will go there by itself.")),
        }
    }

    /// Whether the person can usefully paste an address (the server is not answering for long, or says it has no such community).
    pub fn can_reconnect(&self) -> bool {
        !matches!(self, Self::Fine | Self::Moving)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuildSnap {
    /// Whether the server answers, has no such guild any more, or moved.
    pub standing: StandingSnap,
    /// The standby servers the guild lists (links), in the order to try.
    pub fallbacks: Vec<String>,
    pub id: String,
    pub name: String,
    pub members: Vec<MemberSnap>,
    pub roles: Vec<RoleSnap>,
    pub banned: Vec<MemberSnap>,
    /// Your own permission bits here (see [`perm`]).
    pub my_permissions: u64,
    /// Whether you own this guild (an owner cannot leave until ownership is handed over).
    pub is_owner: bool,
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
    /// There are older messages on the server that have not been loaded: asking for them (`Command::LoadOlder`) loads the next chunk.
    pub older: bool,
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

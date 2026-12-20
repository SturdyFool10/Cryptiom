//! Roles, channels, and overwrites.

use cryptiom_core::{AccountRef, ChannelId, UtcMicros};
use cryptiom_wire::{Obj, Reader, Value, WireError, account_from_value, account_to_value};

use crate::perms::Permissions;

pub type RoleId = [u8; 16];

/// `meta` is opaque to the server: the role's name and color, encrypted under the guild metadata
/// key unless the guild opted into plaintext metadata (RFC 0001 section 9.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Role {
    pub id: RoleId,
    pub meta: Vec<u8>,
    pub permissions: Permissions,
    /// Higher outranks lower. `@everyone` is 0.
    pub position: u32,
    /// [`Role::DEFAULT`] and friends.
    pub flags: u32,
}

/// Channel types (Discord-shaped). A channel's kind never changes after creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelKind {
    Text = 0,
    /// Talk with an attached text channel, created and kept in sync automatically.
    Voice = 1,
    /// Moderated audio with speakers and an audience, also with an attached text channel.
    Stage = 2,
    /// Groups channels; its permission overwrites are inherited by every child.
    Category = 3,
    /// A text channel where publishing is restricted by permissions.
    Announcement = 4,
    /// A text channel whose conversations are threads (a thread is a `thread_id` inside the encrypted
    /// message, sharing the forum's audience and epoch secret).
    Forum = 5,
}

impl ChannelKind {
    /// Voice and stage channels carry audio and get an attached text channel.
    pub fn is_voice(self) -> bool {
        matches!(self, Self::Voice | Self::Stage)
    }

    /// Kinds that carry messages directly.
    pub fn carries_messages(self) -> bool {
        !matches!(self, Self::Category | Self::Voice | Self::Stage)
    }
}

/// What a timeout or other temporary change does to one member until it runs out (see [`EventBody::TimedGrant`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimedGrant {
    pub until: UtcMicros,
    pub allow: Permissions,
    pub deny: Permissions,
    pub add_roles: Vec<RoleId>,
    pub remove_roles: Vec<RoleId>,
    pub by: AccountRef,
}

pub type EventId = [u8; 16];

pub use cryptiom_constants::shared::guild_state::model::MAX_EVENT_TITLE;
pub use cryptiom_constants::shared::guild_state::model::MAX_EVENT_DESCRIPTION;
pub use cryptiom_constants::shared::guild_state::model::MAX_EVENTS;

/// Something planned for a time: a title, what it is about, when it starts and (maybe) ends, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledEvent {
    pub id: EventId,
    pub title: String,
    pub description: String,
    pub starts_at: UtcMicros,
    /// 0 when it has no set end.
    pub ends_at: UtcMicros,
    /// The channel whose members are told where it is. The place itself is not in the log: it is sent as an encrypted message in
    /// this channel, so the guild's server never learns it.
    pub channel: Option<ChannelId>,
}

impl ScheduledEvent {
    pub(crate) fn to_value(&self) -> Value {
        Obj::new().put(0, self.id).put(1, self.title.as_str()).put(2, self.description.as_str()).put_int(3, self.starts_at.as_unix_micros()).put_int(4, self.ends_at.as_unix_micros()).put_opt(5, self.channel.map(|c| c.as_bytes().to_vec())).build()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, WireError> {
        let r = Reader::new(v, &[0, 1, 2, 3, 4, 5])?;
        Ok(Self {
            id: r.bytes_n(0)?,
            title: r.text(1)?.to_owned(),
            description: r.text(2)?.to_owned(),
            starts_at: UtcMicros::from_unix_micros(r.i64(3)?),
            ends_at: UtcMicros::from_unix_micros(r.i64(4)?),
            channel: r.opt_bytes_n(5)?.map(ChannelId::from_bytes),
        })
    }
}

pub type ExpressionId = [u8; 16];

/// What kind of thing an expression is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExpressionKind {
    /// A picture (or animated one) used in messages as `:name:`.
    Emoji = 0,
    /// A sound played into a call from the soundboard.
    Sound = 1,
}

/// A custom emoji or soundboard sound of a guild. The guild may have as many as its members make: there is no count limit. The file itself
/// is not in the log: it is stored by the guild's server under its hash, and members check what they download against it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expression {
    pub id: ExpressionId,
    pub kind: ExpressionKind,
    /// Letters, digits and underscores, 2 to 32 of them: what is typed between the colons.
    pub name: String,
    pub media_type: String,
    /// SHA-256 of the file.
    pub hash: [u8; 32],
    pub size: u64,
}

pub use cryptiom_constants::shared::guild_state::model::MAX_EXPRESSION_NAME;

impl Expression {
    /// Whether `name` can be an expression's name.
    pub fn valid_name(name: &str) -> bool {
        (2..=MAX_EXPRESSION_NAME).contains(&name.chars().count()) && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    }

    /// Whether the media type is one this kind of expression may have.
    pub fn valid_media(kind: ExpressionKind, media: &str) -> bool {
        match kind {
            ExpressionKind::Emoji => matches!(media, "image/png" | "image/jpeg" | "image/gif" | "image/webp"),
            ExpressionKind::Sound => media.starts_with("audio/") && media.len() <= 40 && media.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '.' | '+')),
        }
    }

    pub(crate) fn to_value(&self) -> Value {
        Obj::new().put(0, self.id).put(1, self.kind as u8).put(2, self.name.as_str()).put(3, self.media_type.as_str()).put(4, self.hash).put(5, self.size).build()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, WireError> {
        let r = Reader::new(v, &[0, 1, 2, 3, 4, 5])?;
        Ok(Self {
            id: r.bytes_n(0)?,
            kind: match r.u64(1)? {
                0 => ExpressionKind::Emoji,
                1 => ExpressionKind::Sound,
                _ => return Err(WireError::Field { key: 1, expected: "an emoji or a sound" }),
            },
            name: r.text(2)?.to_owned(),
            media_type: r.text(3)?.to_owned(),
            hash: r.bytes_n(4)?,
            size: r.u64(5)?,
        })
    }
}

/// How much history new members may see (RFC 0001 section 10.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryPolicy {
    FromJoin,
    Shareable,
    Bounded { days: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverwriteTarget {
    Everyone,
    Role(RoleId),
    Member(AccountRef),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Overwrite {
    pub target: OverwriteTarget,
    pub allow: Permissions,
    pub deny: Permissions,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Channel {
    pub id: ChannelId,
    pub meta: Vec<u8>,
    pub kind: ChannelKind,
    pub overwrites: Vec<Overwrite>,
    pub history: HistoryPolicy,
    pub slow_mode_secs: u32,
    /// The category this channel sits under, if any. Categories do not nest.
    pub parent: Option<ChannelId>,
    /// Display order within its parent.
    pub position: u32,
    /// Maximum simultaneous participants of a voice or stage channel; 0 means unlimited.
    pub user_limit: u32,
    pub nsfw: bool,
    /// Set only on the automatic text companion of a voice or stage channel (the voice channel's id).
    /// Clients never set it: companions are created and maintained by the state machine.
    pub attached_to: Option<ChannelId>,
    /// How long a message lives in this channel, in seconds, before the server deletes it; 0 for ever. Otherwise between
    /// `EXPIRE_MIN_SECS` (a minute) and `EXPIRE_LIMIT_SECS` (six months, not included). A reported message lives twice as long, and a pinned one does not expire.
    pub expire_secs: u32,
}

/// The id of a voice or stage channel's attached text channel. Derived, so every client and the server
/// agree on it without an extra event: `SHA-256("RFC0001 voice-text" || voice_id)[..16]`.
pub fn companion_id(voice: &ChannelId) -> ChannelId {
    let h = cryptiom_crypto_suite::hash::sha256_parts(&[b"RFC0001 voice-text", voice.as_bytes()]);
    ChannelId::from_bytes(cryptiom_core::prefix(&h))
}

impl Channel {
    /// The attached text channel a voice or stage channel must have: same audience, history policy,
    /// slow mode, category and order, so whoever can see the call can see its chat.
    pub fn companion(&self) -> Option<Channel> {
        self.kind.is_voice().then(|| Channel {
            id: companion_id(&self.id),
            meta: self.meta.clone(),
            kind: ChannelKind::Text,
            overwrites: self.overwrites.clone(),
            history: self.history,
            slow_mode_secs: self.slow_mode_secs,
            parent: self.parent,
            position: self.position,
            user_limit: 0,
            nsfw: self.nsfw,
            attached_to: Some(self.id),
            expire_secs: self.expire_secs,
        })
    }
}

fn perms(v: u64, key: u64) -> Result<Permissions, WireError> {
    Permissions::from_wire(v).ok_or(WireError::Field { key, expected: "known permission bits" })
}

impl Role {
    /// Given to everyone who is admitted, so nobody waits for a role to get a name color and the rights it carries.
    pub const DEFAULT: u32 = 1;

    pub fn is_default(&self) -> bool {
        self.flags & Self::DEFAULT != 0
    }

    pub(crate) fn to_value(&self) -> Value {
        let o = Obj::new().put(0, self.id).put(1, self.meta.as_slice()).put(2, self.permissions.bits()).put(3, self.position);
        // Left out when empty, so a role without flags encodes exactly as it always did.
        if self.flags == 0 { o } else { o.put(4, self.flags) }.build()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, WireError> {
        let r = Reader::new(v, &[0, 1, 2, 3, 4])?;
        Ok(Self {
            id: r.bytes_n(0)?,
            meta: r.bytes(1)?.to_vec(),
            permissions: perms(r.u64(2)?, 2)?,
            position: u32::try_from(r.u64(3)?).map_err(|_| WireError::Field { key: 3, expected: "a u32" })?,
            flags: u32::try_from(r.opt_u64(4)?.unwrap_or(0)).map_err(|_| WireError::Field { key: 4, expected: "a u32" })?,
        })
    }
}

impl Overwrite {
    fn to_value(self) -> Value {
        let o = match self.target {
            OverwriteTarget::Everyone => Obj::new().put(0, 0u64),
            OverwriteTarget::Role(id) => Obj::new().put(0, 1u64).put(1, id),
            OverwriteTarget::Member(a) => Obj::new().put(0, 2u64).put(1, account_to_value(&a)),
        };
        o.put(2, self.allow.bits()).put(3, self.deny.bits()).build()
    }

    fn from_value(v: &Value) -> Result<Self, WireError> {
        let r = Reader::new(v, &[0, 1, 2, 3])?;
        let target = match r.u64(0)? {
            0 => OverwriteTarget::Everyone,
            1 => OverwriteTarget::Role(r.bytes_n(1)?),
            2 => OverwriteTarget::Member(account_from_value(r.req(1)?, 1)?),
            _ => return Err(WireError::Field { key: 0, expected: "a known overwrite target" }),
        };
        Ok(Self { target, allow: perms(r.u64(2)?, 2)?, deny: perms(r.u64(3)?, 3)? })
    }
}

impl Channel {
    pub(crate) fn to_value(&self) -> Value {
        let (h, days) = match self.history {
            HistoryPolicy::FromJoin => (0u64, 0u32),
            HistoryPolicy::Shareable => (1, 0),
            HistoryPolicy::Bounded { days } => (2, days),
        };
        Obj::new()
            .put(0, self.id.as_bytes())
            .put(1, self.meta.as_slice())
            .put(2, self.kind as u8)
            .put(3, Value::Array(self.overwrites.iter().map(|o| o.to_value()).collect()))
            .put(4, h)
            .put(5, days)
            .put(6, self.slow_mode_secs)
            .put_opt(7, self.parent.map(|p| p.as_bytes().to_vec()))
            .put(8, self.position)
            .put(9, self.user_limit)
            .put(10, self.nsfw)
            .put_opt(11, self.attached_to.map(|p| p.as_bytes().to_vec()))
            // Only when set, so a channel that never expires has the same bytes (and the same signed event) as before this existed.
            .put_opt(12, (self.expire_secs != 0).then_some(self.expire_secs))
            .build()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, WireError> {
        let r = Reader::new(v, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])?;
        let u32f = |k| u32::try_from(r.u64(k)?).map_err(|_| WireError::Field { key: k, expected: "a u32" });
        Ok(Self {
            id: ChannelId::from_bytes(r.bytes_n(0)?),
            meta: r.bytes(1)?.to_vec(),
            kind: match r.u64(2)? {
                0 => ChannelKind::Text,
                1 => ChannelKind::Voice,
                2 => ChannelKind::Stage,
                3 => ChannelKind::Category,
                4 => ChannelKind::Announcement,
                5 => ChannelKind::Forum,
                _ => return Err(WireError::Field { key: 2, expected: "a known channel kind" }),
            },
            overwrites: r.array(3)?.iter().map(Overwrite::from_value).collect::<Result<_, _>>()?,
            history: match r.u64(4)? {
                // The day count only means something for Bounded; anything else must carry 0, or one
                // history policy would have two encodings.
                0 | 1 if r.u64(5)? != 0 => return Err(WireError::Field { key: 5, expected: "0 unless the history policy is bounded" }),
                0 => HistoryPolicy::FromJoin,
                1 => HistoryPolicy::Shareable,
                2 => HistoryPolicy::Bounded { days: u32f(5)? },
                _ => return Err(WireError::Field { key: 4, expected: "a known history policy" }),
            },
            slow_mode_secs: u32f(6)?,
            parent: r.opt_bytes_n(7)?.map(ChannelId::from_bytes),
            position: r.opt_u64(8)?.map_or(Ok(0), |n| u32::try_from(n).map_err(|_| WireError::Field { key: 8, expected: "a u32" }))?,
            user_limit: r.opt_u64(9)?.map_or(Ok(0), |n| u32::try_from(n).map_err(|_| WireError::Field { key: 9, expected: "a u32" }))?,
            nsfw: match r.get(10) {
                None => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => return Err(WireError::Field { key: 10, expected: "a boolean" }),
            },
            attached_to: r.opt_bytes_n(11)?.map(ChannelId::from_bytes),
            expire_secs: r.opt_u64(12)?.map_or(Ok(0), |n| u32::try_from(n).ok().filter(|n| *n != 0).ok_or(WireError::Field { key: 12, expected: "a nonzero u32 (it is left out for never)" }))?,
        })
    }
}

pub type WebhookId = [u8; 16];

/// An incoming webhook (RFC 0001 section 18.2, as amended): a way for a script to post plain text into one
/// channel. It is not an account and has no certificates, so what it posts is unsigned, unencrypted and
/// shown as unverified. The log holds only the SHA-256 of the secret token; the token itself goes to
/// whoever created the webhook and never into the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Webhook {
    pub id: WebhookId,
    pub channel_id: ChannelId,
    /// Shown beside its posts. Plaintext, like channel names.
    pub name: String,
    pub token_hash: [u8; 32],
}

pub use cryptiom_constants::shared::guild_state::model::MAX_WEBHOOK_NAME;

impl Webhook {
    pub(crate) fn to_value(&self) -> Value {
        Obj::new().put(0, self.id).put(1, self.channel_id.as_bytes()).put(2, self.name.as_str()).put(3, self.token_hash).build()
    }

    pub(crate) fn from_value(v: &Value) -> Result<Self, WireError> {
        let r = Reader::new(v, &[0, 1, 2, 3])?;
        let name = r.text(2)?.to_owned();
        if name.is_empty() || name.chars().count() > MAX_WEBHOOK_NAME {
            return Err(WireError::Field { key: 2, expected: "a name of 1 to 80 characters" });
        }
        Ok(Self { id: r.bytes_n(0)?, channel_id: ChannelId::from_bytes(r.bytes_n(1)?), name, token_hash: r.bytes_n(3)? })
    }
}

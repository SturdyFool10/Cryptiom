//! Guild events (RFC 0001 section 9.1).
//!
//! The author supplies `seq` and `prev_hash`, and both are covered by the author's signature, so an
//! event is valid for exactly one position in the log. A stale submission gets `STATE_CONFLICT`
//! and the author rebuilds it on the new head.

use cryptiom_core::{AccountRef, ChannelId, DeviceId, Head, UtcMicros};
use cryptiom_crypto_suite::SuiteId;
use cryptiom_crypto_suite::hash::sha256;
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_invites::{Invite, InviteId};
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, Value, WireError, account_from_value, account_to_value, cbor, head_from_value, head_to_value};

use crate::error::GuildError;
use crate::model::{Channel, EventId, Expression, ExpressionId, Role, RoleId, ScheduledEvent, Webhook, WebhookId};
use crate::perms::Permissions;

pub use cryptiom_constants::shared::guild_state::event::MAX_QUESTIONS;
pub use cryptiom_constants::shared::guild_state::event::MAX_QUESTION_BYTES;
pub use cryptiom_constants::shared::guild_state::event::MAX_ANSWER_BYTES;

fn texts_value(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| Value::Text(s.clone())).collect())
}

fn texts_from(items: &[Value], key: u64) -> Result<Vec<String>, GuildError> {
    if items.len() > MAX_QUESTIONS {
        return Err(WireError::Field { key, expected: "at most 10 texts" }.into());
    }
    items.iter().map(|v| v.as_text().map(str::to_owned).ok_or(WireError::Field { key, expected: "text" }.into())).collect()
}

pub use cryptiom_constants::shared::guild_state::event::MAX_NICKNAME_CHARS;

pub use cryptiom_constants::shared::guild_state::event::MAX_TIMED_ROLES;

pub use cryptiom_constants::shared::guild_state::event::MAX_MOVE_LOG;
pub use cryptiom_constants::shared::guild_state::event::MAX_MOVE_LINK;
pub use cryptiom_constants::shared::guild_state::event::MAX_FALLBACKS;
pub use cryptiom_constants::shared::guild_state::event::{MAX_NAME_WRAPS, MAX_NAME_WRAP_BYTES};
use cryptiom_constants::shared::guild_state::event::MAX_EVENT_LEN;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventBody {
    GuildCreate { guild_id: cryptiom_core::GuildId, meta: Vec<u8>, min_suite: SuiteId, everyone_permissions: u64 },
    RoleUpsert { role: Role },
    RoleDelete { role_id: RoleId },
    RoleAssign { target: AccountRef, role_id: RoleId },
    RoleUnassign { target: AccountRef, role_id: RoleId },
    ChannelUpsert { channel: Channel },
    ChannelDelete { channel_id: ChannelId },
    InviteCreate { invite: Box<Invite> },
    InviteRevoke { invite_id: InviteId },
    /// The joiner's encoded device certificates and the account log head they were verified against.
    /// `answers` are the applicant's replies to the guild's application questions (the guild server can read them: they are part of the log).
    /// `answers` are sealed (each `sealed:` and text) when `wraps` is not empty: the key they are sealed under, copied to each device of the members who may review applications,
    /// so the guild's server stores them without being able to read them.
    JoinRequest { invite_id: InviteId, account_log_head: Head, certs: Vec<Vec<u8>>, answers: Vec<String>, wraps: Vec<NameWrap> },
    /// Reveals the invite secret so every client can check it against the invite's hash.
    Admission { invite_id: InviteId, secret: [u8; 32] },
    AdmissionApprove { target: AccountRef, invite_id: Option<InviteId> },
    Leave,
    Remove { target: AccountRef },
    Ban { target: AccountRef },
    Unban { target: AccountRef },
    /// A removal that proves the keys were rotated first: for every channel the target could view, the
    /// remover has already committed the shard epoch listed here (RFC 0001 section 9.5). The state machine
    /// refuses it otherwise, so access is only ever cut after the keys have moved on.
    RemoveRotated { target: AccountRef, rotations: Vec<(ChannelId, u64)> },
    BanRotated { target: AccountRef, rotations: Vec<(ChannelId, u64)> },
    OwnershipTransfer { new_owner: AccountRef },
    SettingsUpdate { meta: Vec<u8> },
    MinSuiteRaise { suite: SuiteId },
    /// `root_key` is the shard's per-epoch HPKE public key, derived by every shard member from the MLS
    /// exporter; a distributor seals the new channel secret to it (RFC 0001 section 10.3).
    ShardCommit { channel_id: ChannelId, shard_id: u32, shard_epoch: u64, tree_hash: [u8; 32], ces_commit: Option<[u8; 32]>, root_key: Option<[u8; 32]> },
    /// Lets a script post plain, unverified text into one channel (RFC 0001 section 18.2, as amended).
    WebhookCreate { webhook: Webhook },
    WebhookRevoke { webhook_id: WebhookId },
    /// Re-orders and re-parents channels in one step (drag and drop in the channel list): each entry gives a channel's new
    /// category and place in it. Checked as a whole; nothing changes unless every move is allowed.
    ChannelsMove { moves: Vec<ChannelMove> },
    /// A member's public persona for this guild. Opaque to the state machine; signed as part of this event.
    PersonaUpdate { meta: Vec<u8> },
    /// Changes what one member may do until `until`, then changes back by itself: a timeout is a grant that denies sending, reacting and
    /// speaking; a temporary role is one that adds the role. Taking away needs `MODERATE_MEMBERS`, giving needs `MANAGE_ROLES` and
    /// only what the author holds and outranks. At most 28 days.
    TimedGrant { target: AccountRef, until: UtcMicros, allow: Permissions, deny: Permissions, add_roles: Vec<RoleId>, remove_roles: Vec<RoleId> },
    /// Ends every temporary change on a member now.
    TimedClear { target: AccountRef },
    /// Sets the questions someone answers when they apply to join with an invite that needs approval. Empty is no questions.
    ApplicationForm { questions: Vec<String> },
    /// Sets how a member is called in this guild (empty clears it). Your own needs CHANGE_NICKNAME; someone else's MANAGE_NICKNAMES and a
    /// higher rank.
    NicknameSet { target: AccountRef, nickname: String },
    /// The key that names (the guild's, its channels' and its roles') are sealed under, held by members and not by the server: key epoch `epoch`, with its ring of
    /// keys (this epoch's and every earlier one) sealed to each listed device. The next epoch (a rotation, when someone leaves or is removed) needs the right to
    /// moderate, or that a device that left still holds the current one; the current epoch again only adds copies for devices that lack one.
    NameKey { epoch: u32, wraps: Vec<NameWrap> },
    /// Records which account key log is yours (its genesis hash), once, so a later move can be checked without the old server.
    ArkPin { genesis: [u8; 32] },
    /// Taken by the NEW account: `from` has moved here, shown by `log`, the encoded events of its account key log, whose genesis is
    /// the one `from` pinned and whose last move points at the author. Everything that was `from`'s becomes the author's.
    AccountMove { from: AccountRef, log: Vec<Vec<u8>> },
    /// Plans an event, or changes one that exists (same id).
    EventUpsert { event: ScheduledEvent },
    EventDelete { event_id: EventId },
    /// Says whether you are interested in (going to) an event.
    EventInterest { event_id: EventId, interested: bool },
    /// Adds a custom emoji or a soundboard sound, or changes one that exists (same id).
    ExpressionUpsert { expression: Expression },
    ExpressionDelete { expression_id: ExpressionId },
    /// The guild now lives on another guild server: `to` is that server's link (its address and key, as an enrollment) and `installation` the key it will answer with.
    /// Needs ADMINISTRATOR. The old server then takes nothing new (it still answers reads and the export of the guild), and members' computers follow the link once the
    /// new server has the log up to this event. The latest such event wins, so a guild can move again.
    /// `renumbered`: the new server did not get the old one's numbering (the guild was put back up from a member's copy, with no messages on the server), so every computer
    /// starts reading from the beginning there.
    GuildMoved { to: String, installation: [u8; 32], renumbered: bool },
    /// Where the guild is to be put back up if its server goes away: up to four server links, in the order to try. Needs ADMINISTRATOR. The latest such event is the list.
    /// A member's computer that finds the server gone looks at these; an administrator's computer that finds it gone for long enough puts the guild up on the first that
    /// answers, and says so in the log (`GuildMoved`).
    GuildFallbacks { links: Vec<String> },
    /// Turns an application down: it leaves the queue and the person may apply again.
    JoinReject { target: AccountRef },
}

pub use cryptiom_constants::shared::guild_state::event::MAX_CHANNEL_MOVES;

/// Where one channel goes: under `parent` (a category) or at the top level, at `position` among its siblings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelMove {
    pub channel_id: ChannelId,
    pub parent: Option<ChannelId>,
    pub position: u32,
}

use cryptiom_constants::shared::guild_state::event::MAX_ROTATIONS;

fn rotations_value(r: &[(ChannelId, u64)]) -> Value {
    Value::Array(r.iter().map(|(c, e)| Obj::new().put(0, c.as_bytes()).put(1, *e).build()).collect())
}

fn rotations_from(items: &[Value]) -> Result<Vec<(ChannelId, u64)>, GuildError> {
    if items.len() > MAX_ROTATIONS {
        return Err(WireError::Field { key: 2, expected: "at most 1000 rotations" }.into());
    }
    items
        .iter()
        .map(|i| {
            let rr = Reader::new(i, &[0, 1])?;
            Ok((ChannelId::from_bytes(rr.bytes_n(0)?), rr.u64(1)?))
        })
        .collect()
}

/// One device's copy of the name key ring, sealed to the device's HPKE key by whoever made it. The account is stated so the rules can tell a copy for a member from a
/// copy for someone who left; it is not proof of anything, and a copy that does not open is simply not used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameWrap {
    pub account: AccountRef,
    pub device: DeviceId,
    pub enc: [u8; 32],
    pub sealed: Vec<u8>,
}

impl NameWrap {
    fn to_value(&self) -> Value {
        Obj::new().put(0, account_to_value(&self.account)).put(1, self.device.as_bytes()).put(2, self.enc).put(3, self.sealed.as_slice()).build()
    }

    fn from_value(v: &Value) -> Result<Self, GuildError> {
        let r = Reader::new(v, &[0, 1, 2, 3])?;
        let sealed = r.bytes(3)?;
        if sealed.len() > MAX_NAME_WRAP_BYTES {
            return Err(WireError::Field { key: 3, expected: "a sealed key ring of reasonable size" }.into());
        }
        Ok(Self { account: account_from_value(r.req(0)?, 0)?, device: DeviceId::from_bytes(r.bytes_n(1)?), enc: r.bytes_n(2)?, sealed: sealed.to_vec() })
    }
}

impl EventBody {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::GuildCreate { .. } => "guild_create",
            Self::RoleUpsert { .. } => "role_upsert",
            Self::RoleDelete { .. } => "role_delete",
            Self::RoleAssign { .. } => "role_assign",
            Self::RoleUnassign { .. } => "role_unassign",
            Self::ChannelUpsert { .. } => "channel_upsert",
            Self::ChannelDelete { .. } => "channel_delete",
            Self::InviteCreate { .. } => "invite_create",
            Self::InviteRevoke { .. } => "invite_revoke",
            Self::JoinRequest { .. } => "join_request",
            Self::Admission { .. } => "admission",
            Self::AdmissionApprove { .. } => "admission_approve",
            Self::Leave => "leave",
            Self::Remove { .. } => "remove",
            Self::Ban { .. } => "ban",
            Self::Unban { .. } => "unban",
            Self::RemoveRotated { .. } => "remove_rotated",
            Self::BanRotated { .. } => "ban_rotated",
            Self::OwnershipTransfer { .. } => "ownership_transfer",
            Self::SettingsUpdate { .. } => "settings_update",
            Self::MinSuiteRaise { .. } => "min_suite_raise",
            Self::ShardCommit { .. } => "shard_commit",
            Self::WebhookCreate { .. } => "webhook_create",
            Self::WebhookRevoke { .. } => "webhook_revoke",
            Self::ChannelsMove { .. } => "channels_move",
            Self::PersonaUpdate { .. } => "persona_update",
            Self::TimedGrant { .. } => "timed_grant",
            Self::TimedClear { .. } => "timed_clear",
            Self::ApplicationForm { .. } => "application_form",
            Self::JoinReject { .. } => "join_reject",
            Self::NicknameSet { .. } => "nickname_set",
            Self::ArkPin { .. } => "ark_pin",
            Self::NameKey { .. } => "name_key",
            Self::AccountMove { .. } => "account_move",
            Self::EventUpsert { .. } => "event_upsert",
            Self::EventDelete { .. } => "event_delete",
            Self::EventInterest { .. } => "event_interest",
            Self::ExpressionUpsert { .. } => "expression_upsert",
            Self::ExpressionDelete { .. } => "expression_delete",
            Self::GuildMoved { .. } => "guild_moved",
            Self::GuildFallbacks { .. } => "guild_fallbacks",
        }
    }

    fn to_value(&self) -> Value {
        let k = |n: u64| Obj::new().put(0, n);
        match self {
            Self::GuildCreate { guild_id, meta, min_suite, everyone_permissions } => {
                k(0).put(1, guild_id.as_bytes()).put(2, meta.as_slice()).put(3, min_suite.as_u16()).put(4, *everyone_permissions)
            }
            Self::RoleUpsert { role } => k(1).put(1, role.to_value()),
            Self::RoleDelete { role_id } => k(2).put(1, role_id),
            Self::RoleAssign { target, role_id } => k(3).put(1, account_to_value(target)).put(2, role_id),
            Self::RoleUnassign { target, role_id } => k(4).put(1, account_to_value(target)).put(2, role_id),
            Self::ChannelUpsert { channel } => k(5).put(1, channel.to_value()),
            Self::ChannelDelete { channel_id } => k(6).put(1, channel_id.as_bytes()),
            Self::InviteCreate { invite } => k(7).put(1, invite.to_value()),
            Self::InviteRevoke { invite_id } => k(8).put(1, invite_id.0),
            Self::JoinRequest { invite_id, account_log_head, certs, answers, wraps } => {
                let o = k(9).put(1, invite_id.0).put(2, head_to_value(account_log_head)).put(3, Value::Array(certs.iter().map(|c| Value::Bytes(c.clone())).collect()));
                // Left out when there are none, so a request without answers encodes as it always did.
                let o = if answers.is_empty() { o } else { o.put(4, texts_value(answers)) };
                if wraps.is_empty() { o } else { o.put(5, Value::Array(wraps.iter().map(NameWrap::to_value).collect())) }
            }
            Self::Admission { invite_id, secret } => k(10).put(1, invite_id.0).put(2, secret),
            Self::AdmissionApprove { target, invite_id } => k(11).put(1, account_to_value(target)).put_opt(2, invite_id.map(|i| i.0)),
            Self::Leave => k(12),
            Self::Remove { target } => k(13).put(1, account_to_value(target)),
            Self::Ban { target } => k(14).put(1, account_to_value(target)),
            Self::Unban { target } => k(15).put(1, account_to_value(target)),
            Self::RemoveRotated { target, rotations } => k(20).put(1, account_to_value(target)).put(2, rotations_value(rotations)),
            Self::BanRotated { target, rotations } => k(21).put(1, account_to_value(target)).put(2, rotations_value(rotations)),
            Self::OwnershipTransfer { new_owner } => k(16).put(1, account_to_value(new_owner)),
            Self::SettingsUpdate { meta } => k(17).put(1, meta.as_slice()),
            Self::MinSuiteRaise { suite } => k(18).put(1, suite.as_u16()),
            Self::ShardCommit { channel_id, shard_id, shard_epoch, tree_hash, ces_commit, root_key } => k(19)
                .put(1, channel_id.as_bytes())
                .put(2, *shard_id)
                .put(3, *shard_epoch)
                .put(4, tree_hash)
                .put_opt(5, ces_commit.as_ref().map(|c| c.to_vec()))
                .put_opt(6, root_key.as_ref().map(|c| c.to_vec())),
            Self::WebhookCreate { webhook } => k(22).put(1, webhook.to_value()),
            Self::WebhookRevoke { webhook_id } => k(23).put(1, webhook_id),
            Self::ChannelsMove { moves } => k(24).put(
                1,
                Value::Array(moves.iter().map(|m| Obj::new().put(0, m.channel_id.as_bytes()).put_opt(1, m.parent.map(|p| p.as_bytes().to_vec())).put(2, m.position).build()).collect()),
            ),
            Self::PersonaUpdate { meta } => k(25).put(1, meta.as_slice()),
            Self::TimedGrant { target, until, allow, deny, add_roles, remove_roles } => k(26)
                .put(1, account_to_value(target))
                .put_int(2, until.as_unix_micros())
                .put(3, allow.bits())
                .put(4, deny.bits())
                .put(5, Value::Array(add_roles.iter().map(|r| Value::Bytes(r.to_vec())).collect()))
                .put(6, Value::Array(remove_roles.iter().map(|r| Value::Bytes(r.to_vec())).collect())),
            Self::TimedClear { target } => k(27).put(1, account_to_value(target)),
            Self::ApplicationForm { questions } => k(28).put(1, texts_value(questions)),
            Self::JoinReject { target } => k(29).put(1, account_to_value(target)),
            Self::EventUpsert { event } => k(31).put(1, event.to_value()),
            Self::EventDelete { event_id } => k(32).put(1, event_id),
            Self::EventInterest { event_id, interested } => k(33).put(1, event_id).put(2, *interested),
            Self::ExpressionUpsert { expression } => k(34).put(1, expression.to_value()),
            Self::ExpressionDelete { expression_id } => k(35).put(1, expression_id),
            Self::ArkPin { genesis } => k(36).put(1, genesis),
            // `renumbered` is left out when it is not set, so a move encodes as it always did.
            Self::GuildMoved { to, installation, renumbered } => {
                let o = k(39).put(1, to.as_str()).put(2, installation);
                if *renumbered { o.put(3, true) } else { o }
            }
            Self::GuildFallbacks { links } => k(40).put(1, texts_value(links)),
            Self::NameKey { epoch, wraps } => k(38).put(1, u64::from(*epoch)).put(2, Value::Array(wraps.iter().map(NameWrap::to_value).collect())),
            Self::AccountMove { from, log } => k(37).put(1, account_to_value(from)).put(2, Value::Array(log.iter().map(|e| Value::Bytes(e.clone())).collect())),
            Self::NicknameSet { target, nickname } => k(30).put(1, account_to_value(target)).put(2, nickname.as_str()),
        }
        .build()
    }

    fn from_value(v: &Value) -> Result<Self, GuildError> {
        let body = Self::decode_fields(v)?;
        // Keys this kind of event does not use are refused rather than dropped: otherwise two different byte strings would stand for one event.
        if body.to_value() != *v {
            return Err(WireError::Field { key: 0, expected: "exactly the keys this kind of event has" }.into());
        }
        Ok(body)
    }

    fn decode_fields(v: &Value) -> Result<Self, GuildError> {
        let r = Reader::new(v, &[0, 1, 2, 3, 4, 5, 6])?;
        let acct = |k| account_from_value(r.req(k)?, k);
        let suite = |k| -> Result<SuiteId, GuildError> {
            let id = u16::try_from(r.u64(k)?).map_err(|_| WireError::Field { key: k, expected: "a u16 suite id" })?;
            SuiteId::from_u16(id).map_err(|_| GuildError::Wire(WireError::Field { key: k, expected: "a supported suite" }))
        };
        Ok(match r.u64(0)? {
            0 => Self::GuildCreate {
                guild_id: cryptiom_core::GuildId::from_bytes(r.bytes_n(1)?),
                meta: r.bytes(2)?.to_vec(),
                min_suite: suite(3)?,
                everyone_permissions: r.u64(4)?,
            },
            1 => Self::RoleUpsert { role: Role::from_value(r.req(1)?)? },
            2 => Self::RoleDelete { role_id: r.bytes_n(1)? },
            3 => Self::RoleAssign { target: acct(1)?, role_id: r.bytes_n(2)? },
            4 => Self::RoleUnassign { target: acct(1)?, role_id: r.bytes_n(2)? },
            5 => Self::ChannelUpsert { channel: Channel::from_value(r.req(1)?)? },
            6 => Self::ChannelDelete { channel_id: ChannelId::from_bytes(r.bytes_n(1)?) },
            7 => Self::InviteCreate { invite: Box::new(Invite::from_value(r.req(1)?).map_err(|_| WireError::Field { key: 1, expected: "a valid invite" })?) },
            8 => Self::InviteRevoke { invite_id: InviteId(r.bytes_n(1)?) },
            9 => Self::JoinRequest {
                invite_id: InviteId(r.bytes_n(1)?),
                account_log_head: head_from_value(r.req(2)?, 2)?,
                certs: r
                    .array(3)?
                    .iter()
                    .map(|c| c.as_bytes().map(<[u8]>::to_vec).ok_or(WireError::Field { key: 3, expected: "certificate bytes" }))
                    .collect::<Result<_, _>>()?,
                answers: match r.get(4) {
                    Some(_) => texts_from(r.array(4)?, 4)?,
                    None => vec![],
                },
                wraps: match r.get(5) {
                    Some(_) => {
                        let items = r.array(5)?;
                        if items.len() > MAX_NAME_WRAPS {
                            return Err(WireError::Field { key: 5, expected: "at most 48 sealed keys" }.into());
                        }
                        items.iter().map(NameWrap::from_value).collect::<Result<_, GuildError>>()?
                    }
                    None => vec![],
                },
            },
            10 => Self::Admission { invite_id: InviteId(r.bytes_n(1)?), secret: r.bytes_n(2)? },
            11 => Self::AdmissionApprove { target: acct(1)?, invite_id: r.opt_bytes_n(2)?.map(InviteId) },
            12 => Self::Leave,
            13 => Self::Remove { target: acct(1)? },
            14 => Self::Ban { target: acct(1)? },
            15 => Self::Unban { target: acct(1)? },
            20 => Self::RemoveRotated { target: acct(1)?, rotations: rotations_from(r.array(2)?)? },
            21 => Self::BanRotated { target: acct(1)?, rotations: rotations_from(r.array(2)?)? },
            16 => Self::OwnershipTransfer { new_owner: acct(1)? },
            17 => Self::SettingsUpdate { meta: r.bytes(1)?.to_vec() },
            18 => Self::MinSuiteRaise { suite: suite(1)? },
            19 => Self::ShardCommit {
                channel_id: ChannelId::from_bytes(r.bytes_n(1)?),
                shard_id: u32::try_from(r.u64(2)?).map_err(|_| WireError::Field { key: 2, expected: "a u32" })?,
                shard_epoch: r.u64(3)?,
                tree_hash: r.bytes_n(4)?,
                ces_commit: r.opt_bytes_n(5)?,
                root_key: r.opt_bytes_n(6)?,
            },
            22 => Self::WebhookCreate { webhook: Webhook::from_value(r.req(1)?)? },
            23 => Self::WebhookRevoke { webhook_id: r.bytes_n(1)? },
            24 => {
                let items = r.array(1)?;
                if items.len() > MAX_CHANNEL_MOVES {
                    return Err(WireError::Field { key: 1, expected: "at most 500 channel moves" }.into());
                }
                Self::ChannelsMove {
                    moves: items
                        .iter()
                        .map(|i| {
                            let mr = Reader::new(i, &[0, 1, 2])?;
                            Ok(ChannelMove {
                                channel_id: ChannelId::from_bytes(mr.bytes_n(0)?),
                                parent: mr.opt_bytes_n(1)?.map(ChannelId::from_bytes),
                                position: u32::try_from(mr.u64(2)?).map_err(|_| WireError::Field { key: 2, expected: "a u32" })?,
                            })
                        })
                        .collect::<Result<_, GuildError>>()?,
                }
            }
            25 => {
                let meta = r.bytes(1)?.to_vec();
                if meta.len() > 4096 {
                    return Err(WireError::Field { key: 1, expected: "at most 4096 persona bytes" }.into());
                }
                Self::PersonaUpdate { meta }
            }
            26 => {
                let ids = |k: u64| -> Result<Vec<RoleId>, GuildError> {
                    let items = r.array(k)?;
                    if items.len() > MAX_TIMED_ROLES {
                        return Err(WireError::Field { key: k, expected: "at most 16 roles" }.into());
                    }
                    items.iter().map(|v| v.as_bytes().and_then(|b| <[u8; 16]>::try_from(b).ok()).ok_or(WireError::Field { key: k, expected: "role ids" }.into())).collect()
                };
                let bits = |k: u64| Permissions::from_wire(r.u64(k)?).ok_or(WireError::Field { key: k, expected: "known permission bits" });
                Self::TimedGrant { target: acct(1)?, until: UtcMicros::from_unix_micros(r.i64(2)?), allow: bits(3)?, deny: bits(4)?, add_roles: ids(5)?, remove_roles: ids(6)? }
            }
            27 => Self::TimedClear { target: acct(1)? },
            28 => Self::ApplicationForm { questions: texts_from(r.array(1)?, 1)? },
            29 => Self::JoinReject { target: acct(1)? },
            31 => Self::EventUpsert { event: ScheduledEvent::from_value(r.req(1)?)? },
            32 => Self::EventDelete { event_id: r.bytes_n(1)? },
            33 => Self::EventInterest { event_id: r.bytes_n(1)?, interested: r.bool(2)? },
            34 => Self::ExpressionUpsert { expression: Expression::from_value(r.req(1)?)? },
            35 => Self::ExpressionDelete { expression_id: r.bytes_n(1)? },
            36 => Self::ArkPin { genesis: r.bytes_n(1)? },
            39 => {
                let to = r.text(1)?;
                if to.is_empty() || to.len() > MAX_MOVE_LINK {
                    return Err(WireError::Field { key: 1, expected: "a server link of reasonable length" }.into());
                }
                Self::GuildMoved { to: to.to_owned(), installation: r.bytes_n(2)?, renumbered: r.get(3).is_some() && r.bool(3)? }
            }
            40 => {
                let items = r.array(1)?;
                if items.len() > MAX_FALLBACKS {
                    return Err(WireError::Field { key: 1, expected: "at most four server links" }.into());
                }
                let links = texts_from(items, 1)?;
                if links.iter().any(|l| l.is_empty() || l.len() > MAX_MOVE_LINK) {
                    return Err(WireError::Field { key: 1, expected: "server links of reasonable length" }.into());
                }
                Self::GuildFallbacks { links }
            }
            38 => {
                let items = r.array(2)?;
                if items.is_empty() || items.len() > MAX_NAME_WRAPS {
                    return Err(WireError::Field { key: 2, expected: "between one and 48 sealed keys" }.into());
                }
                Self::NameKey { epoch: u32::try_from(r.u64(1)?).map_err(|_| WireError::Field { key: 1, expected: "a key epoch" })?, wraps: items.iter().map(NameWrap::from_value).collect::<Result<_, GuildError>>()? }
            }
            37 => {
                let items = r.array(2)?;
                if items.len() > MAX_MOVE_LOG {
                    return Err(WireError::Field { key: 2, expected: "a reasonably short account log" }.into());
                }
                let log = items.iter().map(|v| v.as_bytes().map(<[u8]>::to_vec).ok_or(WireError::Field { key: 2, expected: "log events" }.into())).collect::<Result<_, GuildError>>()?;
                Self::AccountMove { from: acct(1)?, log }
            }
            30 => Self::NicknameSet { target: acct(1)?, nickname: r.text(2)?.to_owned() },
            _ => return Err(WireError::Field { key: 0, expected: "a known event kind" }.into()),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuildEvent {
    pub seq: u64,
    pub prev_hash: [u8; 32],
    pub author: AccountRef,
    pub device: DeviceId,
    pub client_sent_at: UtcMicros,
    pub body: EventBody,
    pub sig: [u8; 64],
    ext: Vec<(Value, Value)>,
}

impl GuildEvent {
    const KEYS: &'static [u64] = &[0, 1, 2, 3, 4, 5, 6];

    /// Builds and signs an event on top of `head` (`None` for the genesis event).
    pub fn new(
        device_key: &SigningKey,
        author: AccountRef,
        head: Option<Head>,
        client_sent_at: UtcMicros,
        body: EventBody,
    ) -> Self {
        let mut ev = Self {
            seq: head.map_or(0, |h| h.seq + 1),
            prev_hash: head.map_or([0; 32], |h| h.hash),
            author,
            device: device_key.verifying_key().device_id(),
            client_sent_at,
            body,
            sig: [0; 64],
            ext: vec![],
        };
        ev.sig = device_key.sign(V, Label::GuildEvent, &ev.signing_body()).to_bytes();
        ev
    }

    fn unsigned(&self) -> Obj {
        Obj::new()
            .put(0, self.seq)
            .put(1, self.prev_hash)
            .put(2, account_to_value(&self.author))
            .put(3, self.device.as_bytes())
            .put_int(4, self.client_sent_at.as_unix_micros())
            .put(5, self.body.to_value())
            .ext(&self.ext)
    }

    fn signing_body(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().build())
    }

    pub fn to_value(&self) -> Value {
        self.unsigned().put(6, self.sig).build()
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&self.to_value())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, GuildError> {
        let v = cbor::decode(bytes, cbor::Limits::new(MAX_EVENT_LEN)).map_err(WireError::from)?;
        let r = Reader::new(&v, Self::KEYS)?;
        Ok(Self {
            seq: r.u64(0)?,
            prev_hash: r.bytes_n(1)?,
            author: account_from_value(r.req(2)?, 2)?,
            device: DeviceId::from_bytes(r.bytes_n(3)?),
            client_sent_at: UtcMicros::from_unix_micros(r.i64(4)?),
            body: EventBody::from_value(r.req(5)?)?,
            sig: r.bytes_n(6)?,
            ext: r.ext(Self::KEYS),
        })
    }

    /// The hash the next event must carry as `prev_hash`.
    pub fn hash(&self) -> [u8; 32] {
        sha256(&self.encode())
    }

    pub fn head(&self) -> Head {
        Head::new(self.seq, self.hash())
    }

    pub(crate) fn verify_signature(&self, key: &VerifyingKey) -> Result<(), GuildError> {
        key.verify(V, Label::GuildEvent, &self.signing_body(), &Signature::from_bytes(self.sig)).map_err(|_| GuildError::InvalidSignature)
    }
}

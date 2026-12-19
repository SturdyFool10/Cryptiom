//! Guild state and the event validity rule (RFC 0001 sections 9.1, 9.2, 9.4, 9.5).
//!
//! An event is valid only if its author held the required permission in the state produced by
//! events `0..seq-1` and the event obeys the role hierarchy. The same code runs in the server (to
//! reject) and in every client (to refuse to trust a server that accepted something invalid).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use cryptiom_account_keys::{AccountKeyLog, LogEvent};

use cryptiom_core::{AccountRef, ChannelId, DeviceId, GuildId, Head, UtcMicros};

use cryptiom_crypto_suite::SuiteId;

use cryptiom_crypto_suite::sign::VerifyingKey;

use cryptiom_invites::{Invite, InviteId, InviteSecret};

use crate::error::GuildError;

use crate::event::{EventBody, GuildEvent, MAX_ANSWER_BYTES, MAX_NAME_WRAPS, MAX_NICKNAME_CHARS, MAX_QUESTIONS, MAX_QUESTION_BYTES, NameWrap};

use cryptiom_constants::shared::guild_state::event::MAX_NAME_WRAPS_PER_DEVICE;

use cryptiom_constants::shared::guild_state::state::MAX_TIMED_MICROS;

use cryptiom_constants::shared::guild_state::state::MAX_TIMED_PER_MEMBER;

use crate::model::{Channel, ChannelKind, EventId, Expression, ExpressionId, MAX_EVENTS, MAX_EVENT_DESCRIPTION, MAX_EVENT_TITLE, OverwriteTarget, Role, RoleId, ScheduledEvent, TimedGrant, Webhook, WebhookId};

use crate::perms::Permissions;

/// Where a guild moved to (see `EventBody::GuildMoved`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MovedTo {
    /// The new server's link.
    pub to: String,
    /// The key the new server answers with.
    pub installation: [u8; 32],
    /// The sequence of the event that said so: the new server must hold the log up to it before anyone goes there.
    pub seq: u64,
    /// The new server restarts the numbering of messages and handshakes (see `EventBody::GuildMoved`).
    pub renumbered: bool,
}

#[derive(Clone, Debug)]
pub struct GuildState {
    guild_id: GuildId,
    owner: AccountRef,
    meta: Vec<u8>,
    min_suite: SuiteId,
    roles: BTreeMap<RoleId, Role>,
    channels: BTreeMap<ChannelId, Channel>,
    members: BTreeMap<AccountRef, BTreeSet<RoleId>>,
    banned: BTreeSet<AccountRef>,
    invites: BTreeMap<InviteId, InviteRecord>,
    pending: BTreeSet<(AccountRef, InviteId)>,
    /// What each applicant answered.
    answers: BTreeMap<AccountRef, Vec<String>>,
    /// For sealed answers: the key they are sealed under, copied to the devices of those who may review them.
    answer_wraps: BTreeMap<AccountRef, Vec<NameWrap>>,
    /// The questions an applicant is asked.
    questions: Vec<String>,
    /// Planned events, and who is interested in each.
    events: BTreeMap<EventId, (ScheduledEvent, AccountRef)>,
    interest: BTreeMap<EventId, BTreeSet<AccountRef>>,
    /// Custom emoji and sounds, each with who added it. Any number.
    expressions: BTreeMap<ExpressionId, (Expression, AccountRef)>,
    /// How members are called in this guild, where they have a nickname.
    nicknames: BTreeMap<AccountRef, String>,
    admissions: Vec<AdmissionRecord>,
    shards: BTreeMap<(ChannelId, u32), ShardRecord>,
    webhooks: BTreeMap<WebhookId, WebhookRecord>,
    /// Public, member-authored persona metadata, scoped to this guild.
    personas: BTreeMap<AccountRef, Vec<u8>>,
    /// Timeouts and other changes that end by themselves.
    timed: BTreeMap<AccountRef, Vec<TimedGrant>>,
    /// While an event is being checked, the time it claims: what is "now" for the rules, so replaying a log gives the same answer
    /// whenever it is replayed. At other times the clock decides.
    clock: Option<UtcMicros>,
    /// Which account key log each member said is theirs (its genesis hash), taken once.
    pins: BTreeMap<AccountRef, [u8; 32]>,
    /// Where the guild moved to, if it did: the server's link and key, and the sequence of the event that said so.
    moved_to: Option<MovedTo>,
    /// The standby servers the guild listed, in the order to try.
    fallbacks: Vec<String>,
    /// Accounts that moved to another identity server, so old mentions and names still resolve.
    moved: BTreeMap<AccountRef, AccountRef>,
    /// The epoch of the key names are sealed under (0: none yet, names are plain), who holds a copy of it, and the copies themselves by device.
    name_epoch: u32,
    name_holders: BTreeSet<AccountRef>,
    name_wraps: BTreeMap<DeviceId, Vec<NameWrap>>,
    head: Head,
}

impl GuildState {
    /// Starts a guild from its `guild_create` event. The author becomes the owner, the root of all authority.
    pub fn genesis(ev: &GuildEvent, keys: &dyn DeviceKeys) -> Result<Self, GuildError> {
        let EventBody::GuildCreate { guild_id, meta, min_suite, everyone_permissions } = &ev.body else {
            return Err(GuildError::NotGenesis);
        };
        if ev.seq != 0 || ev.prev_hash != [0; 32] {
            return Err(GuildError::BadSeq { expected: 0 });
        }
        match keys.device_key(&ev.author, &ev.device) {
            Some(key) => ev.verify_signature(&key)?,
            None if keys.trusts_unknown() => {}
            None => return Err(GuildError::UnknownDevice),
        }
        let everyone = Role {
            id: *guild_id.as_bytes(),
            meta: vec![],
            permissions: Permissions::from_wire(*everyone_permissions).ok_or(GuildError::Conflict("unknown permission bits"))?,
            position: 0,
            flags: 0,
        };
        Ok(Self {
            guild_id: *guild_id,
            owner: ev.author,
            meta: meta.clone(),
            min_suite: *min_suite,
            roles: BTreeMap::from([(everyone.id, everyone)]),
            channels: BTreeMap::new(),
            members: BTreeMap::from([(ev.author, BTreeSet::new())]),
            banned: BTreeSet::new(),
            invites: BTreeMap::new(),
            pending: BTreeSet::new(),
            answers: BTreeMap::new(),
            answer_wraps: BTreeMap::new(),
            questions: vec![],
            nicknames: BTreeMap::new(),
            events: BTreeMap::new(),
            expressions: BTreeMap::new(),
            interest: BTreeMap::new(),
            admissions: vec![],
            shards: BTreeMap::new(),
            webhooks: BTreeMap::new(),
            personas: BTreeMap::new(),
            timed: BTreeMap::new(),
            pins: BTreeMap::new(),
            moved: BTreeMap::new(),
            moved_to: None,
            fallbacks: Vec::new(),
            name_epoch: 0,
            name_holders: BTreeSet::new(),
            name_wraps: BTreeMap::new(),
            clock: None,
            head: ev.head(),
        })
    }

    /// Replays a whole log, verifying every event.
    pub fn from_log<'a>(events: impl IntoIterator<Item = &'a GuildEvent>, keys: &dyn DeviceKeys) -> Result<Self, GuildError> {
        let mut it = events.into_iter();
        let mut state = Self::genesis(it.next().ok_or(GuildError::NotGenesis)?, keys)?;
        for ev in it {
            state.apply(ev, keys)?;
        }
        Ok(state)
    }

    // ---- the validity rule -----------------------------------------------------------------

    /// Validates `ev` against the current state and applies it. On error the state is unchanged.
    pub fn apply(&mut self, ev: &GuildEvent, keys: &dyn DeviceKeys) -> Result<(), GuildError> {
        if ev.seq != self.head.seq + 1 {
            return Err(GuildError::BadSeq { expected: self.head.seq + 1 });
        }
        if ev.prev_hash != self.head.hash {
            return Err(GuildError::BadPrevHash);
        }
        match keys.device_key(&ev.author, &ev.device) {
            Some(key) => ev.verify_signature(&key)?,
            None if keys.trusts_unknown() => {}
            None => return Err(GuildError::UnknownDevice),
        }

        let mut next = self.clone();
        next.clock = Some(ev.client_sent_at);
        next.validate_and_apply(ev, keys)?;
        next.clock = None;
        next.head = ev.head();
        *self = next;
        Ok(())
    }
}

mod apply;
mod membership;
mod permissions;
mod queries;
mod records;
mod rotation;

pub use self::records::*;

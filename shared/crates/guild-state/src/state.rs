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
use crate::event::{EventBody, GuildEvent, MAX_ANSWER_BYTES, MAX_NICKNAME_CHARS, MAX_QUESTIONS, MAX_QUESTION_BYTES};

use cryptiom_constants::shared::guild_state::state::MAX_TIMED_MICROS;
use cryptiom_constants::shared::guild_state::state::MAX_TIMED_PER_MEMBER;
use crate::model::{Channel, ChannelKind, EventId, Expression, ExpressionId, MAX_EVENTS, MAX_EVENT_DESCRIPTION, MAX_EVENT_TITLE, OverwriteTarget, Role, RoleId, ScheduledEvent, TimedGrant, Webhook, WebhookId};
use crate::perms::Permissions;

/// Resolves an author's device key. The caller has already verified the device certificate chain
/// against the author's Account Key Log; this crate only checks that the event matches the key.
pub trait DeviceKeys {
    fn device_key(&self, account: &AccountRef, device: &DeviceId) -> Option<VerifyingKey>;
}

/// A simple in-memory resolver, used by tests and by clients that cache verified keys.
#[derive(Default)]
pub struct MapKeys(pub HashMap<(AccountRef, DeviceId), VerifyingKey>);

impl MapKeys {
    pub fn insert(&mut self, account: AccountRef, key: VerifyingKey) {
        self.0.insert((account, key.device_id()), key);
    }
}

impl DeviceKeys for MapKeys {
    fn device_key(&self, account: &AccountRef, device: &DeviceId) -> Option<VerifyingKey> {
        self.0.get(&(*account, *device)).copied()
    }
}

#[derive(Clone, Debug)]
pub struct InviteRecord {
    pub invite: Invite,
    pub revoked: bool,
    /// Admissions through this invite; every client counts them, so a server cannot exceed `max_uses` unnoticed.
    pub uses: u64,
}

/// An incoming webhook as the log has left it. Revoking keeps the record, so the history stays explainable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookRecord {
    pub webhook: Webhook,
    pub created_by: AccountRef,
    pub revoked: bool,
}

/// Public record of who joined, how, and when (RFC 0001 section 9.4: admissions are visible).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionRecord {
    pub account: AccountRef,
    pub invite: Option<InviteId>,
    pub admitted_by: AccountRef,
    pub seq: u64,
    pub at: UtcMicros,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardRecord {
    pub shard_epoch: u64,
    pub tree_hash: [u8; 32],
    pub ces_commit: Option<[u8; 32]>,
    pub root_key: Option<[u8; 32]>,
    pub committed_by: AccountRef,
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
    /// Accounts that moved to another identity server, so old mentions and names still resolve.
    moved: BTreeMap<AccountRef, AccountRef>,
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
        let key = keys.device_key(&ev.author, &ev.device).ok_or(GuildError::UnknownDevice)?;
        ev.verify_signature(&key)?;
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

    // ---- queries ---------------------------------------------------------------------------

    pub fn guild_id(&self) -> GuildId {
        self.guild_id
    }
    pub fn owner(&self) -> &AccountRef {
        &self.owner
    }
    pub fn head(&self) -> Head {
        self.head
    }
    pub fn min_suite(&self) -> SuiteId {
        self.min_suite
    }
    pub fn meta(&self) -> &[u8] {
        &self.meta
    }
    /// A bare `remove`/`ban` is only valid when there are no keys to rotate (the target can view no channel that
    /// has a key schedule). Otherwise the rotated forms are the only way to cut someone's access, so access can
    /// never be cut before the keys have moved on.
    fn refuse_unrotated(&self, target: &AccountRef) -> Result<(), GuildError> {
        let has_keys = self.shards.keys().any(|(c, shard)| *shard == 0 && self.channels.contains_key(c) && self.permissions_in(target, c).contains(Permissions::VIEW_CHANNEL));
        if has_keys { Err(GuildError::Conflict("use remove_rotated or ban_rotated: the keys must be rotated before access is cut")) } else { Ok(()) }
    }

    /// A removal must follow a key rotation: for every channel with a key schedule that `target` can view,
    /// the remover committed exactly the listed (current) shard epoch, and nothing listed is stale or invented.
    fn check_rotations(&self, author: &AccountRef, target: &AccountRef, rotations: &[(ChannelId, u64)]) -> Result<(), GuildError> {
        const MSG: &str = "a removal must follow a key rotation by the remover for every channel the target could view";
        for (channel, rec) in self.shards.iter().filter(|((_, shard), _)| *shard == 0).map(|((c, _), r)| (c, r)) {
            let listed = rotations.iter().find(|(c, _)| c == channel);
            let viewable = self.channels.contains_key(channel) && self.permissions_in(target, channel).contains(Permissions::VIEW_CHANNEL);
            match listed {
                Some((_, epoch)) if *epoch == rec.shard_epoch && rec.committed_by == *author => {}
                Some(_) => return Err(GuildError::Conflict(MSG)),
                None if viewable => return Err(GuildError::Conflict(MSG)),
                None => {}
            }
        }
        // Nothing listed for a channel that has no key schedule.
        if rotations.iter().any(|(c, _)| !self.shards.contains_key(&(*c, 0))) {
            return Err(GuildError::Conflict(MSG));
        }
        Ok(())
    }

    pub fn is_member(&self, a: &AccountRef) -> bool {
        self.members.contains_key(a)
    }
    pub fn is_banned(&self, a: &AccountRef) -> bool {
        self.banned.contains(a)
    }
    pub fn members(&self) -> impl Iterator<Item = &AccountRef> {
        self.members.keys()
    }
    pub fn member_roles(&self, a: &AccountRef) -> Option<&BTreeSet<RoleId>> {
        self.members.get(a)
    }
    /// Public persona metadata published by this member in this guild.
    pub fn persona(&self, a: &AccountRef) -> Option<&[u8]> {
        self.personas.get(a).map(Vec::as_slice)
    }
    pub fn roles(&self) -> impl Iterator<Item = &Role> {
        self.roles.values()
    }
    pub fn banned(&self) -> impl Iterator<Item = &AccountRef> {
        self.banned.iter()
    }
    pub fn role(&self, id: &RoleId) -> Option<&Role> {
        self.roles.get(id)
    }
    pub fn channel(&self, id: &ChannelId) -> Option<&Channel> {
        self.channels.get(id)
    }
    pub fn channels(&self) -> impl Iterator<Item = &Channel> {
        self.channels.values()
    }
    pub fn invite(&self, id: &InviteId) -> Option<&InviteRecord> {
        self.invites.get(id)
    }
    pub fn invites(&self) -> impl Iterator<Item = &InviteRecord> {
        self.invites.values()
    }
    pub fn webhook(&self, id: &WebhookId) -> Option<&WebhookRecord> {
        self.webhooks.get(id)
    }
    pub fn webhooks(&self) -> impl Iterator<Item = &WebhookRecord> {
        self.webhooks.values()
    }
    /// Every custom emoji and sound, by name within each kind, with who added it.
    pub fn expressions(&self) -> Vec<(&Expression, &AccountRef)> {
        let mut all: Vec<_> = self.expressions.values().map(|(e, c)| (e, c)).collect();
        all.sort_by_key(|(e, _)| (e.kind as u8, e.name.to_ascii_lowercase(), e.id));
        all
    }
    /// The expression with this file hash, if any (the server hands a file out only if the guild's record names it).
    pub fn expression_by_hash(&self, hash: &[u8; 32]) -> Option<&Expression> {
        self.expressions.values().map(|(e, _)| e).find(|e| e.hash == *hash)
    }
    /// Planned events, soonest first, with who made each.
    pub fn events(&self) -> Vec<(&ScheduledEvent, &AccountRef)> {
        let mut all: Vec<_> = self.events.values().map(|(e, c)| (e, c)).collect();
        all.sort_by_key(|(e, _)| (e.starts_at, e.id));
        all
    }
    /// Who is interested in an event.
    pub fn event_interest(&self, id: &EventId) -> impl Iterator<Item = &AccountRef> {
        self.interest.get(id).into_iter().flatten()
    }
    /// Where an account lives now: itself, or the account it moved to (following a chain of moves).
    pub fn resolve(&self, a: &AccountRef) -> AccountRef {
        let mut at = *a;
        for _ in 0..self.moved.len() + 1 {
            match self.moved.get(&at) {
                Some(next) => at = *next,
                None => break,
            }
        }
        at
    }
    /// Every account that moved here from elsewhere, with where it went.
    pub fn moves(&self) -> impl Iterator<Item = (&AccountRef, &AccountRef)> {
        self.moved.iter()
    }
    /// The account key log this member pinned, if they did.
    pub fn pin(&self, a: &AccountRef) -> Option<&[u8; 32]> {
        self.pins.get(a)
    }
    /// How this member is called in the guild, if they have a nickname.
    pub fn nickname(&self, a: &AccountRef) -> Option<&str> {
        self.nicknames.get(a).map(String::as_str)
    }
    /// The questions an applicant answers.
    pub fn application_questions(&self) -> &[String] {
        &self.questions
    }
    /// Who has applied and is waiting, with the invite they used and what they answered.
    pub fn applications(&self) -> impl Iterator<Item = (&AccountRef, &InviteId, &[String])> {
        self.pending.iter().map(|(a, i)| (a, i, self.answers.get(a).map_or(&[][..], Vec::as_slice)))
    }
    pub fn admissions(&self) -> &[AdmissionRecord] {
        &self.admissions
    }
    pub fn shard(&self, channel: &ChannelId, shard_id: u32) -> Option<&ShardRecord> {
        self.shards.get(&(*channel, shard_id))
    }
    /// The `@everyone` role, which `guild_create` always makes (its id is the guild's id).
    pub fn everyone_role(&self) -> Option<&Role> {
        self.roles.get(self.guild_id.as_bytes())
    }

    /// This state looked at as of another moment: what timed changes are still running then.
    pub fn as_of(&self, at: UtcMicros) -> Self {
        Self { clock: Some(at), ..self.clone() }
    }

    fn now(&self) -> UtcMicros {
        self.clock.unwrap_or_else(UtcMicros::now)
    }

    /// The timed changes on `who` that have not run out.
    pub fn timed_grants(&self, who: &AccountRef) -> impl Iterator<Item = &TimedGrant> {
        let now = self.now();
        self.timed.get(who).into_iter().flatten().filter(move |g| g.until > now)
    }

    /// Whether `who` is under a timeout right now (something is denied to them for a while), and until when.
    pub fn timed_out_until(&self, who: &AccountRef) -> Option<UtcMicros> {
        self.timed_grants(who).filter(|g| !g.deny.is_empty() || !g.remove_roles.is_empty()).map(|g| g.until).max()
    }

    /// The roles `who` holds now: the ones they were given, plus what temporary changes add, minus what they take away.
    pub fn effective_roles(&self, who: &AccountRef) -> Option<BTreeSet<RoleId>> {
        let mut roles = self.members.get(who)?.clone();
        for g in self.timed_grants(who) {
            roles.extend(g.add_roles.iter().copied().filter(|id| self.roles.contains_key(id)));
            for id in &g.remove_roles {
                roles.remove(id);
            }
        }
        Some(roles)
    }

    fn timed_deny(&self, who: &AccountRef) -> Permissions {
        self.timed_grants(who).fold(Permissions::empty(), |p, g| p | g.deny)
    }

    /// Guild-wide permissions: `@everyone`, plus assigned roles. The owner and ADMINISTRATOR hold everything.
    pub fn base_permissions(&self, who: &AccountRef) -> Permissions {
        if *who == self.owner {
            return Permissions::all();
        }
        let Some(assigned) = self.effective_roles(who) else { return Permissions::empty() };
        // Fail closed: if the role were ever missing, @everyone would grant nothing.
        let mut p = self.everyone_role().map_or(Permissions::empty(), |r| r.permissions);
        for r in assigned.iter().filter_map(|id| self.roles.get(id)) {
            p |= r.permissions;
        }
        for g in self.timed_grants(who) {
            p |= g.allow;
        }
        if p.contains(Permissions::ADMINISTRATOR) { Permissions::all() } else { p - self.timed_deny(who) }
    }

    /// Permissions in one channel: base, then the channel's own overwrites in the RFC's order (everyone deny/allow, roles' denies then allows, member
    /// deny/allow). Administrators are not subject to overwrites.
    ///
    /// A category is a template for the channels under it, not a layer over them: what a channel under it has is its own overwrites (copied from the category
    /// when it was made, or when it was synced with it), so a channel can drop what the category grants. The one thing a category decides itself is whether its
    /// channels can be seen: someone who cannot view the category cannot view anything in it, whatever the channel says.
    pub fn permissions_in(&self, who: &AccountRef, channel: &ChannelId) -> Permissions {
        let base = self.base_permissions(who);
        if base.contains(Permissions::ADMINISTRATOR) {
            return base;
        }
        let (Some(ch), Some(assigned)) = (self.channels.get(channel), self.effective_roles(who)) else { return base };
        let p = self.layer(who, &assigned, base, ch);
        // The category's own say over seeing what is in it.
        let hidden = ch.parent.and_then(|id| self.channels.get(&id)).is_some_and(|category| !self.layer(who, &assigned, base, category).contains(Permissions::VIEW_CHANNEL));
        // A timeout holds whatever a channel would give back.
        (if hidden { p - Permissions::VIEW_CHANNEL } else { p }) - self.timed_deny(who)
    }

    /// `p` with one channel's overwrites applied: everyone's, then the roles `assigned`, then the member's own; in each step the denies, then the allows.
    fn layer(&self, who: &AccountRef, assigned: &BTreeSet<RoleId>, p: Permissions, layer: &Channel) -> Permissions {
        let mut p = p;
        let (mut everyone_deny, mut everyone_allow) = (Permissions::empty(), Permissions::empty());
        let (mut role_deny, mut role_allow) = (Permissions::empty(), Permissions::empty());
        let (mut member_deny, mut member_allow) = (Permissions::empty(), Permissions::empty());
        for o in &layer.overwrites {
            match o.target {
                OverwriteTarget::Everyone => (everyone_deny, everyone_allow) = (everyone_deny | o.deny, everyone_allow | o.allow),
                OverwriteTarget::Role(id) if assigned.contains(&id) => (role_deny, role_allow) = (role_deny | o.deny, role_allow | o.allow),
                OverwriteTarget::Member(a) if a == *who => (member_deny, member_allow) = (member_deny | o.deny, member_allow | o.allow),
                _ => {}
            }
        }
        for (deny, allow) in [(everyone_deny, everyone_allow), (role_deny, role_allow), (member_deny, member_allow)] {
            p = (p - deny) | allow;
        }
        p
    }

    /// Hierarchy rank: the owner outranks every role, then the highest assigned role position.
    pub fn rank(&self, who: &AccountRef) -> u64 {
        if *who == self.owner {
            return u64::MAX;
        }
        self.members.get(who).map_or(0, |assigned| assigned.iter().filter_map(|id| self.roles.get(id)).map(|r| r.position as u64).max().unwrap_or(0))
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
        let key = keys.device_key(&ev.author, &ev.device).ok_or(GuildError::UnknownDevice)?;
        ev.verify_signature(&key)?;

        let mut next = self.clone();
        next.clock = Some(ev.client_sent_at);
        next.validate_and_apply(ev, keys)?;
        next.clock = None;
        next.head = ev.head();
        *self = next;
        Ok(())
    }

    fn require(&self, who: &AccountRef, p: Permissions) -> Result<(), GuildError> {
        if self.base_permissions(who).contains(p) { Ok(()) } else { Err(GuildError::MissingPermission(p)) }
    }

    /// `Manage Channels` as it applies to one existing channel or category (its own and its category's overwrites count).
    fn require_manage_in(&self, who: &AccountRef, channel: Option<&ChannelId>) -> Result<(), GuildError> {
        let held = match channel {
            // What a category grants for managing channels covers the channels in it, which carry their own permissions.
            Some(id) => self.permissions_in(who, id) | self.channels.get(id).and_then(|c| c.parent).map_or(Permissions::empty(), |category| self.permissions_in(who, &category)),
            None => self.base_permissions(who),
        };
        if held.contains(Permissions::MANAGE_CHANNELS) { Ok(()) } else { Err(GuildError::MissingPermission(Permissions::MANAGE_CHANNELS)) }
    }

    /// `Manage Channels` for putting something under `parent` (a category), or at the top level when there is none. A parent
    /// that does not exist is refused by the caller's own checks; here it simply counts as no permission.
    fn require_manage_under(&self, who: &AccountRef, parent: Option<&ChannelId>) -> Result<(), GuildError> {
        match parent {
            Some(p) if !self.channels.contains_key(p) => Err(GuildError::NotFound("parent category")),
            other => self.require_manage_in(who, other),
        }
    }

    fn require_member(&self, who: &AccountRef) -> Result<(), GuildError> {
        if self.members.contains_key(who) { Ok(()) } else { Err(GuildError::NotMember) }
    }

    /// A role may be used by `author` only if it ranks below their highest role and grants nothing they lack.
    fn check_grantable_role(&self, author: &AccountRef, role: &Role) -> Result<(), GuildError> {
        if role.id == *self.guild_id.as_bytes() {
            return Err(GuildError::Hierarchy("@everyone cannot be assigned"));
        }
        if (role.position as u64) >= self.rank(author) {
            return Err(GuildError::Hierarchy("role does not rank below the author's highest role"));
        }
        if !self.base_permissions(author).contains(role.permissions) {
            return Err(GuildError::CannotGrant);
        }
        Ok(())
    }

    fn check_outranks(&self, author: &AccountRef, target: &AccountRef) -> Result<(), GuildError> {
        if *target == self.owner {
            return Err(GuildError::OwnerRestricted);
        }
        if self.rank(target) >= self.rank(author) {
            return Err(GuildError::Hierarchy("target does not rank below the author"));
        }
        Ok(())
    }

    fn admit(&mut self, who: AccountRef, invite: Option<InviteId>, by: AccountRef, ev: &GuildEvent) {
        let roles: BTreeSet<RoleId> = invite
            .and_then(|id| self.invites.get(&id))
            .map(|r| r.invite.roles.iter().copied().filter(|id| self.roles.contains_key(id)).collect())
            .unwrap_or_default();
        // Everyone who comes in gets the roles marked as default, as well as any the invite carries.
        let mut roles = roles;
        roles.extend(self.roles.values().filter(|r| r.is_default()).map(|r| r.id));
        self.members.insert(who, roles);
        if let Some(r) = invite.and_then(|id| self.invites.get_mut(&id)) {
            r.uses += 1;
        }
        self.pending.retain(|(a, _)| *a != who);
        self.answers.remove(&who);
        self.admissions.push(AdmissionRecord { account: who, invite, admitted_by: by, seq: ev.seq, at: ev.client_sent_at });
    }

    /// Everything that was `from`'s becomes `to`'s: membership with its roles, nickname, grants, overwrites, authorship, interest.
    fn rehome(&mut self, from: &AccountRef, to: &AccountRef) {
        let swap = |a: &mut AccountRef| {
            if a == from {
                *a = *to;
            }
        };
        fn rekey<V>(m: &mut BTreeMap<AccountRef, V>, from: &AccountRef, to: &AccountRef) {
            if let Some(v) = m.remove(from) {
                m.insert(*to, v);
            }
        }
        swap(&mut self.owner);
        rekey(&mut self.members, from, to);
        rekey(&mut self.answers, from, to);
        rekey(&mut self.nicknames, from, to);
        rekey(&mut self.personas, from, to);
        rekey(&mut self.timed, from, to);
        rekey(&mut self.pins, from, to);
        self.pending = std::mem::take(&mut self.pending).into_iter().map(|(mut a, i)| (if a == *from { a = *to; a } else { a }, i)).collect();
        for (_, by) in self.events.values_mut() {
            swap(by);
        }
        for (_, by) in self.expressions.values_mut() {
            swap(by);
        }
        for people in self.interest.values_mut() {
            if people.remove(from) {
                people.insert(*to);
            }
        }
        for grants in self.timed.values_mut() {
            grants.iter_mut().for_each(|g| swap(&mut g.by));
        }
        for ch in self.channels.values_mut() {
            for o in &mut ch.overwrites {
                if o.target == OverwriteTarget::Member(*from) {
                    o.target = OverwriteTarget::Member(*to);
                }
            }
        }
        for rec in &mut self.admissions {
            swap(&mut rec.account);
            swap(&mut rec.admitted_by);
        }
        for w in self.webhooks.values_mut() {
            swap(&mut w.created_by);
        }
        for s in self.shards.values_mut() {
            swap(&mut s.committed_by);
        }
        self.moved.insert(*from, *to);
    }

    fn remove_member(&mut self, who: &AccountRef) {
        self.members.remove(who);
        self.personas.remove(who);
        self.timed.remove(who);
        self.pending.retain(|(a, _)| a != who);
        self.answers.remove(who);
        self.nicknames.remove(who);
        for people in self.interest.values_mut() {
            people.remove(who);
        }
    }

    fn validate_and_apply(&mut self, ev: &GuildEvent, keys: &dyn DeviceKeys) -> Result<(), GuildError> {
        let author = ev.author;
        // Events by someone who is not (yet) a member: only these two may do that.
        if matches!(ev.body, EventBody::JoinRequest { .. } | EventBody::Admission { .. } | EventBody::AccountMove { .. }) {
            if self.members.contains_key(&author) {
                return Err(GuildError::AlreadyMember);
            }
            if self.banned.contains(&author) {
                return Err(GuildError::Banned);
            }
        } else {
            self.require_member(&author)?;
        }

        match &ev.body {
            EventBody::GuildCreate { .. } => return Err(GuildError::Conflict("guild_create is only valid as the first event")),

            EventBody::PersonaUpdate { meta } => {
                if meta.len() > 4096 {
                    return Err(GuildError::Conflict("persona metadata is too large"));
                }
                if meta.is_empty() {
                    self.personas.remove(&author);
                } else {
                    self.personas.insert(author, meta.clone());
                }
            }

            EventBody::RoleUpsert { role } => {
                self.require(&author, Permissions::MANAGE_ROLES)?;
                if !self.base_permissions(&author).contains(role.permissions) {
                    return Err(GuildError::CannotGrant);
                }
                if role.flags & !Role::DEFAULT != 0 {
                    return Err(GuildError::Conflict("unknown role flags"));
                }
                if role.id == *self.guild_id.as_bytes() {
                    if role.flags != 0 {
                        return Err(GuildError::Conflict("@everyone cannot be a default role: it already applies to everyone"));
                    }
                    if role.position != 0 {
                        return Err(GuildError::Hierarchy("@everyone stays at position 0"));
                    }
                } else {
                    if (role.position as u64) >= self.rank(&author) {
                        return Err(GuildError::Hierarchy("new position must be below the author's highest role"));
                    }
                    if self.roles.get(&role.id).is_some_and(|existing| (existing.position as u64) >= self.rank(&author)) {
                        return Err(GuildError::Hierarchy("cannot edit a role that does not rank below the author"));
                    }
                }
                self.roles.insert(role.id, role.clone());
            }
            EventBody::RoleDelete { role_id } => {
                self.require(&author, Permissions::MANAGE_ROLES)?;
                let role = self.roles.get(role_id).ok_or(GuildError::NotFound("role"))?;
                if *role_id == *self.guild_id.as_bytes() {
                    return Err(GuildError::Hierarchy("@everyone cannot be deleted"));
                }
                if (role.position as u64) >= self.rank(&author) {
                    return Err(GuildError::Hierarchy("role does not rank below the author's highest role"));
                }
                self.roles.remove(role_id);
                self.members.values_mut().for_each(|r| {
                    r.remove(role_id);
                });
            }
            EventBody::RoleAssign { target, role_id } => {
                self.require(&author, Permissions::MANAGE_ROLES)?;
                let role = self.roles.get(role_id).ok_or(GuildError::NotFound("role"))?;
                self.check_grantable_role(&author, role)?;
                self.members.get_mut(target).ok_or(GuildError::TargetNotMember)?.insert(*role_id);
            }
            EventBody::RoleUnassign { target, role_id } => {
                self.require(&author, Permissions::MANAGE_ROLES)?;
                let role = self.roles.get(role_id).ok_or(GuildError::NotFound("role"))?;
                if (role.position as u64) >= self.rank(&author) {
                    return Err(GuildError::Hierarchy("role does not rank below the author's highest role"));
                }
                self.members.get_mut(target).ok_or(GuildError::TargetNotMember)?.remove(role_id);
            }

            EventBody::TimedGrant { target, until, allow, deny, add_roles, remove_roles } => {
                let now = ev.client_sent_at;
                if *until <= now || until.as_unix_micros() - now.as_unix_micros() > MAX_TIMED_MICROS {
                    return Err(GuildError::Conflict("a timed change must end in the future, within 28 days"));
                }
                if *target == self.owner {
                    return Err(GuildError::OwnerRestricted);
                }
                self.require_member_target(target)?;
                self.check_outranks(&author, target)?;
                let takes = !deny.is_empty() || !remove_roles.is_empty();
                let gives = !allow.is_empty() || !add_roles.is_empty();
                if !takes && !gives {
                    return Err(GuildError::Conflict("a timed change must change something"));
                }
                if takes {
                    self.require(&author, Permissions::MODERATE_MEMBERS)?;
                    // As on Discord, an administrator cannot be timed out.
                    if self.base_permissions(target).contains(Permissions::ADMINISTRATOR) {
                        return Err(GuildError::Hierarchy("an administrator cannot be timed out"));
                    }
                }
                if gives {
                    self.require(&author, Permissions::MANAGE_ROLES)?;
                    if !self.base_permissions(&author).contains(*allow) {
                        return Err(GuildError::CannotGrant);
                    }
                }
                for id in add_roles {
                    let role = self.roles.get(id).ok_or(GuildError::NotFound("role"))?;
                    self.check_grantable_role(&author, role)?;
                }
                for id in remove_roles {
                    let role = self.roles.get(id).ok_or(GuildError::NotFound("role"))?;
                    if *id == *self.guild_id.as_bytes() || (role.position as u64) >= self.rank(&author) {
                        return Err(GuildError::Hierarchy("role does not rank below the author's highest role"));
                    }
                }
                let list = self.timed.entry(*target).or_default();
                list.retain(|g| g.until > now);
                if list.len() >= MAX_TIMED_PER_MEMBER {
                    return Err(GuildError::Conflict("too many timed changes on this member; clear some first"));
                }
                list.push(TimedGrant { until: *until, allow: *allow, deny: *deny, add_roles: add_roles.clone(), remove_roles: remove_roles.clone(), by: author });
            }
            EventBody::TimedClear { target } => {
                let held = self.base_permissions(&author);
                if !held.intersects(Permissions::MODERATE_MEMBERS | Permissions::MANAGE_ROLES) {
                    return Err(GuildError::MissingPermission(Permissions::MODERATE_MEMBERS));
                }
                self.require_member_target(target)?;
                self.check_outranks(&author, target)?;
                self.timed.remove(target);
            }

            EventBody::ChannelUpsert { channel } => {
                // Managing channels is judged where the channel is (and where it is going): a category can grant it to people
                // who do not hold it server-wide, for the channels inside that category only.
                if let Some(existing) = self.channels.get(&channel.id) {
                    self.require_manage_in(&author, Some(&existing.id))?;
                }
                self.require_manage_under(&author, channel.parent.as_ref())?;
                let held = self.base_permissions(&author);
                if channel.overwrites.iter().any(|o| !held.contains(o.allow)) {
                    return Err(GuildError::CannotGrant);
                }
                // Companions are the state machine's to create; a client cannot forge or edit one.
                if channel.attached_to.is_some() || self.channels.get(&channel.id).is_some_and(|c| c.attached_to.is_some()) {
                    return Err(GuildError::Conflict("an attached text channel is managed through its voice channel"));
                }
                if self.channels.get(&channel.id).is_some_and(|c| c.kind != channel.kind) {
                    return Err(GuildError::Conflict("a channel's kind cannot change"));
                }
                if let Some(parent) = &channel.parent {
                    let p = self.channels.get(parent).ok_or(GuildError::NotFound("parent category"))?;
                    if p.kind != ChannelKind::Category || channel.kind == ChannelKind::Category {
                        return Err(GuildError::Conflict("the parent must be a category, and categories do not nest"));
                    }
                }
                if channel.user_limit != 0 && !channel.kind.is_voice() {
                    return Err(GuildError::Conflict("only voice and stage channels have a user limit"));
                }
                if channel.kind == ChannelKind::Category && channel.nsfw {
                    return Err(GuildError::Conflict("a category has no nsfw flag"));
                }
                if let Some(companion) = channel.companion() {
                    self.channels.insert(companion.id, companion);
                }
                self.channels.insert(channel.id, channel.clone());
            }
            EventBody::ChannelDelete { channel_id } => {
                self.require_manage_in(&author, self.channels.contains_key(channel_id).then_some(channel_id))?;
                let ch = self.channels.get(channel_id).ok_or(GuildError::NotFound("channel"))?.clone();
                if ch.attached_to.is_some() {
                    return Err(GuildError::Conflict("delete the voice channel; its attached text channel goes with it"));
                }
                let mut gone = vec![*channel_id];
                if ch.kind.is_voice() {
                    gone.push(super::model::companion_id(channel_id));
                }
                if ch.kind == ChannelKind::Category {
                    // Children (and companions) stay, un-categorised.
                    self.channels.values_mut().filter(|c| c.parent == Some(*channel_id)).for_each(|c| c.parent = None);
                }
                for id in &gone {
                    self.channels.remove(id);
                }
                self.shards.retain(|(c, _), _| !gone.contains(c));
                self.webhooks.values_mut().filter(|w| gone.contains(&w.webhook.channel_id)).for_each(|w| w.revoked = true);
            }

            EventBody::ChannelsMove { moves } => {
                if moves.is_empty() || moves.len() > crate::event::MAX_CHANNEL_MOVES {
                    return Err(GuildError::Conflict("a move lists between 1 and 500 channels"));
                }
                let mut seen = std::collections::HashSet::new();
                for m in moves {
                    if !seen.insert(m.channel_id) {
                        return Err(GuildError::Conflict("a channel is listed twice in one move"));
                    }
                    let ch = self.channels.get(&m.channel_id).ok_or(GuildError::NotFound("channel"))?;
                    if ch.attached_to.is_some() {
                        return Err(GuildError::Conflict("a voice channel's attached text channel moves with it"));
                    }
                    if let Some(parent) = &m.parent {
                        let p = self.channels.get(parent).ok_or(GuildError::NotFound("parent category"))?;
                        if p.kind != ChannelKind::Category || ch.kind == ChannelKind::Category {
                            return Err(GuildError::Conflict("the parent must be a category, and categories do not nest"));
                        }
                    }
                    // Allowed where it is now, and where it is going.
                    self.require_manage_in(&author, Some(&m.channel_id))?;
                    self.require_manage_under(&author, m.parent.as_ref())?;
                }
                for m in moves {
                    let companion = self.channels.get(&m.channel_id).filter(|c| c.kind.is_voice()).map(|_| super::model::companion_id(&m.channel_id));
                    for id in std::iter::once(m.channel_id).chain(companion) {
                        if let Some(c) = self.channels.get_mut(&id) {
                            c.parent = m.parent;
                            c.position = m.position;
                        }
                    }
                }
            }

            EventBody::InviteCreate { invite } => {
                self.require(&author, Permissions::CREATE_INVITE)?;
                if invite.issuer != author || invite.issuer_device != ev.device || invite.guild_id != self.guild_id {
                    return Err(GuildError::InvalidInvite("issuer or guild does not match the event"));
                }
                if self.invites.contains_key(&invite.invite_id) {
                    return Err(GuildError::InvalidInvite("duplicate invite id"));
                }
                if invite.expires_at <= ev.client_sent_at {
                    return Err(GuildError::InvalidInvite("already expired"));
                }
                let key = keys.device_key(&author, &ev.device).ok_or(GuildError::UnknownDevice)?;
                invite.verify_signature(&key).map_err(|_| GuildError::InvalidInvite("bad invite signature"))?;
                for id in &invite.roles {
                    let role = self.roles.get(id).ok_or(GuildError::InvalidInvite("unknown role"))?;
                    self.check_grantable_role(&author, role)?;
                }
                self.invites.insert(invite.invite_id, InviteRecord { invite: (**invite).clone(), revoked: false, uses: 0 });
            }
            EventBody::InviteRevoke { invite_id } => {
                let rec = self.invites.get(invite_id).ok_or(GuildError::NotFound("invite"))?;
                if self.resolve(&rec.invite.issuer) != author {
                    self.require(&author, Permissions::MANAGE_GUILD)?;
                }
                if let Some(rec) = self.invites.get_mut(invite_id) {
                    rec.revoked = true;
                }
            }

            EventBody::WebhookCreate { webhook } => {
                self.require(&author, Permissions::MANAGE_WEBHOOKS)?;
                if self.webhooks.contains_key(&webhook.id) {
                    return Err(GuildError::Conflict("duplicate webhook id"));
                }
                if !self.channels.get(&webhook.channel_id).is_some_and(|c| c.kind.carries_messages()) {
                    return Err(GuildError::Conflict("a webhook posts into a text channel"));
                }
                self.webhooks.insert(webhook.id, WebhookRecord { webhook: webhook.clone(), created_by: author, revoked: false });
            }
            EventBody::WebhookRevoke { webhook_id } => {
                let rec = self.webhooks.get(webhook_id).ok_or(GuildError::NotFound("webhook"))?;
                if rec.created_by != author {
                    self.require(&author, Permissions::MANAGE_WEBHOOKS)?;
                }
                if let Some(rec) = self.webhooks.get_mut(webhook_id) {
                    rec.revoked = true;
                }
            }

            EventBody::JoinRequest { invite_id, answers, .. } => {
                let rec = self.invites.get(invite_id).ok_or(GuildError::NotFound("invite"))?;
                self.check_invite_usable(rec, ev.client_sent_at)?;
                if answers.len() != self.questions.len() || answers.iter().any(|a| a.len() > MAX_ANSWER_BYTES) {
                    return Err(GuildError::Conflict("an application answers every question, briefly"));
                }
                // One application at a time: a new one replaces the old.
                self.pending.retain(|(a, _)| *a != author);
                self.pending.insert((author, *invite_id));
                self.answers.insert(author, answers.clone());
            }
            EventBody::ApplicationForm { questions } => {
                self.require(&author, Permissions::MANAGE_GUILD)?;
                if questions.len() > MAX_QUESTIONS || questions.iter().any(|q| q.is_empty() || q.len() > MAX_QUESTION_BYTES) {
                    return Err(GuildError::Conflict("up to ten questions, each short"));
                }
                self.questions = questions.clone();
            }
            EventBody::ArkPin { genesis } => {
                if self.pins.contains_key(&author) {
                    return Err(GuildError::Conflict("an account log is pinned once"));
                }
                self.pins.insert(author, *genesis);
            }
            EventBody::AccountMove { from, log } => {
                if !self.members.contains_key(from) {
                    return Err(GuildError::TargetNotMember);
                }
                let pinned = self.pins.get(from).ok_or(GuildError::Conflict("that member never pinned an account log, so a move cannot be checked"))?;
                let events = log.iter().map(|b| LogEvent::decode(b)).collect::<Result<Vec<_>, _>>().map_err(|_| GuildError::Conflict("the account log does not decode"))?;
                let proof = AccountKeyLog::from_events(events).map_err(|_| GuildError::Conflict("the account log does not verify"))?;
                if proof.genesis_hash() != *pinned {
                    return Err(GuildError::Conflict("that is not the account log the member pinned"));
                }
                if proof.moved_to() != Some(author) {
                    return Err(GuildError::Conflict("the account log does not say it moved to the author"));
                }
                self.rehome(from, &author);
            }
            EventBody::NicknameSet { target, nickname } => {
                self.require_member_target(target)?;
                if nickname.chars().count() > MAX_NICKNAME_CHARS || nickname.chars().any(char::is_control) || nickname.trim() != nickname {
                    return Err(GuildError::Conflict("a nickname is up to 32 characters, with no control characters or spaces at the ends"));
                }
                if *target == author {
                    self.require(&author, Permissions::CHANGE_NICKNAME)?;
                } else {
                    self.require(&author, Permissions::MANAGE_NICKNAMES)?;
                    self.check_outranks(&author, target)?;
                }
                if nickname.is_empty() {
                    self.nicknames.remove(target);
                } else {
                    self.nicknames.insert(*target, nickname.clone());
                }
            }
            EventBody::EventUpsert { event } => {
                let held = self.base_permissions(&author);
                if event.title.trim().is_empty() || event.title.chars().count() > MAX_EVENT_TITLE || event.description.chars().count() > MAX_EVENT_DESCRIPTION {
                    return Err(GuildError::Conflict("an event has a title and a short description"));
                }
                if event.channel.is_some_and(|c| !self.channels.get(&c).is_some_and(|ch| ch.kind.carries_messages())) {
                    return Err(GuildError::NotFound("channel"));
                }
                if event.ends_at.as_unix_micros() != 0 && event.ends_at <= event.starts_at {
                    return Err(GuildError::Conflict("an event ends after it starts"));
                }
                match self.events.get(&event.id) {
                    Some((_, creator)) => {
                        if !(held.contains(Permissions::MANAGE_EVENTS) || (*creator == author && held.contains(Permissions::CREATE_EVENTS))) {
                            return Err(GuildError::MissingPermission(Permissions::MANAGE_EVENTS));
                        }
                    }
                    None => {
                        if !held.intersects(Permissions::CREATE_EVENTS | Permissions::MANAGE_EVENTS) {
                            return Err(GuildError::MissingPermission(Permissions::CREATE_EVENTS));
                        }
                        if self.events.len() >= MAX_EVENTS {
                            return Err(GuildError::Conflict("too many events: delete some first"));
                        }
                    }
                }
                let creator = self.events.get(&event.id).map_or(author, |(_, c)| *c);
                self.events.insert(event.id, (event.clone(), creator));
            }
            EventBody::ExpressionUpsert { expression } => {
                let held = self.base_permissions(&author);
                if !Expression::valid_name(&expression.name) || !Expression::valid_media(expression.kind, &expression.media_type) || expression.size == 0 {
                    return Err(GuildError::Conflict("an emoji or sound has a name of 2 to 32 letters, digits or underscores, a fitting file type and a file"));
                }
                if self.expressions.values().any(|(e, _)| e.id != expression.id && e.kind == expression.kind && e.name.eq_ignore_ascii_case(&expression.name)) {
                    return Err(GuildError::Conflict("another emoji or sound already has that name"));
                }
                match self.expressions.get(&expression.id) {
                    Some((old, creator)) => {
                        if old.kind != expression.kind {
                            return Err(GuildError::Conflict("an emoji cannot become a sound"));
                        }
                        if !(held.contains(Permissions::MANAGE_EXPRESSIONS) || (*creator == author && held.contains(Permissions::CREATE_EXPRESSIONS))) {
                            return Err(GuildError::MissingPermission(Permissions::MANAGE_EXPRESSIONS));
                        }
                    }
                    None => {
                        if !held.intersects(Permissions::CREATE_EXPRESSIONS | Permissions::MANAGE_EXPRESSIONS) {
                            return Err(GuildError::MissingPermission(Permissions::CREATE_EXPRESSIONS));
                        }
                    }
                }
                let creator = self.expressions.get(&expression.id).map_or(author, |(_, c)| *c);
                self.expressions.insert(expression.id, (expression.clone(), creator));
            }
            EventBody::ExpressionDelete { expression_id } => {
                let (_, creator) = self.expressions.get(expression_id).ok_or(GuildError::NotFound("expression"))?;
                if *creator != author || !self.base_permissions(&author).contains(Permissions::CREATE_EXPRESSIONS) {
                    self.require(&author, Permissions::MANAGE_EXPRESSIONS)?;
                }
                self.expressions.remove(expression_id);
            }
            EventBody::EventDelete { event_id } => {
                let (_, creator) = self.events.get(event_id).ok_or(GuildError::NotFound("event"))?;
                if *creator != author {
                    self.require(&author, Permissions::MANAGE_EVENTS)?;
                }
                self.events.remove(event_id);
                self.interest.remove(event_id);
            }
            EventBody::EventInterest { event_id, interested } => {
                if !self.events.contains_key(event_id) {
                    return Err(GuildError::NotFound("event"));
                }
                let people = self.interest.entry(*event_id).or_default();
                if *interested {
                    people.insert(author);
                } else {
                    people.remove(&author);
                }
            }
            EventBody::JoinReject { target } => {
                self.require(&author, Permissions::ADMIT_MEMBERS)?;
                if !self.pending.iter().any(|(a, _)| a == target) {
                    return Err(GuildError::NotFound("join request"));
                }
                self.pending.retain(|(a, _)| a != target);
                self.answers.remove(target);
            }
            EventBody::Admission { invite_id, secret } => {
                let rec = self.invites.get(invite_id).ok_or(GuildError::NotFound("invite"))?;
                self.check_invite_usable(rec, ev.client_sent_at)?;
                if rec.invite.requires_approval {
                    return Err(GuildError::InvalidInvite("this invite needs an admission_approve"));
                }
                rec.invite.check_secret(&InviteSecret(*secret)).map_err(|_| GuildError::InvalidInvite("wrong secret"))?;
                self.admit(author, Some(*invite_id), author, ev);
            }
            EventBody::AdmissionApprove { target, invite_id } => {
                self.require(&author, Permissions::ADMIT_MEMBERS)?;
                if self.members.contains_key(target) {
                    return Err(GuildError::AlreadyMember);
                }
                if self.banned.contains(target) {
                    return Err(GuildError::Banned);
                }
                if let Some(id) = invite_id {
                    let rec = self.invites.get(id).ok_or(GuildError::NotFound("invite"))?;
                    self.check_invite_usable(rec, ev.client_sent_at)?;
                    if !self.pending.contains(&(*target, *id)) {
                        return Err(GuildError::NotFound("join request"));
                    }
                }
                self.admit(*target, *invite_id, author, ev);
            }

            EventBody::Leave => {
                if author == self.owner {
                    return Err(GuildError::OwnerRestricted);
                }
                self.remove_member(&author);
            }
            EventBody::Remove { target } => {
                self.require(&author, Permissions::KICK)?;
                self.require_member_target(target)?;
                self.check_outranks(&author, target)?;
                self.refuse_unrotated(target)?;
                self.remove_member(target);
            }
            EventBody::Ban { target } => {
                self.require(&author, Permissions::BAN)?;
                if self.members.contains_key(target) {
                    self.check_outranks(&author, target)?;
                    self.refuse_unrotated(target)?;
                } else if *target == self.owner {
                    return Err(GuildError::OwnerRestricted);
                }
                self.remove_member(target);
                self.banned.insert(*target);
            }
            EventBody::RemoveRotated { target, rotations } => {
                self.require(&author, Permissions::KICK)?;
                self.require_member_target(target)?;
                self.check_outranks(&author, target)?;
                self.check_rotations(&author, target, rotations)?;
                self.remove_member(target);
            }
            EventBody::BanRotated { target, rotations } => {
                self.require(&author, Permissions::BAN)?;
                if self.members.contains_key(target) {
                    self.check_outranks(&author, target)?;
                    self.check_rotations(&author, target, rotations)?;
                } else if *target == self.owner {
                    return Err(GuildError::OwnerRestricted);
                }
                self.remove_member(target);
                self.banned.insert(*target);
            }
            EventBody::Unban { target } => {
                self.require(&author, Permissions::BAN)?;
                if !self.banned.remove(target) {
                    return Err(GuildError::NotFound("ban"));
                }
            }

            EventBody::OwnershipTransfer { new_owner } => {
                if author != self.owner {
                    return Err(GuildError::OwnerRestricted);
                }
                self.require_member_target(new_owner)?;
                self.owner = *new_owner;
            }
            EventBody::SettingsUpdate { meta } => {
                self.require(&author, Permissions::MANAGE_GUILD)?;
                self.meta = meta.clone();
            }
            EventBody::MinSuiteRaise { suite } => {
                self.require(&author, Permissions::MANAGE_GUILD)?;
                if *suite <= self.min_suite {
                    return Err(GuildError::Conflict("min_suite can only be raised"));
                }
                self.min_suite = *suite;
            }
            EventBody::ShardCommit { channel_id, shard_id, shard_epoch, tree_hash, ces_commit, root_key } => {
                if !self.channels.contains_key(channel_id) {
                    return Err(GuildError::NotFound("channel"));
                }
                if !self.permissions_in(&author, channel_id).contains(Permissions::VIEW_CHANNEL) {
                    return Err(GuildError::MissingPermission(Permissions::VIEW_CHANNEL));
                }
                if self.shards.get(&(*channel_id, *shard_id)).is_some_and(|old| *shard_epoch < old.shard_epoch) {
                    return Err(GuildError::Conflict("shard epoch went backwards"));
                }
                self.shards.insert(
                    (*channel_id, *shard_id),
                    ShardRecord { shard_epoch: *shard_epoch, tree_hash: *tree_hash, ces_commit: *ces_commit, root_key: *root_key, committed_by: author },
                );
            }
        }
        Ok(())
    }

    fn require_member_target(&self, target: &AccountRef) -> Result<(), GuildError> {
        if self.members.contains_key(target) { Ok(()) } else { Err(GuildError::TargetNotMember) }
    }

    /// An invite works only while it is unrevoked, unexpired, under `max_uses`, and its issuer is still
    /// a member who may create invites. (An ex-admin's old invites stop working when they lose the power.)
    fn check_invite_usable(&self, rec: &InviteRecord, at: UtcMicros) -> Result<(), GuildError> {
        if rec.revoked {
            return Err(GuildError::InvalidInvite("revoked"));
        }
        if rec.invite.is_expired(at) {
            return Err(GuildError::InvalidInvite("expired"));
        }
        if rec.invite.max_uses != 0 && rec.uses >= rec.invite.max_uses {
            return Err(GuildError::InvalidInvite("no uses left"));
        }
        let issuer = &self.resolve(&rec.invite.issuer);
        if !self.members.contains_key(issuer) || !self.base_permissions(issuer).contains(Permissions::CREATE_INVITE) {
            return Err(GuildError::InvalidInvite("issuer can no longer create invites"));
        }
        Ok(())
    }
}

//! What the state can be asked: who is in the guild, its roles, channels, invites and the rest.

use super::*;

impl GuildState {
    // ---- queries ---------------------------------------------------------------------------

    pub fn guild_id(&self) -> GuildId {
        self.guild_id
    }

    /// The epoch of the key names are sealed under; 0 while names are still plain.
    pub fn name_epoch(&self) -> u32 {
        self.name_epoch
    }

    /// Accounts that hold a copy of the current name key.
    pub fn name_holders(&self) -> &BTreeSet<AccountRef> {
        &self.name_holders
    }

    /// The sealed copies of the name key ring made for a device, newest last.
    pub fn name_wraps_for(&self, device: &DeviceId) -> &[NameWrap] {
        self.name_wraps.get(device).map_or(&[], Vec::as_slice)
    }

    /// Whether someone who is no longer a member still holds the current name key, so it should be replaced.
    pub fn name_key_stale(&self) -> bool {
        self.name_holders.iter().any(|a| !self.members.contains_key(a))
    }

    /// Where the guild moved to, if it did (the latest such event).
    pub fn moved_to(&self) -> Option<&MovedTo> {
        self.moved_to.as_ref()
    }

    /// The standby servers the guild listed, in the order to try.
    pub fn fallbacks(&self) -> &[String] {
        &self.fallbacks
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

    /// The sealed copies of the key an applicant's answers are sealed under, for the devices that may open them.
    pub fn application_wraps(&self, applicant: &AccountRef) -> &[NameWrap] {
        self.answer_wraps.get(applicant).map_or(&[], Vec::as_slice)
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

    pub(super) fn now(&self) -> UtcMicros {
        self.clock.unwrap_or_else(UtcMicros::now)
    }
}

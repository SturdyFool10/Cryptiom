//! What each member may do: roles, timed grants, overwrites and rank.

use super::*;

impl GuildState {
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

    pub(super) fn timed_deny(&self, who: &AccountRef) -> Permissions {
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
    pub(super) fn layer(&self, who: &AccountRef, assigned: &BTreeSet<RoleId>, p: Permissions, layer: &Channel) -> Permissions {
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

    pub(super) fn require(&self, who: &AccountRef, p: Permissions) -> Result<(), GuildError> {
        if self.base_permissions(who).contains(p) { Ok(()) } else { Err(GuildError::MissingPermission(p)) }
    }

    /// `Manage Channels` as it applies to one existing channel or category (its own and its category's overwrites count).
    pub(super) fn require_manage_in(&self, who: &AccountRef, channel: Option<&ChannelId>) -> Result<(), GuildError> {
        let held = match channel {
            // What a category grants for managing channels covers the channels in it, which carry their own permissions.
            Some(id) => self.permissions_in(who, id) | self.channels.get(id).and_then(|c| c.parent).map_or(Permissions::empty(), |category| self.permissions_in(who, &category)),
            None => self.base_permissions(who),
        };
        if held.contains(Permissions::MANAGE_CHANNELS) { Ok(()) } else { Err(GuildError::MissingPermission(Permissions::MANAGE_CHANNELS)) }
    }

    /// `Manage Channels` for putting something under `parent` (a category), or at the top level when there is none. A parent
    /// that does not exist is refused by the caller's own checks; here it simply counts as no permission.
    pub(super) fn require_manage_under(&self, who: &AccountRef, parent: Option<&ChannelId>) -> Result<(), GuildError> {
        match parent {
            Some(p) if !self.channels.contains_key(p) => Err(GuildError::NotFound("parent category")),
            other => self.require_manage_in(who, other),
        }
    }

    pub(super) fn require_member(&self, who: &AccountRef) -> Result<(), GuildError> {
        if self.members.contains_key(who) { Ok(()) } else { Err(GuildError::NotMember) }
    }

    /// A role may be used by `author` only if it ranks below their highest role and grants nothing they lack.
    pub(super) fn check_grantable_role(&self, author: &AccountRef, role: &Role) -> Result<(), GuildError> {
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

    pub(super) fn check_outranks(&self, author: &AccountRef, target: &AccountRef) -> Result<(), GuildError> {
        if *target == self.owner {
            return Err(GuildError::OwnerRestricted);
        }
        if self.rank(target) >= self.rank(author) {
            return Err(GuildError::Hierarchy("target does not rank below the author"));
        }
        Ok(())
    }

    /// What the author may give as a role: not @everyone, not one that ranks above the author (so nobody is lifted above them), and not one with permissions they lack.
    /// A role at the author's own rank is fine: it puts the person level with them, not over them.
    pub(super) fn check_assignable_role(&self, author: &AccountRef, role: &Role) -> Result<(), GuildError> {
        if role.id == *self.guild_id.as_bytes() {
            return Err(GuildError::Hierarchy("@everyone cannot be assigned"));
        }
        if (role.position as u64) > self.rank(author) {
            return Err(GuildError::Hierarchy("role ranks above the author's highest role"));
        }
        if !self.base_permissions(author).contains(role.permissions) {
            return Err(GuildError::CannotGrant);
        }
        Ok(())
    }

    /// That `target` is at or below the author: the author themselves, or someone who does not outrank them (and is not the owner).
    pub(super) fn check_not_above(&self, author: &AccountRef, target: &AccountRef) -> Result<(), GuildError> {
        if target == author {
            return Ok(());
        }
        if *target == self.owner {
            return Err(GuildError::OwnerRestricted);
        }
        if self.rank(target) > self.rank(author) {
            return Err(GuildError::Hierarchy("target ranks above the author"));
        }
        Ok(())
    }

    pub(super) fn require_member_target(&self, target: &AccountRef) -> Result<(), GuildError> {
        if self.members.contains_key(target) { Ok(()) } else { Err(GuildError::TargetNotMember) }
    }
}

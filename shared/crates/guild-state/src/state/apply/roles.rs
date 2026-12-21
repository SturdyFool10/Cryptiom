//! Events about roles, nicknames and the guild's own settings.

use super::*;

impl GuildState {
    /// Applies the event if it is one of these kinds (after the checks every event passes); says whether it was.
    #[allow(unused_variables)]
    pub(in crate::state) fn apply_roles(&mut self, ev: &GuildEvent, keys: &dyn DeviceKeys, author: AccountRef) -> Result<bool, GuildError> {
        match &ev.body {
            EventBody::PersonaUpdate { meta } => self.apply_persona_update(meta, author)?,
            EventBody::RoleUpsert { role } => self.apply_role_upsert(role, author)?,
            EventBody::RoleDelete { role_id } => self.apply_role_delete(role_id, author)?,
            EventBody::RoleAssign { target, role_id } => self.apply_role_assign(target, role_id, author)?,
            EventBody::RoleUnassign { target, role_id } => self.apply_role_unassign(target, role_id, author)?,
            EventBody::TimedGrant { target, until, allow, deny, add_roles, remove_roles } => self.apply_timed_grant(target, until, allow, deny, add_roles, remove_roles, author, ev)?,
            EventBody::TimedClear { target } => self.apply_timed_clear(target, author)?,
            EventBody::NicknameSet { target, nickname } => self.apply_nickname_set(target, nickname, author)?,
            EventBody::OwnershipTransfer { new_owner } => self.apply_ownership_transfer(new_owner, author)?,
            EventBody::SettingsUpdate { meta } => self.apply_settings_update(meta, author)?,
            EventBody::GuildMoved { to, installation, renumbered } => self.apply_guild_moved(to, installation, renumbered, author, ev)?,
            EventBody::GuildFallbacks { links } => self.apply_guild_fallbacks(links, author)?,
            EventBody::MinSuiteRaise { suite } => self.apply_min_suite_raise(suite, author)?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// The effect of a `PersonaUpdate` event, once the checks every event passes are done.
    fn apply_persona_update(&mut self, meta: &Vec<u8>, author: AccountRef) -> Result<(), GuildError> {
        if meta.len() > 4096 {
            return Err(GuildError::Conflict("persona metadata is too large"));
        }
        if meta.is_empty() {
            self.personas.remove(&author);
        } else {
            self.personas.insert(author, meta.clone());
        }
        Ok(())
    }

    /// The effect of a `RoleUpsert` event, once the checks every event passes are done.
    fn apply_role_upsert(&mut self, role: &Role, author: AccountRef) -> Result<(), GuildError> {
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
        Ok(())
    }

    /// The effect of a `RoleDelete` event, once the checks every event passes are done.
    fn apply_role_delete(&mut self, role_id: &RoleId, author: AccountRef) -> Result<(), GuildError> {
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
        Ok(())
    }

    /// The effect of a `RoleAssign` event, once the checks every event passes are done.
    fn apply_role_assign(&mut self, target: &AccountRef, role_id: &RoleId, author: AccountRef) -> Result<(), GuildError> {
        self.require(&author, Permissions::MANAGE_ROLES)?;
        let role = self.roles.get(role_id).ok_or(GuildError::NotFound("role"))?;
        self.check_assignable_role(&author, role)?;
        // Whose roles are changed: someone at or below the author (the owner only by the owner). A pure role, one that grants nothing, may go on anyone: it cannot
        // raise anyone above the author, and the role itself is not above the author, so it cannot be turned into more than the author could make it.
        if !role.permissions.is_empty() {
            self.check_not_above(&author, target)?;
        }
        self.members.get_mut(target).ok_or(GuildError::TargetNotMember)?.insert(*role_id);
        Ok(())
    }

    /// The effect of a `RoleUnassign` event, once the checks every event passes are done.
    fn apply_role_unassign(&mut self, target: &AccountRef, role_id: &RoleId, author: AccountRef) -> Result<(), GuildError> {
        self.require(&author, Permissions::MANAGE_ROLES)?;
        self.roles.get(role_id).ok_or(GuildError::NotFound("role"))?;
        // Anything a person holds may be taken from them if they are at or below the author (what they hold ranks no higher than they do).
        self.check_not_above(&author, target)?;
        self.members.get_mut(target).ok_or(GuildError::TargetNotMember)?.remove(role_id);
        Ok(())
    }

    /// The effect of a `TimedGrant` event, once the checks every event passes are done.
    fn apply_timed_grant(&mut self, target: &AccountRef, until: &UtcMicros, allow: &Permissions, deny: &Permissions, add_roles: &Vec<RoleId>, remove_roles: &Vec<RoleId>, author: AccountRef, ev: &GuildEvent) -> Result<(), GuildError> {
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
        Ok(())
    }

    /// The effect of a `TimedClear` event, once the checks every event passes are done.
    fn apply_timed_clear(&mut self, target: &AccountRef, author: AccountRef) -> Result<(), GuildError> {
        let held = self.base_permissions(&author);
        if !held.intersects(Permissions::MODERATE_MEMBERS | Permissions::MANAGE_ROLES) {
            return Err(GuildError::MissingPermission(Permissions::MODERATE_MEMBERS));
        }
        self.require_member_target(target)?;
        self.check_outranks(&author, target)?;
        self.timed.remove(target);
        Ok(())
    }

    /// The effect of a `NicknameSet` event, once the checks every event passes are done.
    fn apply_nickname_set(&mut self, target: &AccountRef, nickname: &String, author: AccountRef) -> Result<(), GuildError> {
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
        Ok(())
    }

    /// The effect of a `OwnershipTransfer` event, once the checks every event passes are done.
    fn apply_ownership_transfer(&mut self, new_owner: &AccountRef, author: AccountRef) -> Result<(), GuildError> {
        if author != self.owner {
            return Err(GuildError::OwnerRestricted);
        }
        self.require_member_target(new_owner)?;
        self.owner = *new_owner;
        Ok(())
    }

    /// The effect of a `SettingsUpdate` event, once the checks every event passes are done.
    fn apply_settings_update(&mut self, meta: &Vec<u8>, author: AccountRef) -> Result<(), GuildError> {
        self.require(&author, Permissions::MANAGE_GUILD)?;
        self.meta = meta.clone();
        Ok(())
    }

    /// The effect of a `GuildMoved` event, once the checks every event passes are done.
    fn apply_guild_moved(&mut self, to: &String, installation: &[u8; 32], renumbered: &bool, author: AccountRef, ev: &GuildEvent) -> Result<(), GuildError> {
        self.require(&author, Permissions::ADMINISTRATOR)?;
        self.moved_to = Some(MovedTo { to: to.clone(), installation: *installation, seq: ev.seq, renumbered: *renumbered });
        Ok(())
    }

    /// The effect of a `GuildFallbacks` event, once the checks every event passes are done.
    fn apply_guild_fallbacks(&mut self, links: &Vec<String>, author: AccountRef) -> Result<(), GuildError> {
        self.require(&author, Permissions::ADMINISTRATOR)?;
        self.fallbacks.clone_from(links);
        Ok(())
    }

    /// The effect of a `MinSuiteRaise` event, once the checks every event passes are done.
    fn apply_min_suite_raise(&mut self, suite: &SuiteId, author: AccountRef) -> Result<(), GuildError> {
        self.require(&author, Permissions::MANAGE_GUILD)?;
        if *suite <= self.min_suite {
            return Err(GuildError::Conflict("min_suite can only be raised"));
        }
        self.min_suite = *suite;
        Ok(())
    }
}

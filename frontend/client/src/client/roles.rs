//! Roles and what is said about a person or a server: role making and giving, nicknames, personas, the server profile.

use super::*;

impl Client {
    /// Makes a role. It sits just below your own highest role.
    pub fn create_role(&mut self, guild: &GuildId, name: &str, color: u32, permissions: u64) -> Result<()> {
        self.create_role_with(guild, &RoleSpec { name: name.to_owned(), color, gradient: Default::default(), bloom: 0, hoist: false, icon: String::new(), permissions, default: false })
    }

    /// Makes a role from everything the role editor sets.
    pub fn create_role_with(&mut self, guild: &GuildId, spec: &RoleSpec) -> Result<()> {
        let gi = self.index(guild)?;
        let position = live_mut!(self, gi).admin.roles.iter().filter(|r| !r.is_everyone).map(|r| r.position).max().unwrap_or(0) + 1;
        let id: [u8; 16] = cryptiom_crypto_suite::random::array().map_err(local)?;
        self.upsert_role(guild, id, position, spec)
    }

    /// Changes a role's name, color, permissions and whether it is given to newcomers. Its place in the order stays.
    pub fn edit_role(&mut self, guild: &GuildId, role: &str, spec: &RoleSpec) -> Result<()> {
        let gi = self.index(guild)?;
        let position = live_mut!(self, gi).admin.roles.iter().find(|r| r.id == role).map(|r| r.position).ok_or_else(|| local("no such role"))?;
        self.upsert_role(guild, unhex(role)?, position, spec)
    }

    pub(super) fn upsert_role(&mut self, guild: &GuildId, id: [u8; 16], position: u32, spec: &RoleSpec) -> Result<()> {
        let permissions = Permissions::from_wire(spec.permissions).ok_or_else(|| local("unknown permission bits"))?;
        let everyone = id == *guild.as_bytes();
        let flags = if spec.default && !everyone { Role::DEFAULT } else { 0 };
        let gi = self.index(guild)?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let meta = if everyone { Vec::new() } else { c.sealed_meta(gi, &state, role_meta(spec.name.trim(), &RoleLook { color: spec.color, gradient: spec.gradient.clone(), bloom: spec.bloom, hoist: spec.hoist, icon: spec.icon.clone() }), Kind::Role)? };
                conn.submit_event(session, &c.me, &state, EventBody::RoleUpsert { role: Role { id, meta, permissions, position, flags } }).map(|_| ())
            })
        })?;
        self.poll_one(gi)?;
        self.save()
    }

    /// Changes the server's name, description, tags and default notification level. Needs the right to manage the server.
    pub fn set_server_profile(&mut self, guild: &GuildId, profile: &ServerProfile) -> Result<()> {
        let clean = |s: &str, n: usize| -> String { s.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(n).collect() };
        let name = clean(&profile.name, MAX_SERVER_NAME);
        if name.chars().count() < 2 {
            return Err(local("a server's name is at least 2 characters"));
        }
        let traits: Vec<String> = profile.traits.iter().map(|t| clean(t, MAX_SERVER_TRAIT)).filter(|t| !t.is_empty()).take(MAX_SERVER_TRAITS).collect();
        let description: String = profile.description.trim().chars().take(MAX_SERVER_DESCRIPTION).collect();
        let default_notify = profile.default_notify.filter(|n| *n <= 2);
        let gi = self.index(guild)?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let meta = c.sealed_meta(gi, &state, profile_meta(&ServerProfile { name: name.clone(), description: description.clone(), traits: traits.clone(), default_notify }), Kind::Guild)?;
                conn.submit_event(session, &c.me, &state, EventBody::SettingsUpdate { meta }).map(|_| ())
            })
        })?;
        self.poll_one(gi)?;
        self.save()
    }

    /// Sets what this guild calls someone; empty removes it. Your own needs the right to change nickname, someone else's the right to manage them.
    pub fn set_nickname(&mut self, guild: &GuildId, member: &str, nickname: &str) -> Result<()> {
        let target = Self::account_from_hex(member)?;
        self.guild_event(guild, EventBody::NicknameSet { target, nickname: nickname.trim().to_owned() })
    }

    pub fn delete_role(&mut self, guild: &GuildId, role: &str) -> Result<()> {
        self.guild_event(
            guild,
            EventBody::RoleDelete {
                role_id: unhex(role)?,
            },
        )
    }

    pub fn set_role(
        &mut self,
        guild: &GuildId,
        member: &str,
        role: &str,
        assign: bool,
    ) -> Result<()> {
        let (target, role_id) = (Self::account_from_hex(member)?, unhex(role)?);
        self.guild_event(
            guild,
            if assign {
                EventBody::RoleAssign { target, role_id }
            } else {
                EventBody::RoleUnassign { target, role_id }
            },
        )
    }

    /// Publishes a public persona for this member in this guild only. The update is carried by the
    /// signed guild log, so other members can verify its author and receive it with state replay.
    pub fn set_guild_persona(&mut self, guild: &GuildId, card: crate::card::Card) -> Result<()> {
        card.check()?;
        let avatar = self.my_avatar_id().and_then(|id| unhex::<16>(&id).ok());
        let meta = card.encode_persona(avatar);
        self.guild_event(guild, EventBody::PersonaUpdate { meta })
    }

    /// Removes this member's guild-specific persona and falls back to their account profile.
    pub fn clear_guild_persona(&mut self, guild: &GuildId) -> Result<()> {
        self.guild_event(guild, EventBody::PersonaUpdate { meta: vec![] })
    }
}

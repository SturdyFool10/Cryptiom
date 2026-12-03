//! Tenant scoping (RFC 0001 section 4.3).

use crate::ids::GuildId;

/// Proof that a request has been resolved to exactly one guild.
///
/// Every guild-scoped repository method in the `storage` crate takes a `GuildScope`, so a query
/// cannot be written without naming its tenant. Every guild-scoped table also carries `guild_id`
/// in its primary key: the type is the API-level guard, the key is the persistence-level one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GuildScope {
    guild_id: GuildId,
}

impl GuildScope {
    pub const fn new(guild_id: GuildId) -> Self {
        Self { guild_id }
    }

    pub const fn guild_id(&self) -> GuildId {
        self.guild_id
    }
}

//! What the administrator's view is worked out against: the guild's signed state, and who is looking at it and what they may do.

use super::*;

pub(super) struct Lens<'a> {
    pub(super) gi: usize,
    pub(super) state: &'a GuildState,
    pub(super) me: AccountRef,
    pub(super) my_perms: Permissions,
    pub(super) my_rank: u64,
    pub(super) names: NameRing,
}

impl<'a> Lens<'a> {
    pub(super) fn new(client: &Client, gi: usize, state: &'a GuildState) -> Self {
        let me = client.me.account;
        Self { gi, state, me, my_perms: state.base_permissions(&me), my_rank: state.rank(&me), names: client.name_ring(gi) }
    }

    /// Whether the person looking holds any of `wanted`; an administrator holds them all.
    pub(super) fn can_any(&self, wanted: Permissions) -> bool {
        self.my_perms.intersects(wanted | Permissions::ADMINISTRATOR)
    }

    /// The id of the role everyone has, which is the guild's own id.
    pub(super) fn everyone(&self) -> [u8; 16] {
        *self.state.guild_id().as_bytes()
    }
}

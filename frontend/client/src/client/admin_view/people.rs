//! The members and roles of the administrator's view.

use super::*;

/// The roles a member holds, not counting the one everyone has.
fn held_roles<'a>(lens: &'a Lens<'_>, a: &AccountRef) -> impl Iterator<Item = &'a guild_state::Role> + 'a {
    let everyone = lens.everyone();
    let state = lens.state;
    state.member_roles(a).into_iter().flatten().filter_map(move |r| state.role(r)).filter(move |r| r.id != everyone)
}

/// The highest role a member holds that `keep` accepts.
fn top_held_role<'a>(lens: &'a Lens<'_>, a: &AccountRef, keep: impl Fn(&guild_state::Role) -> bool) -> Option<&'a guild_state::Role> {
    held_roles(lens, a).filter(|r| keep(r)).max_by_key(|r| r.position)
}

/// The roles of the guild, highest first, each with what the person looking may do with it.
pub(super) fn role_views(lens: &Lens<'_>) -> Vec<RoleView> {
    let can_roles = lens.my_perms.contains(Permissions::MANAGE_ROLES);
    let everyone = lens.everyone();
    let mut roles: Vec<RoleView> = lens
        .state
        .roles()
        .map(|r| {
            let look = meta_look(&r.meta);
            RoleView {
                id: hex(&r.id),
                name: if r.id == everyone { "@everyone".into() } else { lens.names.name(&r.meta, Kind::Role) },
                permissions: r.permissions.bits(),
                position: r.position,
                is_everyone: r.id == everyone,
                color: meta_color(&r.meta),
                gradient: look.gradient,
                bloom: look.bloom,
                hoist: look.hoist,
                icon: look.icon,
                default: r.is_default(),
                can_assign: can_roles && r.id != everyone && u64::from(r.position) <= lens.my_rank && lens.my_perms.contains(r.permissions),
                can_remove: can_roles && r.id != everyone,
                pure: r.permissions.is_empty(),
            }
        })
        .collect();
    roles.sort_by_key(|r| std::cmp::Reverse(r.position));
    roles
}

impl Client {
    /// The guild's members, the owner first and the rest by name.
    pub(super) fn member_views(&self, lens: &Lens<'_>, presence: &std::collections::BTreeMap<String, Presence>) -> Vec<MemberView> {
        let mut members: Vec<MemberView> = lens.state.members().map(|a| self.member_view(lens, presence, a)).collect();
        members.sort_by_key(|m| (!m.is_owner, m.name.to_lowercase()));
        members
    }

    /// One person as the administrator sees them: their name and look, their roles, and what the person looking may do about them.
    pub(super) fn member_view(&self, lens: &Lens<'_>, presence: &std::collections::BTreeMap<String, Presence>, a: &AccountRef) -> MemberView {
        let state = lens.state;
        let persona = state.persona(a).and_then(crate::card::Card::decode_persona);
        let account = Self::peer_hex(a);
        let nickname = state.nickname(a).map(str::to_owned);
        let name = nickname.clone().or_else(|| persona.as_ref().filter(|(card, _)| !card.display_name.is_empty()).map(|(card, _)| card.display_name.clone())).unwrap_or_else(|| self.display_name(&account));
        // What colors their name: the look of their highest role that has a color or a gradient.
        let top: Option<RoleLook> = top_held_role(lens, a, |r| meta_color(&r.meta) != 0).map(|r| meta_look(&r.meta));
        let can_roles = lens.my_perms.contains(Permissions::MANAGE_ROLES);
        MemberView {
            embed_links: state.base_permissions(a).contains(Permissions::EMBED_LINKS),
            is_owner: state.owner() == a,
            is_me: *a == lens.me,
            roles: held_roles(lens, a).map(|r| lens.names.name(&r.meta, Kind::Role)).collect(),
            color: top.as_ref().map_or(0, |l| l.color),
            gradient: top.as_ref().map(|l| l.gradient.clone()).unwrap_or_default(),
            bloom: top.as_ref().map_or(0, |l| l.bloom),
            // Listed under the highest role they hold that is shown apart.
            hoisted: top_held_role(lens, a, |r| meta_look(&r.meta).hoist).map(|r| hex(&r.id)).unwrap_or_default(),
            icon: top_held_role(lens, a, |r| !meta_look(&r.meta).icon.is_empty()).map(|r| meta_look(&r.meta).icon).unwrap_or_default(),
            joined_at: state.admissions().iter().rev().find(|r| r.account == *a).map_or(0, |r| r.at.as_unix_micros()),
            rank: standing_rank(state, a),
            timed_out_until: state.timed_out_until(a).map(|t| t.as_unix_micros()),
            status: presence.get(&account).copied(),
            card: persona.map(|(card, avatar)| crate::card::CardView { card, avatar: avatar.map(|h| hex(&h)).or_else(|| self.avatar_id_of(&account)) }).or_else(|| self.cards.seen.get(&account).map(|(v, _)| v.clone())),
            can_edit_roles: can_roles && (*a == lens.me || (state.owner() != a && state.rank(a) <= lens.my_rank)),
            can_moderate: *a != lens.me && state.owner() != a && state.rank(a) < lens.my_rank && lens.can_any(Permissions::KICK | Permissions::BAN),
            account,
            name,
            nickname,
        }
    }
}

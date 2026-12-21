//! The guild as an administrator sees it: members, roles, invites, events and the rest, made afresh from the guild's signed state.

use super::*;

mod lens;
mod lists;
mod people;

use self::lens::Lens;
use self::people::role_views;

impl Client {
    pub fn admin(&self, guild: &GuildId) -> Option<&GuildAdmin> {
        self.guilds
            .iter()
            .find(|g| &g.id == guild)
            .map(|g| &g.admin)
    }

    /// Looks up names for people we have not seen yet (a few per call, so a big guild fills in over time).
    pub(super) fn learn_names(&mut self, accounts: &[AccountRef]) {
        let Ok(access) = self.fresh_access() else {
            return;
        };
        for a in accounts
            .iter()
            .filter(|a| a.issuer == self.me.account.issuer)
            .take(12)
        {
            let id = Self::peer_hex(a);
            if self.names.contains_key(&id) {
                continue;
            }
            if let Ok(h) = self.ident.handle_of(&access, a) {
                self.names.insert(id, h);
            }
        }
    }

    /// Who holds a channel's keys right now, compared with who should (see [`KeyedView`]).
    pub(super) fn keyed_report(&self, state: &GuildState, ch: &LiveChannel) -> Option<KeyedView> {
        let certs = ch.session.keyed_certs().ok()?;
        let mut per: std::collections::BTreeMap<AccountRef, usize> = Default::default();
        let mut unverified = 0;
        for cert in &certs {
            if self.peers.check_cert(cert) {
                *per.entry(cert.account).or_default() += 1;
            } else {
                unverified += 1;
            }
        }
        let allowed = |a: &AccountRef| {
            state.is_member(a)
                && state
                    .permissions_in(a, &ch.id)
                    .contains(Permissions::VIEW_CHANNEL)
        };
        let name = |a: &AccountRef| self.display_name(&Self::peer_hex(a));
        let waiting = state
            .members()
            .filter(|a| allowed(a) && !per.contains_key(a))
            .map(name)
            .collect();
        let unexpected = per
            .iter()
            .filter(|(a, _)| !allowed(a))
            .map(|(a, n)| (name(a), *n))
            .collect();
        let mut keyed: Vec<(String, usize)> = per
            .iter()
            .filter(|(a, _)| allowed(a))
            .map(|(a, n)| (name(a), *n))
            .collect();
        keyed.sort_by_key(|(n, _)| n.to_lowercase());
        Some(KeyedView {
            keyed,
            waiting,
            unexpected,
            unverified_devices: unverified,
        })
    }

    /// The place of an event, as last told to the channel it names.
    pub(super) fn event_place(&self, gi: usize, channel: &ChannelId, event: &str) -> Option<String> {
        self.guilds.get(gi)?.channels.iter().find(|c| c.id == *channel)?.history.iter().rev().find_map(|h| h.system.as_ref().filter(|s| s.kind == "event_place" && s.subject == event).map(|s| s.text.clone()))
    }

    /// Makes the administrator's view of the guild afresh from its signed state.
    pub(super) fn refresh_admin(&mut self, gi: usize, state: &GuildState) -> Result<()> {
        let accounts: Vec<AccountRef> = state
            .members()
            .copied()
            .chain(state.banned().copied())
            .chain(state.applications().map(|(a, _, _)| *a))
            .collect();
        self.learn_names(&accounts);
        let lens = Lens::new(self, gi, state);
        // Copied out first: the views below cannot return an error, and the guild could not change under them anyway.
        let (presence, invite_links, webhook_urls, warning) = {
            let g = live!(self, gi);
            (g.presence.clone(), g.invite_links.clone(), g.webhook_urls.clone(), g.warning.clone())
        };
        let admin = GuildAdmin {
            layout: self.layout_views(&lens),
            members: self.member_views(&lens, &presence),
            roles: role_views(&lens),
            banned: state.banned().map(|a| self.member_view(&lens, &presence, a)).collect(),
            profile: meta_profile(&lens.names.open_meta(state.meta(), Kind::Guild)),
            expressions: self.expression_views(&lens),
            events: self.event_views(&lens),
            questions: state.application_questions().to_vec(),
            applications: self.application_views(&lens),
            channel_permissions: state.channels().map(|ch| (ch.id, state.permissions_in(&lens.me, &ch.id).bits())).collect(),
            my_permissions: lens.my_perms.bits(),
            moved: state.moves().map(|(old, _)| (Self::peer_hex(old), Self::peer_hex(&state.resolve(old)))).collect(),
            invites: self.invite_views(&lens, &invite_links),
            webhooks: self.webhook_views(&lens, &webhook_urls),
            warning,
        };
        live_mut!(self, gi).admin = admin;
        Ok(())
    }

    /// Signs and submits one guild event, then refreshes everything.
    pub(super) fn guild_event(&mut self, guild: &GuildId, body: EventBody) -> Result<()> {
        let gi = self.index(guild)?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                conn.submit_event(session, &c.me, &state, body.clone())
                    .map(|_| ())
            })
        })?;
        self.poll_one(gi)?;
        self.save()
    }

    pub(super) fn account_from_hex(s: &str) -> Result<AccountRef> {
        Self::peer_from_hex(s)
    }
}

/// What a person holds in a guild, as the member list marks it: 3 the owner, 2 admin rights, 1 rights to manage or moderate (short of admin rights), 0 neither.
pub(super) fn standing_rank(state: &GuildState, who: &AccountRef) -> u8 {
    if state.owner() == who {
        return 3;
    }
    let held = state.base_permissions(who);
    if held.contains(Permissions::ADMINISTRATOR) {
        return 2;
    }
    let elevated = Permissions::MANAGE_MESSAGES
        | Permissions::KICK
        | Permissions::BAN
        | Permissions::MANAGE_CHANNELS
        | Permissions::MANAGE_ROLES
        | Permissions::MODERATE_REPORTS
        | Permissions::MANAGE_GUILD
        | Permissions::MANAGE_WEBHOOKS
        | Permissions::MODERATE_MEMBERS
        | Permissions::MANAGE_THREADS
        | Permissions::MANAGE_EXPRESSIONS
        | Permissions::MANAGE_NICKNAMES
        | Permissions::MUTE_MEMBERS
        | Permissions::DEAFEN_MEMBERS
        | Permissions::MOVE_MEMBERS
        | Permissions::MANAGE_EVENTS;
    u8::from(held.intersects(elevated))
}

//! The guild as an administrator sees it: members, roles, invites, events and the rest, made afresh from the guild's signed state.

use super::*;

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

    pub(super) fn refresh_admin(&mut self, gi: usize, state: &GuildState) -> Result<()> {
        let accounts: Vec<AccountRef> = state
            .members()
            .copied()
            .chain(state.banned().copied())
            .chain(state.applications().map(|(a, _, _)| *a))
            .collect();
        self.learn_names(&accounts);
        let me = self.me.account;
        let my_rank = state.rank(&me);
        // Copied out first: the closures below cannot return an error, and the guild could not change under them anyway.
        let names = self.name_ring(gi);
        let (presence, invite_links, webhook_urls, warning) = {
            let g = live!(self, gi);
            (
                g.presence.clone(),
                g.invite_links.clone(),
                g.webhook_urls.clone(),
                g.warning.clone(),
            )
        };
        let my_perms = state.base_permissions(&me);
        let can_roles = my_perms.contains(Permissions::MANAGE_ROLES);
        let view = |c: &Self, a: &AccountRef| {
            let persona = state.persona(a).and_then(crate::card::Card::decode_persona);
            let account = Self::peer_hex(a);
            let nickname = state.nickname(a).map(str::to_owned);
            let name = nickname.clone().or_else(|| persona.as_ref().filter(|(card, _)| !card.display_name.is_empty()).map(|(card, _)| card.display_name.clone())).unwrap_or_else(|| c.display_name(&account));
            // What colors their name: the look of their highest role that has a color or a gradient.
            let top: Option<RoleLook> = state
                .member_roles(a)
                .into_iter()
                .flatten()
                .filter_map(|r| state.role(r))
                .filter(|r| r.id != *state.guild_id().as_bytes())
                .filter(|r| meta_color(&r.meta) != 0)
                .max_by_key(|r| r.position)
                .map(|r| meta_look(&r.meta));
            MemberView {
            account,
            name,
            nickname,
            embed_links: state.base_permissions(a).contains(Permissions::EMBED_LINKS),
            is_owner: state.owner() == a,
            is_me: *a == me,
            roles: state
                .member_roles(a)
                .map(|rs| {
                    rs.iter()
                        .filter_map(|r| state.role(r))
                        .filter(|r| r.id != *state.guild_id().as_bytes())
                        .map(|r| c.name_ring(gi).name(&r.meta, Kind::Role))
                        .collect()
                })
                .unwrap_or_default(),
            color: top.as_ref().map_or(0, |l| l.color),
            gradient: top.as_ref().map(|l| l.gradient.clone()).unwrap_or_default(),
            bloom: top.as_ref().map_or(0, |l| l.bloom),
            // Listed under the highest role they hold that is shown apart.
            hoisted: state
                .member_roles(a)
                .into_iter()
                .flatten()
                .filter_map(|r| state.role(r))
                .filter(|r| r.id != *state.guild_id().as_bytes())
                .filter(|r| meta_look(&r.meta).hoist)
                .max_by_key(|r| r.position)
                .map(|r| hex(&r.id))
                .unwrap_or_default(),
            icon: state
                .member_roles(a)
                .into_iter()
                .flatten()
                .filter_map(|r| state.role(r))
                .filter(|r| r.id != *state.guild_id().as_bytes())
                .filter(|r| !meta_look(&r.meta).icon.is_empty())
                .max_by_key(|r| r.position)
                .map(|r| meta_look(&r.meta).icon)
                .unwrap_or_default(),
            joined_at: state.admissions().iter().rev().find(|r| r.account == *a).map_or(0, |r| r.at.as_unix_micros()),
            rank: standing_rank(&state, a),
            timed_out_until: state.timed_out_until(a).map(|t| t.as_unix_micros()),
            status: presence.get(&Self::peer_hex(a)).copied(),
            card: persona.map(|(card, avatar)| crate::card::CardView { card, avatar: avatar.map(|h| hex(&h)).or_else(|| c.avatar_id_of(&Self::peer_hex(a))) }).or_else(|| {
                self.cards.seen.get(&Self::peer_hex(a)).map(|(v, _)| v.clone())
            }),
            can_edit_roles: can_roles && (*a == me || (state.owner() != a && state.rank(a) <= my_rank)),
            can_moderate: *a != me
                && state.owner() != a
                && state.rank(a) < my_rank
                && state
                    .base_permissions(&me)
                    .intersects(Permissions::KICK | Permissions::BAN | Permissions::ADMINISTRATOR),
            }
        };
        let mut members: Vec<MemberView> = state.members().map(|a| view(self, a)).collect();
        members.sort_by_key(|m| (!m.is_owner, m.name.to_lowercase()));
        let banned = state.banned().map(|a| view(self, a)).collect();
        let mut roles: Vec<RoleView> = state
            .roles()
            .map(|r| RoleView {
                id: hex(&r.id),
                name: if r.id == *state.guild_id().as_bytes() {
                    "@everyone".into()
                } else {
                    names.name(&r.meta, Kind::Role)
                },
                permissions: r.permissions.bits(),
                position: r.position,
                is_everyone: r.id == *state.guild_id().as_bytes(),
                color: meta_color(&r.meta),
                gradient: meta_look(&r.meta).gradient,
                bloom: meta_look(&r.meta).bloom,
                hoist: meta_look(&r.meta).hoist,
                icon: meta_look(&r.meta).icon,
                default: r.is_default(),
                can_assign: can_roles && r.id != *state.guild_id().as_bytes() && u64::from(r.position) <= my_rank && my_perms.contains(r.permissions),
                can_remove: can_roles && r.id != *state.guild_id().as_bytes(),
                pure: r.permissions.is_empty(),
            })
            .collect();
        roles.sort_by_key(|r| std::cmp::Reverse(r.position));
        let now = UtcMicros::now();
        let can_manage = state
            .base_permissions(&me)
            .intersects(Permissions::MANAGE_GUILD | Permissions::ADMINISTRATOR);
        let mut invites: Vec<InviteView> = state
            .invites()
            .filter(|r| {
                !r.revoked
                    && !r.invite.is_expired(now)
                    && (r.invite.max_uses == 0 || r.uses < r.invite.max_uses)
            })
            .map(|r| {
                let id = hex(&r.invite.invite_id.0);
                InviteView {
                    created_by: self.display_name(&Self::peer_hex(&r.invite.issuer)),
                    link: invite_links.get(&id).cloned(),
                    expires_at: (r.invite.expires_at.as_unix_micros()
                        < crate::guild::NEVER_EXPIRES / 2)
                        .then(|| r.invite.expires_at.as_unix_micros() / 1_000_000),
                    max_uses: r.invite.max_uses,
                    uses: r.uses,
                    can_revoke: can_manage || r.invite.issuer == me,
                    id,
                }
            })
            .collect();
        invites.sort_by(|a, b| a.id.cmp(&b.id));
        let can_hooks = state
            .base_permissions(&me)
            .intersects(Permissions::MANAGE_WEBHOOKS | Permissions::ADMINISTRATOR);
        let mut webhooks: Vec<WebhookView> = state
            .webhooks()
            .filter(|r| !r.revoked)
            .map(|r| {
                let id = hex(&r.webhook.id);
                WebhookView {
                    name: r.webhook.name.clone(),
                    channel: hex(r.webhook.channel_id.as_bytes()),
                    created_by: self.display_name(&Self::peer_hex(&r.created_by)),
                    url: webhook_urls.get(&id).cloned(),
                    can_revoke: can_hooks || r.created_by == me,
                    id,
                }
            })
            .collect();
        webhooks.sort_by(|a, b| a.id.cmp(&b.id));
        let mut layout: Vec<LayoutView> = state
            .channels()
            // What you may not view is not shown at all: not the channel, and with a category you may not view, nothing in it either.
            .filter(|ch| ch.attached_to.is_none() && state.permissions_in(&me, &ch.id).contains(Permissions::VIEW_CHANNEL))
            .map(|ch| LayoutView {
                id: hex(ch.id.as_bytes()),
                name: names.name(&ch.meta, Kind::Channel),
                kind: match ch.kind {
                    ChannelKind::Category => NewChannel::Category,
                    k if k.is_voice() => NewChannel::Voice,
                    _ => NewChannel::Text,
                },
                parent: ch.parent.map(|p| hex(p.as_bytes())),
                position: ch.position,
                can_manage: state
                    .permissions_in(&me, &ch.id)
                    .contains(Permissions::MANAGE_CHANNELS),
                bitrate_kbps: if ch.kind.is_voice() { meta_bitrate(&ch.meta) } else { 0 },
                lossless: ch.kind.is_voice() && meta_lossless(&ch.meta),
                expire_secs: ch.expire_secs,
                overwrites: overwrite_snaps(&ch.overwrites),
            })
            .collect();
        layout.sort_by(|a, b| (a.position, &a.name, &a.id).cmp(&(b.position, &b.name, &b.id)));
        live_mut!(self, gi).admin = GuildAdmin {
            layout,
            members,
            roles,
            banned,
            profile: meta_profile(&names.open_meta(state.meta(), Kind::Guild)),
            expressions: {
                let held = state.base_permissions(&me);
                state
                    .expressions()
                    .into_iter()
                    .map(|(e, creator)| ExpressionView {
                        id: hex(&e.id),
                        sound: e.kind == cryptiom_guild_state::ExpressionKind::Sound,
                        name: e.name.clone(),
                        media_type: e.media_type.clone(),
                        size: e.size,
                        hash: hex(&e.hash),
                        creator: self.display_name(&Self::peer_hex(creator)),
                        can_edit: held.contains(Permissions::MANAGE_EXPRESSIONS) || (*creator == me && held.contains(Permissions::CREATE_EXPRESSIONS)),
                    })
                    .collect()
            },
            events: {
                let held = state.base_permissions(&me);
                state
                    .events()
                    .into_iter()
                    .map(|(e, creator)| EventView {
                        id: hex(&e.id),
                        title: e.title.clone(),
                        description: e.description.clone(),
                        starts_at: e.starts_at.as_unix_micros(),
                        ends_at: e.ends_at.as_unix_micros(),
                        place: e.channel.and_then(|ch| self.event_place(gi, &ch, &hex(&e.id))),
                        channel: e.channel.map(|c| hex(c.as_bytes())),
                        creator: self.display_name(&Self::peer_hex(creator)),
                        interested: state.event_interest(&e.id).count(),
                        i_am_interested: state.event_interest(&e.id).any(|a| *a == me),
                        can_edit: held.contains(Permissions::MANAGE_EVENTS) || (*creator == me && held.contains(Permissions::CREATE_EVENTS)),
                    })
                    .collect()
            },
            questions: state.application_questions().to_vec(),
            applications: state
                .applications()
                .map(|(a, _, answers)| {
                    let account = Self::peer_hex(a);
                    applications::ApplicationView { name: self.display_name(&account), account, answers: self.open_answers(state, a, answers) }
                })
                .collect(),
            channel_permissions: state.channels().map(|ch| (ch.id, state.permissions_in(&me, &ch.id).bits())).collect(),
            my_permissions: state.base_permissions(&me).bits(),
            moved: state.moves().map(|(old, _)| (Self::peer_hex(old), Self::peer_hex(&state.resolve(old)))).collect(),
            invites,
            webhooks,
            warning,
        };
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

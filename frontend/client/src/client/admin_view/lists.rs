//! The invites, webhooks, channel layout, expressions, events and applications of the administrator's view.

use super::*;

use std::collections::BTreeMap;

impl Client {
    /// The invites that can still be used, with the link of the ones this device made.
    pub(super) fn invite_views(&self, lens: &Lens<'_>, links: &BTreeMap<String, String>) -> Vec<InviteView> {
        let now = UtcMicros::now();
        let can_manage = lens.can_any(Permissions::MANAGE_GUILD);
        let mut invites: Vec<InviteView> = lens
            .state
            .invites()
            .filter(|r| !r.revoked && !r.invite.is_expired(now) && (r.invite.max_uses == 0 || r.uses < r.invite.max_uses))
            .map(|r| {
                let id = hex(&r.invite.invite_id.0);
                InviteView {
                    created_by: self.display_name(&Self::peer_hex(&r.invite.issuer)),
                    link: links.get(&id).cloned(),
                    expires_at: (r.invite.expires_at.as_unix_micros() < crate::guild::NEVER_EXPIRES / 2).then(|| r.invite.expires_at.as_unix_micros() / 1_000_000),
                    max_uses: r.invite.max_uses,
                    uses: r.uses,
                    can_revoke: can_manage || r.invite.issuer == lens.me,
                    id,
                }
            })
            .collect();
        invites.sort_by(|a, b| a.id.cmp(&b.id));
        invites
    }

    /// The webhooks that have not been revoked, with the address of the ones this device made.
    pub(super) fn webhook_views(&self, lens: &Lens<'_>, urls: &BTreeMap<String, String>) -> Vec<WebhookView> {
        let can_hooks = lens.can_any(Permissions::MANAGE_WEBHOOKS);
        let mut webhooks: Vec<WebhookView> = lens
            .state
            .webhooks()
            .filter(|r| !r.revoked)
            .map(|r| {
                let id = hex(&r.webhook.id);
                WebhookView {
                    name: r.webhook.name.clone(),
                    channel: hex(r.webhook.channel_id.as_bytes()),
                    created_by: self.display_name(&Self::peer_hex(&r.created_by)),
                    url: urls.get(&id).cloned(),
                    can_revoke: can_hooks || r.created_by == lens.me,
                    id,
                }
            })
            .collect();
        webhooks.sort_by(|a, b| a.id.cmp(&b.id));
        webhooks
    }

    /// The channels and categories as laid out. What may not be viewed is not shown at all: not the channel, and with a category that may not be viewed, nothing in it either.
    pub(super) fn layout_views(&self, lens: &Lens<'_>) -> Vec<LayoutView> {
        let state = lens.state;
        let mut layout: Vec<LayoutView> = state
            .channels()
            .filter(|ch| ch.attached_to.is_none() && state.permissions_in(&lens.me, &ch.id).contains(Permissions::VIEW_CHANNEL))
            .map(|ch| LayoutView {
                id: hex(ch.id.as_bytes()),
                name: lens.names.name(&ch.meta, Kind::Channel),
                kind: match ch.kind {
                    ChannelKind::Category => NewChannel::Category,
                    k if k.is_voice() => NewChannel::Voice,
                    _ => NewChannel::Text,
                },
                parent: ch.parent.map(|p| hex(p.as_bytes())),
                position: ch.position,
                can_manage: state.permissions_in(&lens.me, &ch.id).contains(Permissions::MANAGE_CHANNELS),
                bitrate_kbps: if ch.kind.is_voice() { meta_bitrate(&ch.meta) } else { 0 },
                lossless: ch.kind.is_voice() && meta_lossless(&ch.meta),
                expire_secs: ch.expire_secs,
                overwrites: overwrite_snaps(&ch.overwrites),
            })
            .collect();
        layout.sort_by(|a, b| (a.position, &a.name, &a.id).cmp(&(b.position, &b.name, &b.id)));
        layout
    }

    /// The custom emoji and sounds, with whether the person looking may change each.
    pub(super) fn expression_views(&self, lens: &Lens<'_>) -> Vec<ExpressionView> {
        lens.state
            .expressions()
            .into_iter()
            .map(|(e, creator)| ExpressionView {
                id: hex(&e.id),
                sound: e.kind == guild_state::ExpressionKind::Sound,
                name: e.name.clone(),
                media_type: e.media_type.clone(),
                size: e.size,
                hash: hex(&e.hash),
                creator: self.display_name(&Self::peer_hex(creator)),
                can_edit: lens.my_perms.contains(Permissions::MANAGE_EXPRESSIONS) || (*creator == lens.me && lens.my_perms.contains(Permissions::CREATE_EXPRESSIONS)),
            })
            .collect()
    }

    /// The scheduled events, with who is interested and whether the person looking may change each.
    pub(super) fn event_views(&self, lens: &Lens<'_>) -> Vec<EventView> {
        let state = lens.state;
        state
            .events()
            .into_iter()
            .map(|(e, creator)| EventView {
                id: hex(&e.id),
                title: e.title.clone(),
                description: e.description.clone(),
                starts_at: e.starts_at.as_unix_micros(),
                ends_at: e.ends_at.as_unix_micros(),
                place: e.channel.and_then(|ch| self.event_place(lens.gi, &ch, &hex(&e.id))),
                channel: e.channel.map(|c| hex(c.as_bytes())),
                creator: self.display_name(&Self::peer_hex(creator)),
                interested: state.event_interest(&e.id).count(),
                i_am_interested: state.event_interest(&e.id).any(|a| *a == lens.me),
                can_edit: lens.my_perms.contains(Permissions::MANAGE_EVENTS) || (*creator == lens.me && lens.my_perms.contains(Permissions::CREATE_EVENTS)),
            })
            .collect()
    }

    /// The people who have applied to join, with their answers.
    pub(super) fn application_views(&self, lens: &Lens<'_>) -> Vec<applications::ApplicationView> {
        lens.state
            .applications()
            .map(|(a, _, answers)| {
                let account = Self::peer_hex(a);
                applications::ApplicationView { name: self.display_name(&account), account, answers: self.open_answers(lens.state, a, answers) }
            })
            .collect()
    }
}

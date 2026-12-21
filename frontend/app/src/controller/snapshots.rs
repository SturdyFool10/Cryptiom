//! Making the picture the window draws from what the client holds.

use super::*;

mod messages;

pub(super) use self::messages::{message_snaps, thread_snaps};

pub(super) fn report_item_snap(i: &frontend_client::ReportItemView) -> ReportItemSnap {
    ReportItemSnap { message: i.message.clone(), channel_name: i.channel_name.clone(), sender: i.sender.clone(), sender_name: emoji::clean(&i.sender_name), at: i.at, text: i.text.as_deref().map(emoji::clean), verified: i.verified, checks: i.checks.clone(), statement: i.statement.clone() }
}

pub(super) fn report_snap(r: &frontend_client::ReportView) -> ReportSnap {
    ReportSnap {
        id: r.id.clone(),
        guild: r.guild.clone(),
        guild_name: emoji::clean(&r.guild_name),
        reporter: r.reporter.clone(),
        reporter_name: emoji::clean(&r.reporter_name),
        reporter_verified: r.reporter_verified,
        at: r.at,
        reason: emoji::clean(&r.reason),
        note: r.note.as_deref().map(emoji::clean),
        reported: r.reported.iter().map(report_item_snap).collect(),
        context: r.context.iter().map(report_item_snap).collect(),
        openable: r.openable,
    }
}

pub(super) fn safety_state(s: Option<frontend_client::SafetyStatus>) -> SafetyState {
    match s {
        None | Some(frontend_client::SafetyStatus::Unverified) => SafetyState::Unverified,
        Some(frontend_client::SafetyStatus::Verified) => SafetyState::Verified,
        Some(frontend_client::SafetyStatus::Changed) => SafetyState::Changed,
    }
}

pub(super) fn card_snap(card: &frontend_client::card::Card, avatar: Option<String>) -> CardSnap {
    CardSnap { display_name: emoji::clean(&card.display_name), status_text: emoji::clean(&card.status_text), about: emoji::clean(&card.about), accent: card.accent, avatar, clan_tag: card.clan_tag.clone() }
}

/// What the team page shows, when this is an identity server the person helps run.
fn team_snap(c: &Client) -> Option<TeamSnap> {
    c.team().map(|t| TeamSnap {
        owner: t.owner,
        rights: t.rights,
        roles: t.roles.iter().map(|(id, name, rights, rank)| TeamRoleSnap { id: id.clone(), name: name.clone(), rights: *rights, rank: *rank }).collect(),
        members: t.members.iter().map(|(account, name, roles)| TeamMemberSnap { account: account.clone(), name: name.clone(), roles: roles.clone() }).collect(),
        pending: t.pending.iter().map(|(account, name, answers)| WaitingSnap { account: account.clone(), name: name.clone(), answers: answers.clone() }).collect(),
        registration: t.registration.as_ref().map(|(mode, questions)| RegistrationSnap { mode: mode.clone(), questions: questions.clone() }),
        passkeys: t.passkeys.as_ref().map(|p| PasskeyPolicySnap { enabled: p.enabled, rp_id: p.rp_id.clone(), origins: p.origins.clone(), suggested_id: p.suggested_id.clone(), suggested_origin: p.suggested_origin.clone() }),
        code: t.code.clone(),
        users: t.users.iter().map(|u| client_model::app::UserSnap { account: u.account.clone(), name: u.name.clone(), status: u.status.clone(), created_micros: u.created_micros, is_owner: u.is_owner, is_me: u.is_me }).collect(),
        users_total: t.users_total,
        users_query: t.users_query.clone(),
        users_offset: t.users_offset,
    })
}


/// One ping in the inbox, with the server and channel it was in named as they are now.
fn ping_snap(c: &Client, guilds: &[frontend_client::GuildView], n: &frontend_client::PingNote) -> PingSnap {
    let guild = guilds.iter().find(|g| hex(g.id.as_bytes()) == n.guild);
    let channel_name = guild.and_then(|g| g.channels.iter().find(|ch| hex(ch.id.as_bytes()) == n.channel)).map(|ch| ch.name.clone()).unwrap_or_default();
    PingSnap {
        guild_name: emoji::clean(&guild.map(|g| g.name.clone()).unwrap_or_default()),
        guild: n.guild.clone(),
        channel_name: emoji::clean(&channel_name),
        channel: n.channel.clone(),
        sender_name: emoji::clean(&c.display_name(&n.sender)),
        sender: n.sender.clone(),
        kind: ping_kind(n.reason),
        at_micros: n.at,
    }
}

fn ping_kind(reason: shared_pings::Reason) -> PingKind {
    match reason {
        shared_pings::Reason::Mention => PingKind::Mention,
        shared_pings::Reason::Role => PingKind::Role,
        shared_pings::Reason::Everyone => PingKind::Everyone,
        shared_pings::Reason::Online => PingKind::Online,
        shared_pings::Reason::Message => PingKind::Message,
    }
}


fn status_of(presence: frontend_client::Presence) -> Status {
    match presence {
        frontend_client::Presence::Online => Status::Online,
        frontend_client::Presence::Idle => Status::Idle,
        frontend_client::Presence::DoNotDisturb => Status::DoNotDisturb,
        frontend_client::Presence::Invisible => Status::Invisible,
    }
}


fn standing_snap(standing: &frontend_client::client::Standing) -> client_model::app::StandingSnap {
    match standing {
            frontend_client::client::Standing::Fine => client_model::app::StandingSnap::Fine,
            frontend_client::client::Standing::Unreachable { since, last_ok } => client_model::app::StandingSnap::Unreachable { since: *since, last_ok: *last_ok },
            frontend_client::client::Standing::Gone { last_ok } => client_model::app::StandingSnap::Gone { last_ok: *last_ok },
            frontend_client::client::Standing::Moving { .. } => client_model::app::StandingSnap::Moving,
    }
}


fn notify_level(level: shared_pings::Level) -> NotifyLevel {
    match level {
            shared_pings::Level::Nothing => NotifyLevel::Nothing,
            shared_pings::Level::Mentions => NotifyLevel::Mentions,
            shared_pings::Level::All => NotifyLevel::All,
    }
}


/// One member as the window shows them.
fn member_snap(m: &frontend_client::MemberView) -> MemberSnap {
    MemberSnap { card: m.card.as_ref().map(|v| Box::new(card_snap(&v.card, v.avatar.clone()))), account: m.account.clone(), name: emoji::clean(&m.name), is_owner: m.is_owner, is_me: m.is_me, roles: m.roles.clone(), nickname: m.nickname.clone(), color: m.color, gradient: m.gradient.clone(), bloom: m.bloom, hoisted: m.hoisted.clone(), icon: m.icon.clone(), rank: m.rank, joined_at: m.joined_at, timed_out_until: m.timed_out_until, can_moderate: m.can_moderate, can_edit_roles: m.can_edit_roles, status: m.status.map(|p| match p { frontend_client::Presence::Idle => Status::Idle, frontend_client::Presence::DoNotDisturb => Status::DoNotDisturb, _ => Status::Online }) }
}


/// One channel as the window shows it, with its messages and threads.
fn channel_snap(c: &Client, gid: &shared_core::GuildId, ch: frontend_client::ChannelView, me: &str) -> ChannelSnap {
        let (messages, thread_messages): (Vec<MessageSnap>, Vec<MessageSnap>) = message_snaps(c, c.history(&gid, &ch.id), me, false, Some(&gid)).into_iter().partition(|m| m.thread.is_empty());
        let may_manage = c.may_manage_threads(gid, &ch.id);
        let threads = thread_snaps(c.history(&gid, &ch.id), me, may_manage);
        ChannelSnap {
        id: hex(ch.id.as_bytes()),
        name: emoji::clean(&ch.name),
        voice: ch.voice,
        keyed: ch.keyed.map(|k| KeyedSnap { keyed: k.keyed, waiting: k.waiting, unexpected: k.unexpected, unverified_devices: k.unverified_devices }),
        participants: ch.participants.into_iter().map(|p| ParticipantSnap { account: p.account, name: p.name, muted: p.muted, deafened: p.deafened, server_muted: p.server_muted, server_deafened: p.server_deafened, priority: p.priority, live: p.live, camera: p.camera }).collect(),
        messages,
        older: ch.older,
        thread_messages,
        threads,
        pings: c.ping_unread().get(&hex(gid.as_bytes())).and_then(|p| p.channels.get(&hex(ch.id.as_bytes()))).copied().unwrap_or(0),
        }
}


/// One server as the window shows it: its people, roles, invites, events and channels.
fn guild_snap(c: &Client, g: frontend_client::GuildView, me: &str) -> std::sync::Arc<GuildSnap> {
    let gid = g.id;
    let admin = c.admin(&gid).cloned().unwrap_or_default();
    std::sync::Arc::new(GuildSnap {
        standing: standing_snap(&g.standing),
            fallbacks: c.guild_fallbacks(&gid),
            members: admin.members.iter().map(member_snap).collect(),
            banned: admin.banned.iter().map(member_snap).collect(),
            roles: admin.roles.iter().map(|r| RoleSnap { id: r.id.clone(), name: r.name.clone(), permissions: r.permissions, is_everyone: r.is_everyone, color: r.color, gradient: r.gradient.clone(), bloom: r.bloom, hoist: r.hoist, icon: r.icon.clone(), default: r.default, can_assign: r.can_assign, can_remove: r.can_remove, pure: r.pure }).collect(),
            my_permissions: admin.my_permissions,
            is_owner: admin.members.iter().any(|m| m.is_me && m.is_owner),
            moved: admin.moved.clone(),
            invites: admin.invites.iter().map(|i| InviteSnap { id: i.id.clone(), created_by: i.created_by.clone(), link: i.link.clone(), expires_at: i.expires_at, max_uses: i.max_uses, uses: i.uses, can_revoke: i.can_revoke }).collect(),
            webhooks: admin.webhooks.iter().map(|w| WebhookSnap { id: w.id.clone(), name: w.name.clone(), channel: w.channel.clone(), created_by: w.created_by.clone(), url: w.url.clone(), can_revoke: w.can_revoke }).collect(),
            warning: admin.warning.clone(),
            layout: admin.layout.iter().map(|l| LayoutSnap { id: l.id.clone(), name: emoji::clean(&l.name), kind: match l.kind { frontend_client::NewChannel::Text => LayoutKind::Text, frontend_client::NewChannel::Voice => LayoutKind::Voice, frontend_client::NewChannel::Category => LayoutKind::Category }, parent: l.parent.clone(), position: l.position, can_manage: l.can_manage, bitrate_kbps: l.bitrate_kbps, lossless: l.lossless, expire_secs: l.expire_secs, overwrites: l.overwrites.clone() }).collect(),
            id: hex(g.id.as_bytes()),
            name: emoji::clean(&g.name),
            pings: c.ping_unread().get(&hex(g.id.as_bytes())).map_or(0, |p| p.total),
            description: emoji::clean(&admin.profile.description),
            traits: admin.profile.traits.iter().map(|t| emoji::clean(t)).collect(),
            default_notify: admin.profile.default_notify.map(|n| match n { 0 => NotifyLevel::Nothing, 2 => NotifyLevel::All, _ => NotifyLevel::Mentions }),
            expressions: admin.expressions.iter().map(|e| client_model::app::ExpressionSnap { id: e.id.clone(), sound: e.sound, name: e.name.clone(), media_type: e.media_type.clone(), size: e.size, hash: e.hash.clone(), creator: emoji::clean(&e.creator), can_edit: e.can_edit }).collect(),
            events: admin.events.iter().map(|e| client_model::app::EventSnap { id: e.id.clone(), title: emoji::clean(&e.title), description: emoji::clean(&e.description), starts_at: e.starts_at, ends_at: e.ends_at, place: e.place.as_deref().map(emoji::clean), creator: emoji::clean(&e.creator), interested: e.interested, i_am_interested: e.i_am_interested, can_edit: e.can_edit }).collect(),
            questions: admin.questions.clone(),
            applications: admin.applications.iter().map(|a| client_model::app::ApplicationSnap { account: a.account.clone(), name: a.name.clone(), answers: a.answers.clone() }).collect(),
        notify: notify_level(c.ping_level(&gid)),
        channels: g.channels.into_iter().map(|ch| channel_snap(c, &gid, ch, me)).collect(),
    })
}

pub fn snapshot(c: &Client) -> Snapshot {
    let me = c.my_sender_id();
    let guilds = c.guilds();
    Snapshot {
        team: team_snap(c),
        my_card: card_snap(&c.my_card().0, c.my_avatar_id()),
        ignored: c.ignored().to_vec(),
        blocked: c.blocked().to_vec(),
        ignored_people: c.ignored().iter().map(|a| PersonSnap { account: a.clone(), name: emoji::clean(&c.display_name(a)) }).collect(),
        blocked_people: c.blocked().iter().map(|a| PersonSnap { account: a.clone(), name: emoji::clean(&c.display_name(a)) }).collect(),
        reports: c.reports().iter().map(report_snap).collect(),
        sent_reports: c.sent_reports().iter().map(|r| SentReportSnap { guild_name: emoji::clean(&r.guild_name), channel_name: r.channel_name.clone(), at: r.at, reason: r.reason.clone(), note: emoji::clean(&r.note), message: r.message.clone(), sender_name: emoji::clean(&if r.sender_name.is_empty() { c.display_name(&r.sender) } else { r.sender_name.clone() }), preview: emoji::clean(&r.preview) }).collect(),
        inbox: c.ping_notes().iter().rev().map(|n| ping_snap(c, &guilds, n)).collect(),
        devices: c.devices().into_iter().map(|d| DeviceSnap { id: d.id, this_computer: d.this_computer, added_at: d.added_at, revoked: d.revoked }).collect(),
        handle: c.handle().to_owned(),
        status: status_of(c.status()),
        dms: c
            .dms()
            .iter()
            .filter(|d| !c.is_hidden(&d.peer))
            .map(|d| DmSnap {
                peer: d.peer.clone(),
                name: emoji::clean(&d.name),
                accepted: d.accepted,
                messages: message_snaps(c, &d.history, &me, true, None),
                safety: safety_state(c.verification(&d.peer)),
            })
            .collect(),
        guilds: guilds.into_iter().map(|g| guild_snap(c, g, &me)).collect(),
    }
}

pub(super) fn call_snap(c: &Client) -> Option<CallSnap> {
    c.call().map(|v| CallSnap { guild: hex(v.guild.as_bytes()), channel: hex(v.channel.as_bytes()), muted: v.muted, deafened: v.deafened, error: v.error, speaking: v.speaking, epoch: v.epoch, quality: v.quality, started_micros: v.started_micros, camera: v.camera, camera_encoder: v.camera_encoder, camera_error: v.camera_error })
}

//! Making the picture the window draws from what the client holds.

use super::*;

pub(super) fn message_snaps(c: &Client, history: &[StoredMessage], me: &str, direct: bool, guild: Option<&cryptiom_core::GuildId>) -> Vec<MessageSnap> {
    // A quoted message shows who it names as they are called now: a stored mention is an account, not a name.
    let admin = guild.and_then(|g| c.admin(g));
    let flatten = |text: &str| -> String {
        use cryptiom_client_model::members::{Target, flatten_mentions};
        let Some(a) = admin else { return text.to_owned() };
        flatten_mentions(text, &|t| match t {
            Target::Account(acc) => a.members.iter().find(|m| m.account == *acc).map_or_else(|| "unknown member".to_owned(), |m| m.name.clone()),
            Target::Role(id) => a.roles.iter().find(|r| r.id == *id).map_or_else(|| "unknown role".to_owned(), |r| r.name.clone()),
            Target::Everyone => "everyone".to_owned(),
            Target::Online => "online".to_owned(),
        })
    };
    history
        .iter()
        // A deleted message is gone from the screen; the history keeps its slot so replies and the receipt chain still line up.
        // So are messages from someone you ignore or block: stored, never shown.
        .filter(|m| !m.deleted && m.system.is_none() && (m.sender == me || !c.is_hidden(&m.sender)))
        .map(|m| {
            // A message you could not read, but that a report has made visible to you (with the original sender's signature checked).
            let disclosed = if m.readable || m.webhook { None } else { c.disclosure(&m.id) };
            let replied = (!m.reply_to.is_empty()).then(|| history.iter().find(|x| x.id == m.reply_to)).flatten();
            MessageSnap {
            seq: m.seq,
            id: m.id.clone(),
            edited: m.edited,
            deleted: m.deleted,
            reply: (!m.reply_to.is_empty()).then(|| history.iter().find(|x| x.id == m.reply_to).map(|x| (if x.name.is_empty() { "someone".to_owned() } else { x.name.clone() }, flatten(&x.text).chars().take(80).collect())).unwrap_or(("a message".into(), String::new()))),
            reply_to: m.reply_to.clone(),
            reply_author: replied.map(|x| x.sender.clone()).unwrap_or_default(),
            reply_pinged: replied.is_some_and(|x| m.mentions.contains(&x.sender)),
            files: m.files.iter().map(|f| FileSnap { id: f.id.clone(), name: f.name.clone(), media_type: f.media_type.clone(), size: f.size, spoiler: f.spoiler }).collect(),
            reactions: m.reactions.iter().map(|r| ReactionSnap { emoji: emoji::clean(&r.emoji), count: r.by.len(), mine: r.by.iter().any(|b| b == me) }).collect(),
            mine: m.sender == me,
            sender: m.sender.clone(),
            avatar: if m.webhook { None } else { c.avatar_id_of(&m.sender) },
            name: emoji::clean(&if m.webhook || m.sender.starts_with("webhook:") { m.name.clone() } else { Some(guild.map_or_else(|| c.display_name(&m.sender), |g| c.display_name_in(g, &m.sender))).filter(|n| !n.is_empty()).unwrap_or_else(|| m.name.clone()) }),
            text: emoji::clean(disclosed.map_or(&m.text, |d| &d.text)),
            readable: m.readable || disclosed.is_some(),
            at_micros: m.at,
            mentions_me: (m.mentions_you || c.was_pinged(&m.id)) && m.sender != me,
            thread: m.thread.clone(),
            may_embed: guild.is_none_or(|g| c.admin(g).and_then(|a| a.members.iter().find(|x| x.account == m.sender)).is_none_or(|x| x.embed_links)),
            thread_replies: history.iter().filter(|x| !x.deleted && x.thread == m.id).count(),
            poll: m.poll.as_ref().map(|p| cryptiom_client_model::app::PollSnap {
                options: p.options.iter().enumerate().map(|(i, text)| cryptiom_client_model::app::PollOptionSnap { text: emoji::clean(text), votes: m.votes.iter().filter(|v| v.choices.contains(&(i as u32))).count(), mine: m.votes.iter().any(|v| v.by == me && v.choices.contains(&(i as u32))) }).collect(),
                multi: p.multi,
                ends_at: p.ends_at,
                voters: m.votes.len(),
            }),
            webhook: m.webhook,
            disclosure: disclosed.map(|d| DisclosureSnap { verified: d.verified, detail: d.detail.clone(), reporter: emoji::clean(&d.reporter) }),
            protection: if m.webhook { Protection::Webhook } else if disclosed.is_some() { Protection::Disclosed } else if m.sealing == 2 { Protection::Unencrypted } else if !m.readable { Protection::NoKey } else if direct { Protection::Direct } else if m.sealing == 1 { Protection::Chosen } else { Protection::Channel },
            }
        })
        .collect()
}

/// The threads of a channel: the ones that have been named (or made private), and the ones that only hang from a message that has replies.
pub(super) fn thread_snaps(history: &[StoredMessage], me: &str, may_manage: bool) -> Vec<cryptiom_client_model::app::ThreadSnap> {
    use cryptiom_client_model::app::ThreadSnap;
    let replies = |id: &str| history.iter().filter(|h| !h.deleted && h.thread == id).count();
    let mut out: Vec<ThreadSnap> = history
        .iter()
        .filter_map(|h| h.system.as_ref().filter(|s| s.kind == "thread").map(|s| (h, s)))
        .map(|(h, s)| ThreadSnap { id: s.subject.clone(), name: emoji::clean(&s.text), private: s.private, archived: s.archived, named: true, owner: h.sender.clone(), members: s.members.clone(), replies: replies(&s.subject), can_manage: h.sender == me || may_manage })
        .collect();
    // A thread nobody has named: it hangs from a message, and takes that message's first words as its name.
    let mut ids: Vec<&str> = history.iter().filter(|h| !h.thread.is_empty() && !h.deleted).map(|h| h.thread.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    let named: Vec<String> = out.iter().map(|t| t.id.clone()).collect();
    for id in ids.into_iter().filter(|id| !named.iter().any(|n| n == id)) {
        let root = history.iter().find(|h| h.id == id);
        let name: String = root.map_or("Thread".to_owned(), |r| r.text.chars().take(40).collect());
        out.push(ThreadSnap { id: id.to_owned(), name: emoji::clean(&name), private: false, archived: false, named: false, owner: root.map(|r| r.sender.clone()).unwrap_or_default(), members: Vec::new(), replies: replies(id), can_manage: may_manage || root.is_some_and(|r| r.sender == me) });
    }
    out
}

pub(super) fn report_item_snap(i: &cryptiom_client::ReportItemView) -> ReportItemSnap {
    ReportItemSnap { message: i.message.clone(), channel_name: i.channel_name.clone(), sender: i.sender.clone(), sender_name: emoji::clean(&i.sender_name), at: i.at, text: i.text.as_deref().map(emoji::clean), verified: i.verified, checks: i.checks.clone(), statement: i.statement.clone() }
}

pub(super) fn report_snap(r: &cryptiom_client::ReportView) -> ReportSnap {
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

pub(super) fn safety_state(s: Option<cryptiom_client::SafetyStatus>) -> SafetyState {
    match s {
        None | Some(cryptiom_client::SafetyStatus::Unverified) => SafetyState::Unverified,
        Some(cryptiom_client::SafetyStatus::Verified) => SafetyState::Verified,
        Some(cryptiom_client::SafetyStatus::Changed) => SafetyState::Changed,
    }
}

pub(super) fn card_snap(card: &cryptiom_client::card::Card, avatar: Option<String>) -> CardSnap {
    CardSnap { display_name: emoji::clean(&card.display_name), status_text: emoji::clean(&card.status_text), about: emoji::clean(&card.about), accent: card.accent, avatar, clan_tag: card.clan_tag.clone() }
}

pub fn snapshot(c: &Client) -> Snapshot {
    let me = c.my_sender_id();
    Snapshot {
        team: c.team().map(|t| TeamSnap {
            owner: t.owner,
            rights: t.rights,
            roles: t.roles.iter().map(|(id, name, rights, rank)| TeamRoleSnap { id: id.clone(), name: name.clone(), rights: *rights, rank: *rank }).collect(),
            members: t.members.iter().map(|(account, name, roles)| TeamMemberSnap { account: account.clone(), name: name.clone(), roles: roles.clone() }).collect(),
            pending: t.pending.iter().map(|(account, name, answers)| WaitingSnap { account: account.clone(), name: name.clone(), answers: answers.clone() }).collect(),
            registration: t.registration.as_ref().map(|(mode, questions)| RegistrationSnap { mode: mode.clone(), questions: questions.clone() }),
            passkeys: t.passkeys.as_ref().map(|p| PasskeyPolicySnap { enabled: p.enabled, rp_id: p.rp_id.clone(), origins: p.origins.clone(), suggested_id: p.suggested_id.clone(), suggested_origin: p.suggested_origin.clone() }),
            code: t.code.clone(),
            users: t.users.iter().map(|u| cryptiom_client_model::app::UserSnap { account: u.account.clone(), name: u.name.clone(), status: u.status.clone(), created_micros: u.created_micros, is_owner: u.is_owner, is_me: u.is_me }).collect(),
            users_total: t.users_total,
            users_query: t.users_query.clone(),
            users_offset: t.users_offset,
        }),
        my_card: card_snap(&c.my_card().0, c.my_avatar_id()),
        ignored: c.ignored().to_vec(),
        blocked: c.blocked().to_vec(),
        ignored_people: c.ignored().iter().map(|a| PersonSnap { account: a.clone(), name: emoji::clean(&c.display_name(a)) }).collect(),
        blocked_people: c.blocked().iter().map(|a| PersonSnap { account: a.clone(), name: emoji::clean(&c.display_name(a)) }).collect(),
        reports: c.reports().iter().map(report_snap).collect(),
        sent_reports: c.sent_reports().iter().map(|r| SentReportSnap { guild_name: emoji::clean(&r.guild_name), channel_name: r.channel_name.clone(), at: r.at, reason: r.reason.clone(), note: emoji::clean(&r.note), message: r.message.clone(), sender_name: emoji::clean(&if r.sender_name.is_empty() { c.display_name(&r.sender) } else { r.sender_name.clone() }), preview: emoji::clean(&r.preview) }).collect(),
        inbox: c
            .ping_notes()
            .iter()
            .rev()
            .map(|n| {
                let guild = c.guilds().into_iter().find(|g| hex(g.id.as_bytes()) == n.guild);
                let channel_name = guild.as_ref().and_then(|g| g.channels.iter().find(|ch| hex(ch.id.as_bytes()) == n.channel)).map(|ch| ch.name.clone()).unwrap_or_default();
                PingSnap {
                    guild_name: emoji::clean(&guild.map(|g| g.name).unwrap_or_default()),
                    guild: n.guild.clone(),
                    channel_name: emoji::clean(&channel_name),
                    channel: n.channel.clone(),
                    sender_name: emoji::clean(&c.display_name(&n.sender)),
                    sender: n.sender.clone(),
                    kind: match n.reason {
                        cryptiom_pings::Reason::Mention => PingKind::Mention,
                        cryptiom_pings::Reason::Role => PingKind::Role,
                        cryptiom_pings::Reason::Everyone => PingKind::Everyone,
                        cryptiom_pings::Reason::Online => PingKind::Online,
                        cryptiom_pings::Reason::Message => PingKind::Message,
                    },
                    at_micros: n.at,
                }
            })
            .collect(),
        devices: c.devices().into_iter().map(|d| DeviceSnap { id: d.id, this_computer: d.this_computer, added_at: d.added_at, revoked: d.revoked }).collect(),
        handle: c.handle().to_owned(),
        status: match c.status() {
            cryptiom_client::Presence::Online => Status::Online,
            cryptiom_client::Presence::Idle => Status::Idle,
            cryptiom_client::Presence::DoNotDisturb => Status::DoNotDisturb,
            cryptiom_client::Presence::Invisible => Status::Invisible,
        },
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
        guilds: c
            .guilds()
            .into_iter()
            .map(|g| {
                let gid = g.id;
                let admin = c.admin(&gid).cloned().unwrap_or_default();
                let member = |m: &cryptiom_client::MemberView| MemberSnap { card: m.card.as_ref().map(|v| card_snap(&v.card, v.avatar.clone())), account: m.account.clone(), name: emoji::clean(&m.name), is_owner: m.is_owner, is_me: m.is_me, roles: m.roles.clone(), nickname: m.nickname.clone(), color: m.color, gradient: m.gradient.clone(), bloom: m.bloom, hoisted: m.hoisted.clone(), icon: m.icon.clone(), rank: m.rank, joined_at: m.joined_at, timed_out_until: m.timed_out_until, can_moderate: m.can_moderate, can_edit_roles: m.can_edit_roles, status: m.status.map(|p| match p { cryptiom_client::Presence::Idle => Status::Idle, cryptiom_client::Presence::DoNotDisturb => Status::DoNotDisturb, _ => Status::Online }) };
                GuildSnap {
                    standing: match &g.standing {
                        cryptiom_client::client::Standing::Fine => cryptiom_client_model::app::StandingSnap::Fine,
                        cryptiom_client::client::Standing::Unreachable { since, last_ok } => cryptiom_client_model::app::StandingSnap::Unreachable { since: *since, last_ok: *last_ok },
                        cryptiom_client::client::Standing::Gone { last_ok } => cryptiom_client_model::app::StandingSnap::Gone { last_ok: *last_ok },
                        cryptiom_client::client::Standing::Moving { .. } => cryptiom_client_model::app::StandingSnap::Moving,
                    },
                    fallbacks: c.guild_fallbacks(&gid),
                    members: admin.members.iter().map(member).collect(),
                    banned: admin.banned.iter().map(member).collect(),
                    roles: admin.roles.iter().map(|r| RoleSnap { id: r.id.clone(), name: r.name.clone(), permissions: r.permissions, is_everyone: r.is_everyone, color: r.color, gradient: r.gradient.clone(), bloom: r.bloom, hoist: r.hoist, icon: r.icon.clone(), default: r.default, can_assign: r.can_assign, can_remove: r.can_remove, pure: r.pure }).collect(),
                    my_permissions: admin.my_permissions,
                    is_owner: admin.members.iter().any(|m| m.is_me && m.is_owner),
                    moved: admin.moved.clone(),
                    invites: admin.invites.iter().map(|i| InviteSnap { id: i.id.clone(), created_by: i.created_by.clone(), link: i.link.clone(), expires_at: i.expires_at, max_uses: i.max_uses, uses: i.uses, can_revoke: i.can_revoke }).collect(),
                    webhooks: admin.webhooks.iter().map(|w| WebhookSnap { id: w.id.clone(), name: w.name.clone(), channel: w.channel.clone(), created_by: w.created_by.clone(), url: w.url.clone(), can_revoke: w.can_revoke }).collect(),
                    warning: admin.warning.clone(),
                    layout: admin.layout.iter().map(|l| LayoutSnap { id: l.id.clone(), name: emoji::clean(&l.name), kind: match l.kind { cryptiom_client::NewChannel::Text => LayoutKind::Text, cryptiom_client::NewChannel::Voice => LayoutKind::Voice, cryptiom_client::NewChannel::Category => LayoutKind::Category }, parent: l.parent.clone(), position: l.position, can_manage: l.can_manage, bitrate_kbps: l.bitrate_kbps, lossless: l.lossless, expire_secs: l.expire_secs, overwrites: l.overwrites.clone() }).collect(),
                    id: hex(g.id.as_bytes()),
                    name: emoji::clean(&g.name),
                    pings: c.ping_unread().get(&hex(g.id.as_bytes())).map_or(0, |p| p.total),
                    description: emoji::clean(&admin.profile.description),
                    traits: admin.profile.traits.iter().map(|t| emoji::clean(t)).collect(),
                    default_notify: admin.profile.default_notify.map(|n| match n { 0 => NotifyLevel::Nothing, 2 => NotifyLevel::All, _ => NotifyLevel::Mentions }),
                    expressions: admin.expressions.iter().map(|e| cryptiom_client_model::app::ExpressionSnap { id: e.id.clone(), sound: e.sound, name: e.name.clone(), media_type: e.media_type.clone(), size: e.size, hash: e.hash.clone(), creator: emoji::clean(&e.creator), can_edit: e.can_edit }).collect(),
                    events: admin.events.iter().map(|e| cryptiom_client_model::app::EventSnap { id: e.id.clone(), title: emoji::clean(&e.title), description: emoji::clean(&e.description), starts_at: e.starts_at, ends_at: e.ends_at, place: e.place.as_deref().map(emoji::clean), creator: emoji::clean(&e.creator), interested: e.interested, i_am_interested: e.i_am_interested, can_edit: e.can_edit }).collect(),
                    questions: admin.questions.clone(),
                    applications: admin.applications.iter().map(|a| cryptiom_client_model::app::ApplicationSnap { account: a.account.clone(), name: a.name.clone(), answers: a.answers.clone() }).collect(),
                    notify: match c.ping_level(&gid) {
                        cryptiom_pings::Level::Nothing => NotifyLevel::Nothing,
                        cryptiom_pings::Level::Mentions => NotifyLevel::Mentions,
                        cryptiom_pings::Level::All => NotifyLevel::All,
                    },
                    channels: g
                        .channels
                        .into_iter()
                        .map(|ch| {
                            let (messages, thread_messages): (Vec<MessageSnap>, Vec<MessageSnap>) = message_snaps(c, c.history(&gid, &ch.id), &me, false, Some(&gid)).into_iter().partition(|m| m.thread.is_empty());
                            let may_manage = c.may_manage_threads(&gid, &ch.id);
                            let threads = thread_snaps(c.history(&gid, &ch.id), &me, may_manage);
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
                        })
                        .collect(),
                }
            })
            .collect(),
    }
}

pub(super) fn call_snap(c: &Client) -> Option<CallSnap> {
    c.call().map(|v| CallSnap { guild: hex(v.guild.as_bytes()), channel: hex(v.channel.as_bytes()), muted: v.muted, deafened: v.deafened, error: v.error, speaking: v.speaking, epoch: v.epoch, quality: v.quality, started_micros: v.started_micros, camera: v.camera, camera_encoder: v.camera_encoder, camera_error: v.camera_error })
}

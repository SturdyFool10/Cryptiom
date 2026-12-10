//! The worker thread that owns the client. The UI sends [`Command`]s and gets [`Event`]s back; nothing the
//! UI does can block on the network or on key derivation.

use std::path::PathBuf;
use sturdy::sync::Mutex as AsyncMutex;
use cryptiom_ui::exec::{self, EventReceiver, EventSender as Sender, Receiver, Sender as CommandSender, channel, event_channel};
// The passkey crate talks over ordinary channels; these two are its ends.
use std::sync::mpsc::{Receiver as StdReceiver, Sender as StdSender};
use std::time::Duration;

use cryptiom_client::Client;
use cryptiom_core::MutexExt;
use cryptiom_client_model::emoji;
use cryptiom_client_model::app::{NotifyLevel, PingKind, PingSnap, CardSnap, DeviceSnap, SafetyState, KeyedSnap, WebhookSnap, CallSnap, MemberSnap, RoleSnap, ParticipantSnap, ChannelSnap, LayoutKind, LayoutSnap, Command, DmSnap, Event, FileSnap, GuildSnap, InviteSnap, MessageSnap, DisclosureSnap, PersonSnap, Protection, ReactionSnap, ReportItemSnap, ReportSnap, SendMode, SentReportSnap, Snapshot, Status, TeamMemberSnap, TeamRoleSnap, TeamSnap, WaitingSnap, RegistrationSnap, PasskeyPolicySnap, safe_file_name};
use cryptiom_client::StoredMessage;

use cryptiom_constants::frontend::app::controller::POLL_EVERY;
use cryptiom_constants::frontend::app::controller::TYPING_LOOK_EVERY;

/// Where a security key's PIN request waits for the person's answer.
type PinSlot = std::sync::Arc<std::sync::Mutex<Option<StdSender<String>>>>;

/// Starts the worker that owns the account and talks to the servers. Returns the window's two ends and the work itself, a future for
/// the caller to hand to the engine's runtime (`exec::spawn`) once that is running: the engine's pool does not exist before then.
pub fn start(profile: PathBuf) -> (CommandSender<Command>, EventReceiver<Event>, impl std::future::Future<Output = ()> + Send + 'static) {
    let (cmd_tx, mut ui_rx) = channel::<Command>();
    let (main_tx, cmd_rx) = channel::<Command>();
    let (ev_tx, ev_rx) = event_channel();
    let pin_slot: PinSlot = Default::default();
    // The worker can be busy for minutes inside a passkey ceremony (waiting for a phone), and a PIN typed meanwhile must
    // still reach it. This task hands PINs straight to the waiting ceremony and everything else on to the worker.
    let slot = pin_slot.clone();
    let route = async move {
        while let Some(cmd) = ui_rx.recv().await {
            match cmd {
                Command::PasskeyPin { pin } => {
                    if let Some(reply) = slot.lock_or_recover().take() {
                        let _ = reply.send(pin);
                    }
                }
                other => {
                    if main_tx.send(other).is_err() {
                        return;
                    }
                }
            }
        }
    };
    let work = async move {
        exec::spawn(route);
        run(profile, cmd_rx, ev_tx, pin_slot).await;
    };
    (cmd_tx, ev_rx, work)
}

/// Forwards a ceremony's prompts to the window until the ceremony ends (its sender is dropped).
fn forward_prompts(rx: StdReceiver<cryptiom_client_passkey::Prompt>, events: Sender<Event>, slot: PinSlot) {
    use cryptiom_client_model::app::PasskeyUpdate;
    use cryptiom_client_passkey::Prompt;
    let _ = std::thread::Builder::new().name("passkey-prompts".into()).spawn(move || {
        while let Ok(prompt) = rx.recv() {
            let update = match prompt {
                Prompt::ShowQr { url } => PasskeyUpdate::Qr { url },
                Prompt::HideQr => PasskeyUpdate::HideQr,
                Prompt::NeedPin { reply } => {
                    *slot.lock_or_recover() = Some(reply);
                    PasskeyUpdate::NeedPin
                }
                other => PasskeyUpdate::Message(cryptiom_client_passkey::describe(&other)),
            };
            if events.send(Event::Passkey(update)).is_err() {
                return;
            }
        }
    });
}

/// How a passkey is reached, remembered beside the profile so the next sign-in knows what to ask for. Not a secret.
fn method_file(profile: &std::path::Path) -> PathBuf {
    profile.with_extension("passkey")
}

/// The passkey provider for a method (`"phone"` or `"key"`), wired to the window.
fn passkey_provider(method: &str, events: &Sender<Event>, slot: &PinSlot) -> Result<Box<dyn cryptiom_client::PasskeyProvider>, cryptiom_client::ClientError> {
    use cryptiom_client_passkey::{AuthenticatorProvider, HardwareKeys, PhoneAuthenticator, prompts};
    let (tx, rx) = prompts();
    forward_prompts(rx, events.clone(), slot.clone());
    // Two minutes: the realm's challenge lasts about that long.
    let timeout = Duration::from_secs(110);
    Ok(if method == "phone" {
        Box::new(AuthenticatorProvider::new(PhoneAuthenticator::new(timeout), tx, false))
    } else {
        let keys = HardwareKeys::new(timeout).map_err(|e| cryptiom_client::ClientError::Local(format!("security keys cannot be used here: {}", e.user_message())))?;
        Box::new(AuthenticatorProvider::new(keys, tx, true))
    })
}

fn message_snaps(c: &Client, history: &[StoredMessage], me: &str, direct: bool, guild: Option<&cryptiom_core::GuildId>) -> Vec<MessageSnap> {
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
fn thread_snaps(history: &[StoredMessage], me: &str, may_manage: bool) -> Vec<cryptiom_client_model::app::ThreadSnap> {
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

fn report_item_snap(i: &cryptiom_client::ReportItemView) -> ReportItemSnap {
    ReportItemSnap { message: i.message.clone(), channel_name: i.channel_name.clone(), sender: i.sender.clone(), sender_name: emoji::clean(&i.sender_name), at: i.at, text: i.text.as_deref().map(emoji::clean), verified: i.verified, checks: i.checks.clone(), statement: i.statement.clone() }
}

fn report_snap(r: &cryptiom_client::ReportView) -> ReportSnap {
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

fn safety_state(s: Option<cryptiom_client::SafetyStatus>) -> SafetyState {
    match s {
        None | Some(cryptiom_client::SafetyStatus::Unverified) => SafetyState::Unverified,
        Some(cryptiom_client::SafetyStatus::Verified) => SafetyState::Verified,
        Some(cryptiom_client::SafetyStatus::Changed) => SafetyState::Changed,
    }
}

fn card_snap(card: &cryptiom_client::card::Card, avatar: Option<String>) -> CardSnap {
    CardSnap { display_name: emoji::clean(&card.display_name), status_text: emoji::clean(&card.status_text), about: emoji::clean(&card.about), accent: card.accent, avatar }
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
                let member = |m: &cryptiom_client::MemberView| MemberSnap { card: m.card.as_ref().map(|v| card_snap(&v.card, v.avatar.clone())), account: m.account.clone(), name: emoji::clean(&m.name), is_owner: m.is_owner, is_me: m.is_me, roles: m.roles.clone(), nickname: m.nickname.clone(), color: m.color, timed_out_until: m.timed_out_until, can_moderate: m.can_moderate, status: m.status.map(|p| match p { cryptiom_client::Presence::Idle => Status::Idle, cryptiom_client::Presence::DoNotDisturb => Status::DoNotDisturb, _ => Status::Online }) };
                GuildSnap {
                    members: admin.members.iter().map(member).collect(),
                    banned: admin.banned.iter().map(member).collect(),
                    roles: admin.roles.iter().map(|r| RoleSnap { id: r.id.clone(), name: r.name.clone(), permissions: r.permissions, is_everyone: r.is_everyone, color: r.color, default: r.default }).collect(),
                    my_permissions: admin.my_permissions,
                    moved: admin.moved.clone(),
                    invites: admin.invites.iter().map(|i| InviteSnap { id: i.id.clone(), created_by: i.created_by.clone(), link: i.link.clone(), expires_at: i.expires_at, max_uses: i.max_uses, uses: i.uses, can_revoke: i.can_revoke }).collect(),
                    webhooks: admin.webhooks.iter().map(|w| WebhookSnap { id: w.id.clone(), name: w.name.clone(), channel: w.channel.clone(), created_by: w.created_by.clone(), url: w.url.clone(), can_revoke: w.can_revoke }).collect(),
                    warning: admin.warning.clone(),
                    layout: admin.layout.iter().map(|l| LayoutSnap { id: l.id.clone(), name: emoji::clean(&l.name), kind: match l.kind { cryptiom_client::NewChannel::Text => LayoutKind::Text, cryptiom_client::NewChannel::Voice => LayoutKind::Voice, cryptiom_client::NewChannel::Category => LayoutKind::Category }, parent: l.parent.clone(), position: l.position, can_manage: l.can_manage, bitrate_kbps: l.bitrate_kbps, lossless: l.lossless, overwrites: l.overwrites.clone() }).collect(),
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
                            participants: ch.participants.into_iter().map(|p| ParticipantSnap { account: p.account, name: p.name, muted: p.muted, deafened: p.deafened, server_muted: p.server_muted, server_deafened: p.server_deafened, priority: p.priority, live: p.live }).collect(),
                            messages,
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

fn call_snap(c: &Client) -> Option<CallSnap> {
    c.call().map(|v| CallSnap { guild: hex(v.guild.as_bytes()), channel: hex(v.channel.as_bytes()), muted: v.muted, deafened: v.deafened, error: v.error, speaking: v.speaking, epoch: v.epoch, quality: v.quality, started_micros: v.started_micros })
}

fn hex(b: &[u8]) -> String {
    cryptiom_core::hex::encode(b)
}

fn unhex16(s: &str) -> Option<[u8; 16]> {
    cryptiom_core::hex::decode_array(s)
}

/// `~/Downloads/<name>`, or `name (2)`, `name (3)`... so an existing file is never overwritten.
fn unique_download_path(name: &str) -> PathBuf {
    let dir = std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Downloads")).filter(|d| d.is_dir()).unwrap_or_else(std::env::temp_dir);
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_owned(), format!(".{e}")),
        _ => (name.to_owned(), String::new()),
    };
    let mut path = dir.join(name);
    let mut n = 2;
    while path.exists() {
        path = dir.join(format!("{stem} ({n}){ext}"));
        n += 1;
    }
    path
}

fn gid16(guild: &str) -> Result<cryptiom_core::GuildId, cryptiom_client::ClientError> {
    unhex16(guild).map(cryptiom_core::GuildId::from_bytes).ok_or_else(|| cryptiom_client::ClientError::Local("unknown server".into()))
}

fn ids(guild: &str, channel: &str) -> Result<(cryptiom_core::GuildId, cryptiom_core::ChannelId), cryptiom_client::ClientError> {
    let (g, ch) = (unhex16(guild), unhex16(channel));
    match (g, ch) {
        (Some(g), Some(ch)) => Ok((cryptiom_core::GuildId::from_bytes(g), cryptiom_core::ChannelId::from_bytes(ch))),
        _ => Err(cryptiom_client::ClientError::Local("unknown channel".into())),
    }
}

/// What the tasks share. Whoever holds the lock has the account to themselves, as the single worker did.
struct Core {
    profile: PathBuf,
    /// The account on screen.
    client: Option<Client>,
    /// Whether the open account's name has been written beside its profile for the chooser.
    labelled: bool,
    /// The channel whose typing is followed, and who was typing in it at the last look.
    watching: Option<(String, String)>,
    typers: Vec<String>,
    /// The id of our own avatar the window has been given the picture of.
    sent_avatar: Option<String>,
    last_poll: std::time::Instant,
    last_dm_poll: std::time::Instant,
}

/// Accounts already unlocked in this window but not shown. They have a lock of their own, so keeping them up to date does not hold up the
/// account on screen.
struct Parked {
    clients: std::collections::HashMap<String, Client>,
    /// Which of them have had something arrive since they were last shown.
    news: std::collections::HashSet<String>,
}

/// The tasks and what they share. Lock order, where both are needed: `core`, then `parked`.
struct Ctx {
    core: AsyncMutex<Core>,
    parked: AsyncMutex<Parked>,
    tx: Sender<Event>,
    accounts: crate::accounts::Accounts,
    scanner: crate::scanner::Scanner,
    pin_slot: PinSlot,
    /// The window is gone: every task ends at its next look.
    closed: std::sync::atomic::AtomicBool,
    /// Something changed that the window has to be told, and the publisher is asked once however many steps said so.
    snapshot_dirty: std::sync::atomic::AtomicBool,
    accounts_dirty: std::sync::atomic::AtomicBool,
    publish: CommandSender<()>,
    /// Look at who is typing now (the channel being watched changed).
    typing_kick: CommandSender<()>,
}

impl Ctx {
    fn send(&self, e: Event) -> bool {
        self.tx.send(e).is_ok()
    }

    fn is_closed(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Asks for a fresh snapshot to go to the window. Many steps asking at once cost one snapshot.
    fn publish_snapshot(&self) {
        if !self.snapshot_dirty.swap(true, std::sync::atomic::Ordering::AcqRel) {
            let _ = self.publish.send(());
        }
    }

    /// Asks for the list of accounts to be sent again.
    fn publish_accounts(&self) {
        if !self.accounts_dirty.swap(true, std::sync::atomic::Ordering::AcqRel) {
            let _ = self.publish.send(());
        }
    }

    fn accounts_event(&self, profile: &std::path::Path, shown: bool, parked: &std::collections::HashMap<String, Client>, news: &std::collections::HashSet<String>) -> Event {
        let current = self.accounts.id_for(profile);
        let mut list = self.accounts.entries(profile);
        for a in &mut list {
            a.signed_in = parked.contains_key(&a.id) || (shown && a.id == current);
            a.news = news.contains(&a.id);
        }
        Event::Accounts { list, current }
    }
}

/// The worker, as tasks. Each step is a task of its own and waits (an `.await`, so it holds no thread) for its own timer or for what it
/// depends on; steps that touch the account on screen take turns on its lock, so a command waits for one step at most, never for a whole
/// round; accounts that are not on screen are polled all at once, each as its own task; and the window is told by one task that merges
/// whatever the steps found. Nothing here starts before the first event is out, and the commands task is the last to end.
async fn run(profile: PathBuf, rx: Receiver<Command>, tx: Sender<Event>, pin_slot: PinSlot) {
    let accounts = crate::accounts::Accounts::new(&profile);
    // Pictures are looked at by a task of their own: the first look may have to fetch the model.
    let scanner = crate::scanner::Scanner::start(tx.clone());
    let (publish, publish_rx) = channel::<()>();
    let (typing_kick, typing_kick_rx) = channel::<()>();
    let now = std::time::Instant::now();
    let ctx = std::sync::Arc::new(Ctx {
        core: AsyncMutex::new(Core { profile: profile.clone(), client: None, labelled: false, watching: None, typers: Vec::new(), sent_avatar: None, last_poll: now, last_dm_poll: now }),
        parked: AsyncMutex::new(Parked { clients: Default::default(), news: Default::default() }),
        tx,
        accounts,
        scanner,
        pin_slot,
        closed: Default::default(),
        snapshot_dirty: Default::default(),
        accounts_dirty: Default::default(),
        publish,
        typing_kick,
    });
    {
        let empty = Default::default();
        if !ctx.send(Event::Start { profile_exists: profile.exists() }) || !ctx.send(ctx.accounts_event(&profile, false, &empty, &Default::default())) || !ctx.send(Event::DuressSet(crate::security::is_set(&profile))) {
            return;
        }
    }
    // Voice isolation runs as jobs on the engine's pool, started when there is sound to filter and over when there is none.
    cryptiom_client::set_task_runner(Box::new(exec::spawn_blocking_boxed));
    exec::spawn(publisher(ctx.clone(), publish_rx));
    exec::spawn(messages_step(ctx.clone()));
    exec::spawn(directs_step(ctx.clone()));
    exec::spawn(reports_step(ctx.clone()));
    exec::spawn(typing_step(ctx.clone(), typing_kick_rx));
    exec::spawn(parked_step(ctx.clone()));
    commands_step(ctx, rx).await;
}

/// Tells the window what the steps found, once however many found something.
async fn publisher(ctx: std::sync::Arc<Ctx>, mut wake: Receiver<()>) {
    use std::sync::atomic::Ordering::AcqRel;
    while wake.recv().await.is_some() {
        if ctx.is_closed() {
            return;
        }
        let (snapshot_now, accounts_now) = (ctx.snapshot_dirty.swap(false, AcqRel), ctx.accounts_dirty.swap(false, AcqRel));
        if snapshot_now {
            let core = ctx.core.lock().await;
            if let Some(c) = core.client.as_ref() {
                ctx.send(Event::Snapshot(snapshot(c)));
            }
        }
        if accounts_now {
            let core = ctx.core.lock().await;
            let parked = ctx.parked.lock().await;
            ctx.send(ctx.accounts_event(&core.profile, core.client.is_some(), &parked.clients, &parked.news));
        }
    }
}

/// New messages, roster changes and notices for the account on screen, and who is speaking in a call.
async fn messages_step(ctx: std::sync::Arc<Ctx>) {
    loop {
        let in_call = ctx.core.lock().await.client.as_ref().is_some_and(|c| c.call().is_some());
        sturdy::time::sleep(if in_call { Duration::from_millis(120) } else { POLL_EVERY }).await;
        if ctx.is_closed() {
            return;
        }
        let mut core = ctx.core.lock().await;
        let core = &mut *core;
        let Some(c) = core.client.as_mut() else { continue };
        let id = c.my_avatar_id();
        if id != core.sent_avatar {
            if let Some(bytes) = id.as_deref().and_then(|i| c.avatar_bytes(i)) {
                ctx.send(Event::FileReady { file_id: format!("avatar.{}", id.as_deref().unwrap_or_default()), bytes: bytes.to_vec() });
            }
            core.sent_avatar = id;
        }
        if c.call().is_some() {
            // Cheap and frequent: who is speaking. The heavier check for new messages runs at the normal pace.
            ctx.send(Event::Call(call_snap(c)));
            if core.last_poll.elapsed() < POLL_EVERY {
                continue;
            }
        }
        core.last_poll = std::time::Instant::now();
        let guild_news = match c.poll() {
            Ok(u) => !u.is_empty(),
            Err(e) => {
                tracing::debug!(error = %e, "poll failed");
                false
            }
        };
        for n in c.take_notices() {
            ctx.send(Event::Notice(n));
            ctx.send(Event::Snapshot(snapshot(c)));
        }
        for reminder in c.event_reminders() {
            ctx.send(Event::Notice(reminder));
        }
        // A moderator may have moved this device to another voice channel: follow.
        if c.follow_move().unwrap_or_else(|e| {
            tracing::debug!(error = %e, "could not follow a move");
            false
        }) {
            ctx.send(Event::Snapshot(snapshot(c)));
        }
        let who_is_online = c.take_presence_changed();
        for id in c.take_new_avatars() {
            if let Some(bytes) = c.avatar_bytes(&id) {
                ctx.send(Event::FileReady { file_id: format!("avatar.{id}"), bytes: bytes.to_vec() });
            }
        }
        if guild_news || who_is_online {
            ctx.publish_snapshot();
        }
    }
}

/// What guilds not on screen have to say arrives by ping, through the one connection to the realm; the realm also answers it the moment
/// a direct message comes, so direct messages are looked at then, and every so often as a safety net.
async fn directs_step(ctx: std::sync::Arc<Ctx>) {
    loop {
        sturdy::time::sleep(POLL_EVERY).await;
        if ctx.is_closed() {
            return;
        }
        let mut core = ctx.core.lock().await;
        let core = &mut *core;
        let Some(c) = core.client.as_mut() else { continue };
        let tick = c.pings_tick();
        let ping_news = !tick.notes.is_empty();
        let dm_news = if tick.dm_wake || !tick.listening || core.last_dm_poll.elapsed() >= Duration::from_secs(60) {
            core.last_dm_poll = std::time::Instant::now();
            c.poll_dms().unwrap_or_else(|e| {
                tracing::debug!(error = %e, "dm poll failed");
                false
            })
        } else {
            false
        };
        if ping_news || dm_news {
            ctx.publish_snapshot();
        }
    }
}

/// Moderators: new reports, and the messages they make visible.
async fn reports_step(ctx: std::sync::Arc<Ctx>) {
    loop {
        sturdy::time::sleep(POLL_EVERY).await;
        if ctx.is_closed() {
            return;
        }
        let mut core = ctx.core.lock().await;
        let Some(c) = core.client.as_mut() else { continue };
        let before: Vec<String> = c.reports().iter().map(|r| r.id.clone()).collect();
        if let Err(e) = c.refresh_reports(false) {
            tracing::debug!(error = %e, "report check failed");
        }
        if c.reports().iter().map(|r| r.id.as_str()).ne(before.iter().map(String::as_str)) {
            ctx.publish_snapshot();
        }
    }
}

/// Who else is typing where the person is looking: a light check, a little quicker than the message poll, and at once when the watched
/// channel changes.
async fn typing_step(ctx: std::sync::Arc<Ctx>, mut kick: Receiver<()>) {
    loop {
        let _ = sturdy::time::timeout(TYPING_LOOK_EVERY, kick.recv()).await;
        if ctx.is_closed() {
            return;
        }
        let mut core = ctx.core.lock().await;
        let core = &mut *core;
        let (Some(c), Some((guild, channel))) = (core.client.as_mut(), core.watching.clone()) else { continue };
        let now_typing = match ids(&guild, &channel) {
            Ok((g, ch)) => c.typers(&g, &ch).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        if now_typing != core.typers {
            core.typers = now_typing.clone();
            ctx.send(Event::Typing { guild, channel, names: now_typing });
        }
    }
}

/// Accounts that are unlocked but not shown keep up (and keep saying they are online), and the window is told what arrives. Each is
/// looked at as a task of its own, all at once.
async fn parked_step(ctx: std::sync::Arc<Ctx>) {
    loop {
        sturdy::time::sleep(POLL_EVERY * 2).await;
        if ctx.is_closed() {
            return;
        }
        let mut parked = ctx.parked.lock().await;
        if parked.clients.is_empty() {
            continue;
        }
        let taken: Vec<(String, Client)> = parked.clients.drain().collect();
        let looks = taken
            .into_iter()
            .map(|(id, mut c)| async move {
                // A signed-in account that is not shown looks at no guild all the time (it hears of them by ping), and looks at its direct
                // messages when its realm says one may have come.
                let tick = c.pings_tick();
                let dms = if tick.dm_wake || !tick.listening { c.poll_dms().unwrap_or(false) } else { false };
                let arrived = c.poll().map(|u| !u.is_empty()).unwrap_or(false) | dms | !tick.notes.is_empty();
                (id, c, arrived)
            })
            .collect();
        let mut changed = false;
        for (id, c, arrived) in exec::join_all(looks).await.into_iter().flatten() {
            if arrived && parked.news.insert(id.clone()) {
                changed = true;
            }
            parked.clients.insert(id, c);
        }
        drop(parked);
        if changed {
            ctx.publish_accounts();
        }
    }
}

/// What the person asks for, one command at a time and in order. It has the account to itself while one runs.
async fn commands_step(ctx: std::sync::Arc<Ctx>, mut rx: Receiver<Command>) {
    use cryptiom_core::GuildId;
    let mut ended = false;
    while !ended {
        let Some(cmd) = rx.recv().await else { break };
        let mut core = ctx.core.lock().await;
        let mut pk = ctx.parked.lock().await;
        // The account's state is handed to the code below as plain variables and put back when the command is done.
        let mut profile = std::mem::take(&mut core.profile);
        let mut client = core.client.take();
        let mut labelled = core.labelled;
        let mut watching = core.watching.take();
        let mut typers = std::mem::take(&mut core.typers);
        let mut sent_avatar = core.sent_avatar.take();
        let mut parked = std::mem::take(&mut pk.clients);
        let mut news = std::mem::take(&mut pk.news);
        let (tx, scanner, accounts, pin_slot) = (&ctx.tx, &ctx.scanner, &ctx.accounts, &ctx.pin_slot);
        let send = |e: Event| tx.send(e).is_ok();
        let list_of = |profile: &std::path::Path, shown: bool, parked: &std::collections::HashMap<String, Client>, news: &std::collections::HashSet<String>| ctx.accounts_event(profile, shown, parked, news);
        let mut kick_typing = false;
        'body: {
        let mut go_to: Option<PathBuf> = None;
        let mut wiped = false;
        let result: Result<(), cryptiom_client::ClientError> = (|| {
            match cmd {
                Command::Quit => return Ok(()),
                Command::Lock => {
                    // Back to the passphrase. A call keeps the app open (the window does not ask while one is on, and this does not either).
                    if client.as_ref().is_some_and(|c| c.call().is_some()) {
                        return Ok(());
                    }
                    for mut c in client.take().into_iter().chain(parked.drain().map(|(_, c)| c)) {
                        c.go_offline();
                    }
                    news.clear();
                    sent_avatar = None;
                    watching = None;
                    labelled = false;
                    go_to = Some(profile.clone());
                }
                Command::SetDuress { passphrase, duress } => {
                    if cryptiom_client::ProfileStore::open(&profile, &passphrase).is_err() {
                        return Err(cryptiom_client::ClientError::Local("That is not this account's passphrase.".into()));
                    }
                    if let Some(d) = &duress {
                        if d.chars().count() < 4 {
                            return Err(cryptiom_client::ClientError::Local("A duress password is at least 4 characters.".into()));
                        }
                        if *d == passphrase {
                            return Err(cryptiom_client::ClientError::Local("The duress password has to be different from your passphrase, or unlocking would delete your accounts.".into()));
                        }
                    }
                    crate::security::set(&profile, duress.as_deref()).map_err(cryptiom_client::ClientError::Local)?;
                    send(Event::DuressSet(crate::security::is_set(&profile)));
                }
                Command::SwitchAccount { id } => go_to = Some(accounts.path_of(&id).ok_or_else(|| cryptiom_client::ClientError::Local(format!("the account \"{id}\" is not kept on this computer")))?),
                Command::AddAccount => go_to = Some(accounts.fresh_path()),
                Command::RemoveAccount { id } => {
                    let path = accounts.path_of(&id).ok_or_else(|| cryptiom_client::ClientError::Local(format!("the account \"{id}\" is not kept on this computer")))?;
                    let shown = accounts.id_for(&profile) == id;
                    let gone = if shown { client.take() } else { parked.remove(&id) };
                    if let Some(mut c) = gone {
                        let _ = c.leave_call();
                        c.go_offline();
                    }
                    news.remove(&id);
                    crate::accounts::delete(&path).map_err(cryptiom_client::ClientError::Local)?;
                    if shown {
                        // Show another account on this computer, or the sign-up screen when it was the last.
                        let others = accounts.entries(&profile);
                        go_to = others.iter().filter(|a| a.id != id).filter_map(|a| accounts.path_of(&a.id)).find(|p| p.exists()).or(Some(path));
                        sent_avatar = None;
                    } else {
                        send(list_of(&profile, client.is_some(), &parked, &news));
                    }
                }
                Command::CreateAccount { home_link, handle, password, realm_invite, application, passphrase } => {
                    send(Event::Busy("Creating your account and encrypting your profile...".into()));
                    let (c, codes) = Client::create_account_with(&profile, &passphrase, &home_link, &handle, &password, realm_invite.as_deref().filter(|s| !s.trim().is_empty()), &application)?;
                    send(Event::RecoveryCodes(codes));
                    let mut c = c;
                    if c.take_owner_welcome() {
                        send(Event::OwnerWelcome);
                    }
                    send(Event::Ready(snapshot(&c)));
                    client = Some(c);
                }
                Command::RecoverAccount { home_link, handle, recovery_code, new_password, passphrase } => {
                    send(Event::Busy("Recovering your account and rejoining your servers...".into()));
                    let (mut c, codes) = Client::recover_account(&profile, &passphrase, &home_link, &handle, &recovery_code, &new_password)?;
                    let _ = c.poll();
                    send(Event::RecoveryCodes(codes));
                    send(Event::Ready(snapshot(&c)));
                    client = Some(c);
                }
                Command::JoinAccount { home_link, handle, password, pairing, passphrase, passkey } => {
                    use cryptiom_client_model::app::PasskeyChoice;
                    send(Event::Busy("Signing in and joining your servers...".into()));
                    let method = match passkey {
                        PasskeyChoice::None => None,
                        PasskeyChoice::Key => Some("key"),
                        PasskeyChoice::Phone => Some("phone"),
                    };
                    let provider = match method {
                        Some(m) => Some(passkey_provider(m, tx, pin_slot)?),
                        None => None,
                    };
                    // With no pairing code, the username and password alone bring the account here.
                    let mut c = if handle.trim().is_empty() {
                        // No username: the passkey says which account this is.
                        let provider = provider.ok_or_else(|| cryptiom_client::ClientError::Local("leave the username empty only when signing in with a passkey; choose a passkey option below, or type your username".into()))?;
                        Client::sign_in_with_passkey(&profile, &passphrase, &home_link, &password, provider)?
                    } else if pairing.trim().is_empty() { Client::sign_in_with_password(&profile, &passphrase, &home_link, &handle, &password, provider)? } else { Client::join_account(&profile, &passphrase, &home_link, &handle, &password, &pairing, provider)? };
                    if let Some(m) = method
                        && let Err(e) = std::fs::write(method_file(&profile), m)
                    {
                        tracing::warn!(error = %e, "could not remember the passkey method");
                    }
                    let _ = c.poll();
                    send(Event::Ready(snapshot(&c)));
                    client = Some(c);
                }
                Command::Unlock { passphrase } if crate::security::is_duress(&profile, &passphrase) => {
                    // Nothing is said, asked, or sent anywhere: every account here is deleted and the app is a fresh install.
                    for mut c in client.take().into_iter().chain(parked.drain().map(|(_, c)| c)) {
                        let _ = c.leave_call();
                        c.go_offline();
                    }
                    news.clear();
                    if let Err(e) = crate::security::wipe(&profile, &accounts.all_paths()) {
                        tracing::warn!(error = %e, "the duress wipe left something behind");
                    }
                    wiped = true;
                }
                Command::Unlock { passphrase } => {
                    send(Event::Busy("Unlocking...".into()));
                    // An account with a passkey asks for it right here, so the provider is ready before the password is tried.
                    let method = std::fs::read_to_string(method_file(&profile)).unwrap_or_default();
                    let provider = match method.trim() {
                        m @ ("phone" | "key") => Some(passkey_provider(m, tx, pin_slot)?),
                        _ => None,
                    };
                    let mut c = Client::unlock(&profile, &passphrase, provider)?;
                    let _ = c.poll();
                    let _ = c.refresh_team();
                    send(Event::Ready(snapshot(&c)));
                    client = Some(c);
                }
                other => {
                    // The window tells the controller what is on screen and what to hide as soon as it opens, before anyone has signed in. That is
                    // not something to complain about on the sign-in screen: there is nothing to apply it to yet (the censor setting is sent again
                    // once signed in).
                    if client.is_none() && matches!(other, Command::Watch { .. } | Command::WatchTyping { .. } | Command::SeenChannel { .. } | Command::Typing { .. } | Command::SetCensor { .. }) {
                        if let Command::SetCensor { level, gore } = &other {
                            scanner.set(*level, *gore);
                        }
                        return Ok(());
                    }
                    let Some(c) = client.as_mut() else { return Err(cryptiom_client::ClientError::Local("sign in first".into())) };
                    match other {
                        Command::CreateGuild { server_link, name } => {
                            send(Event::Busy("Creating the server...".into()));
                            c.create_guild(&server_link, name.trim())?;
                        }
                        Command::CreateChannel { guild, name, kind, parent } => {
                            use cryptiom_client_model::app::LayoutKind;
                            send(Event::Busy("Creating...".into()));
                            let g = gid16(&guild)?;
                            let kind = match kind {
                                LayoutKind::Text => cryptiom_client::NewChannel::Text,
                                LayoutKind::Voice => cryptiom_client::NewChannel::Voice,
                                LayoutKind::Category => cryptiom_client::NewChannel::Category,
                            };
                            c.create_channel(&g, &name, kind, parent.as_deref())?;
                        }
                        Command::MoveChannels { guild, moves } => {
                            c.move_channels(&gid16(&guild)?, &moves)?;
                        }
                        Command::SetChannelPermissions { guild, channel, overwrites } => {
                            c.set_channel_permissions(&gid16(&guild)?, &channel, &overwrites)?;
                        }
                        Command::SyncChannelPermissions { guild, channel } => {
                            c.sync_channel_permissions(&gid16(&guild)?, &channel)?;
                        }
                        Command::DeleteChannel { guild, channel } => {
                            c.delete_channel(&gid16(&guild)?, &channel)?;
                        }
                        Command::CreateInvite { guild, expires_secs, max_uses, requires_approval, role } => {
                            let settings = cryptiom_client::InviteSettings { expires_in: (expires_secs > 0).then(|| std::time::Duration::from_secs(expires_secs)), max_uses, requires_approval, role: unhex16(&role) };
                            c.create_invite(&gid16(&guild)?, &settings)?;
                        }
                        Command::RevokeInvite { guild, invite } => c.revoke_invite(&gid16(&guild)?, &invite)?,
                        Command::CreateWebhook { guild, channel, name } => {
                            let channel = cryptiom_core::ChannelId::from_bytes(unhex16(&channel).ok_or_else(|| cryptiom_client::ClientError::Local("unknown channel".into()))?);
                            c.create_webhook(&gid16(&guild)?, &channel, name.trim())?;
                        }
                        Command::RevokeWebhook { guild, webhook } => c.revoke_webhook(&gid16(&guild)?, &webhook)?,
                        Command::SaveCard { display_name, status_text, about, accent, avatar_path, clear_avatar } => {
                            let avatar = if clear_avatar {
                                Some(Vec::new())
                            } else if avatar_path.trim().is_empty() {
                                None
                            } else {
                                let path = avatar_path.trim();
                                Some(std::fs::read(path).map_err(|e| cryptiom_client::ClientError::Local(format!("could not read the picture {path}: {e}")))?)
                            };
                            let card = cryptiom_client::card::Card { display_name: display_name.trim().to_owned(), status_text: status_text.trim().to_owned(), about: about.trim().to_owned(), accent };
                            c.set_my_card(card, avatar)?;
                            send(Event::Notice("Profile saved.".into()));
                            send(Event::Snapshot(snapshot(c)));
                        }
                        Command::SaveGuildPersona { guild, display_name, status_text, about, accent } => {
                            let card = cryptiom_client::card::Card { display_name: display_name.trim().to_owned(), status_text: status_text.trim().to_owned(), about: about.trim().to_owned(), accent };
                            c.set_guild_persona(&gid16(&guild)?, card)?;
                            send(Event::Notice("Server persona saved for this server.".into()));
                            send(Event::Snapshot(snapshot(c)));
                        }
                        Command::ClearGuildPersona { guild } => {
                            c.clear_guild_persona(&gid16(&guild)?)?;
                            send(Event::Notice("Server persona removed.".into()));
                            send(Event::Snapshot(snapshot(c)));
                        }
                        Command::Ignore { account, on } => {
                            if on { c.ignore(&account)? } else { c.unignore(&account)? }
                            send(Event::Snapshot(snapshot(c)));
                        }
                        Command::Block { account, on } => {
                            if on { c.block(&account)? } else { c.unblock(&account)? }
                            send(Event::Snapshot(snapshot(c)));
                        }
                        Command::Preview { url } => {
                            // On its own thread, a few at a time: a slow website must not hold up the app.
                            static BUSY: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
                            use std::sync::atomic::Ordering;
                            let (events, scanner) = (tx.clone(), scanner.clone());
                            if BUSY.fetch_add(1, Ordering::SeqCst) >= 3 {
                                BUSY.fetch_sub(1, Ordering::SeqCst);
                                let _ = events.send(Event::Preview { url, page: None });
                            } else {
                                exec::spawn_blocking(move || {
                                    let page = crate::preview::fetch(&url).map_err(|e| tracing::debug!(error = %e, "no preview")).ok().map(|p| {
                                        let mut snap = cryptiom_client_model::app::PreviewSnap { title: emoji::clean(&p.snap.title), description: emoji::clean(&p.snap.description), site: emoji::clean(&p.snap.site), image: None, color: p.snap.color, large_image: p.snap.large_image, image_alt: emoji::clean(&p.snap.image_alt), kind: p.snap.kind.clone(), author: emoji::clean(&p.snap.author), duration_secs: p.snap.duration_secs, video_url: p.snap.video_url.clone() };
                                        if let Some(image_url) = p.image {
                                            match crate::preview::fetch_image(&image_url) {
                                                Ok(bytes) => {
                                                    // The picture is looked at on this computer like any picture in a message, and hidden by the same settings.
                                                    use std::hash::{Hash, Hasher};
                                                    let mut h = std::collections::hash_map::DefaultHasher::new();
                                                    image_url.hash(&mut h);
                                                    let id = format!("preview.{:016x}", h.finish());
                                                    scanner.submit(id.clone(), bytes.clone());
                                                    let _ = events.send(Event::FileReady { file_id: id.clone(), bytes });
                                                    snap.image = Some(id);
                                                }
                                                Err(e) => tracing::debug!(error = %e, "no preview picture"),
                                            }
                                        }
                                        snap
                                    });
                                    BUSY.fetch_sub(1, Ordering::SeqCst);
                                    let _ = events.send(Event::Preview { url, page });
                                });
                            }
                        }
                        Command::WebImage { url } => {
                            // On its own thread, a few at a time. The picture is looked at on this computer like any picture in a message, and hidden by the same settings.
                            static BUSY: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
                            use std::sync::atomic::Ordering;
                            let (events, scanner) = (tx.clone(), scanner.clone());
                            if BUSY.fetch_add(1, Ordering::SeqCst) >= 4 {
                                BUSY.fetch_sub(1, Ordering::SeqCst);
                                let _ = events.send(Event::WebImage { url, id: None });
                            } else {
                                exec::spawn_blocking(move || {
                                    let id = match crate::preview::fetch_web_image(&url) {
                                        Ok(bytes) => {
                                            use std::hash::{Hash, Hasher};
                                            let mut h = std::collections::hash_map::DefaultHasher::new();
                                            url.hash(&mut h);
                                            let id = format!("web.{:016x}", h.finish());
                                            scanner.submit(id.clone(), bytes.clone());
                                            let _ = events.send(Event::FileReady { file_id: id.clone(), bytes });
                                            Some(id)
                                        }
                                        Err(e) => {
                                            tracing::debug!(error = %e, "no picture");
                                            None
                                        }
                                    };
                                    BUSY.fetch_sub(1, Ordering::SeqCst);
                                    let _ = events.send(Event::WebImage { url, id });
                                });
                            }
                        }
                        Command::WebVideo { url } => {
                            // On its own thread, one at a time (a video is big). It is played from memory and never written to disk.
                            static BUSY: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
                            use std::sync::atomic::Ordering;
                            let events = tx.clone();
                            if BUSY.fetch_add(1, Ordering::SeqCst) >= 1 {
                                BUSY.fetch_sub(1, Ordering::SeqCst);
                                cryptiom_notify::warn("video", "Another video is still being fetched; try again in a moment.");
                                let _ = events.send(Event::WebVideo { url, id: None });
                            } else {
                                exec::spawn_blocking(move || {
                                    if cryptiom_client_model::links::video_site(&url) {
                                        // A video site: found out what it offers, then played as it arrives (nothing is fetched whole).
                                        let id = match crate::stream::resolve(&url) {
                                            Ok(source) => {
                                                use std::hash::{Hash, Hasher};
                                                let mut h = std::collections::hash_map::DefaultHasher::new();
                                                url.hash(&mut h);
                                                let id = format!("webs.{:016x}", h.finish());
                                                cryptiom_video::stream::stash(&id, source);
                                                Some(id)
                                            }
                                            Err(e) => {
                                                cryptiom_notify::error("video", format!("That video could not be played: {e}"));
                                                None
                                            }
                                        };
                                        BUSY.fetch_sub(1, Ordering::SeqCst);
                                        let _ = events.send(Event::WebVideo { url, id });
                                        return;
                                    }
                                    let id = match crate::preview::fetch_video(&url) {
                                        Ok(bytes) => {
                                            use std::hash::{Hash, Hasher};
                                            let mut h = std::collections::hash_map::DefaultHasher::new();
                                            url.hash(&mut h);
                                            let id = format!("webv.{:016x}", h.finish());
                                            let _ = events.send(Event::FileReady { file_id: id.clone(), bytes });
                                            Some(id)
                                        }
                                        Err(e) => {
                                            cryptiom_notify::error("video", format!("That video could not be played: {e}"));
                                            None
                                        }
                                    };
                                    BUSY.fetch_sub(1, Ordering::SeqCst);
                                    let _ = events.send(Event::WebVideo { url, id });
                                });
                            }
                        }
                        Command::WebAudio { url } => {
                            // One at a time, on its own thread. A whole song is read as it plays (nothing is fetched whole); a preview is a small file.
                            static BUSY: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
                            use std::sync::atomic::Ordering;
                            let events = tx.clone();
                            if BUSY.fetch_add(1, Ordering::SeqCst) >= 1 {
                                BUSY.fetch_sub(1, Ordering::SeqCst);
                                cryptiom_notify::warn("music", "Another song is still being fetched; try again in a moment.");
                                let _ = events.send(Event::WebAudio { url, id: None, queue: Vec::new() });
                            } else {
                                exec::spawn_blocking(move || {
                                    use std::hash::{Hash, Hasher};
                                    let mut h = std::collections::hash_map::DefaultHasher::new();
                                    url.hash(&mut h);
                                    let key = h.finish();
                                    let (id, queue) = if cryptiom_client_model::links::music_stream_site(&url) {
                                        match crate::stream::resolve_audio(&url) {
                                            Ok((source, queue)) => {
                                                let id = format!("webs.{key:016x}");
                                                cryptiom_video::stream::stash(&id, source);
                                                (Some(id), queue)
                                            }
                                            Err(e) => {
                                                cryptiom_notify::error("music", format!("That song could not be played: {e}"));
                                                (None, Vec::new())
                                            }
                                        }
                                    } else if cryptiom_client_model::links::music_preview_site(&url) {
                                        match crate::preview::fetch_preview_audio(&url) {
                                            Ok((bytes, _title)) => {
                                                let id = format!("webm.{key:016x}");
                                                let _ = events.send(Event::FileReady { file_id: id.clone(), bytes });
                                                (Some(id), Vec::new())
                                            }
                                            Err(e) => {
                                                cryptiom_notify::error("music", format!("That preview could not be played: {e}"));
                                                (None, Vec::new())
                                            }
                                        }
                                    } else {
                                        (None, Vec::new())
                                    };
                                    BUSY.fetch_sub(1, Ordering::SeqCst);
                                    let _ = events.send(Event::WebAudio { url, id, queue });
                                });
                            }
                        }
                        Command::Typing { guild, channel, typing } => {
                            // Best effort: a failure to say so is not worth interrupting the person for.
                            let (g, ch) = ids(&guild, &channel)?;
                            if let Err(e) = c.set_typing(&g, &ch, typing) {
                                tracing::debug!(error = %e, "typing was not sent");
                            }
                        }
                        Command::WatchTyping { channel } => {
                            if watching != channel {
                                watching = channel;
                                typers.clear();
                                kick_typing = true;
                                if let Some((guild, channel)) = watching.clone() {
                                    send(Event::Typing { guild, channel, names: Vec::new() });
                                }
                            }
                        }
                        Command::SetCensor { level, gore } => scanner.set(level, gore),
                        Command::Watch { guilds } => {
                            c.set_watch(Some(guilds.iter().filter_map(|g| gid16(g).ok()).collect()));
                        }
                        Command::SeenChannel { guild, channel } => {
                            c.clear_pings(&guild, Some(&channel));
                            send(Event::Snapshot(snapshot(c)));
                        }
                        Command::SetPingLevel { guild, level } => {
                            c.set_ping_level(
                                &gid16(&guild)?,
                                match level {
                                    NotifyLevel::Nothing => cryptiom_pings::Level::Nothing,
                                    NotifyLevel::Mentions => cryptiom_pings::Level::Mentions,
                                    NotifyLevel::All => cryptiom_pings::Level::All,
                                },
                            )?;
                        }
                        Command::SetStatus { status } => c.set_status(match status {
                            Status::Online => cryptiom_client::Presence::Online,
                            Status::Idle => cryptiom_client::Presence::Idle,
                            Status::DoNotDisturb => cryptiom_client::Presence::DoNotDisturb,
                            Status::Invisible => cryptiom_client::Presence::Invisible,
                        }),
                        Command::Join { link } => {
                            send(Event::Busy("Joining...".into()));
                            match c.application_form(link.trim())? {
                                // The invite needs approval: the person answers the server's questions first.
                                Some(form) => {
                                    send(Event::Apply { link: link.trim().to_owned(), guild_name: form.guild_name, description: emoji::clean(&form.description), traits: form.traits.iter().map(|t| emoji::clean(t)).collect(), questions: form.questions });
                                    return Ok(());
                                }
                                None => {
                                    c.join(link.trim())?;
                                }
                            }
                        }
                        Command::Apply { link, answers } => {
                            c.apply(link.trim(), answers)?;
                            send(Event::Notice("Your application was sent. You will be let in as soon as someone accepts it.".into()));
                        }
                        Command::SetQuestions { guild, questions } => c.set_application_questions(&gid16(&guild)?, questions)?,
                        Command::AcceptApplication { guild, member } => c.accept_application(&gid16(&guild)?, &member)?,
                        Command::RejectApplication { guild, member } => c.reject_application(&gid16(&guild)?, &member)?,
                        Command::Send { guild, channel, text, reply_to, reply_ping, mode } => {
                            let (g, ch) = ids(&guild, &channel)?;
                            let mode = match mode {
                                SendMode::Everyone => cryptiom_client::SendMode::Everyone,
                                SendMode::Only { accounts, roles } => cryptiom_client::SendMode::Only { accounts, roles },
                                SendMode::Unencrypted => cryptiom_client::SendMode::Unencrypted,
                            };
                            c.send_as_replying(&g, &ch, &text, reply_to.as_deref(), reply_ping, &mode)?;
                        }
                        Command::ReportMessage { guild, channel, message, reason, note } => {
                            let (g, ch) = ids(&guild, &channel)?;
                            c.report_message(&g, &ch, &message, &reason, &note)?;
                            send(Event::Notice("Report sent. The moderators of this server can now see that message, and that you reported it.".into()));
                        }
                        Command::DismissReport { guild, report } => {
                            let g = unhex16(&guild).map(cryptiom_core::GuildId::from_bytes).ok_or_else(|| cryptiom_client::ClientError::Local("unknown server".into()))?;
                            c.dismiss_report(&g, &report)?;
                        }
                        Command::RefreshReports => c.refresh_reports(true)?,
                        Command::EditMessage { guild, channel, message, text } => {
                            let (g, ch) = ids(&guild, &channel)?;
                            c.edit(&g, &ch, &message, text.trim())?;
                        }
                        Command::DeleteMessage { guild, channel, message } => {
                            let (g, ch) = ids(&guild, &channel)?;
                            c.delete(&g, &ch, &message)?;
                        }
                        Command::React { guild, channel, message, emoji, add } => {
                            let (g, ch) = ids(&guild, &channel)?;
                            c.react(&g, &ch, &message, &emoji, add)?;
                        }
                        Command::SendFiles { guild, channel, files, pasted, caption } => {
                            let (g, ch) = ids(&guild, &channel)?;
                            send(Event::Busy("Encrypting and uploading...".into()));
                            let files: Vec<(PathBuf, String, bool)> = files.into_iter().map(|(path, name, spoiler)| (PathBuf::from(path), name, spoiler)).collect();
                            if pasted.is_empty() {
                                c.send_files_as(&g, &ch, &files, &caption)?;
                            } else {
                                // Pictures from the clipboard go from memory, in the same message as any files.
                                let mut all = Vec::with_capacity(files.len() + pasted.len());
                                for (path, name, spoiler) in &files {
                                    let bytes = std::fs::read(path).map_err(|e| cryptiom_client::ClientError::Local(format!("cannot read {}: {e}", path.display())))?;
                                    all.push((name.clone(), bytes, *spoiler));
                                }
                                all.extend(pasted);
                                c.send_attachments(&g, &ch, all, &caption)?;
                            }
                        }
                        Command::FetchFile { guild, file_id } => {
                            let g = GuildId::from_bytes(unhex16(&guild).ok_or_else(|| cryptiom_client::ClientError::Local("unknown server".into()))?);
                            let bytes = c.fetch_file(&g, &file_id)?;
                            scanner.submit(file_id.clone(), bytes.clone());
                            send(Event::FileReady { file_id, bytes });
                            return Ok(());
                        }
                        Command::SaveFile { guild, file_id, name } => {
                            let g = GuildId::from_bytes(unhex16(&guild).ok_or_else(|| cryptiom_client::ClientError::Local("unknown server".into()))?);
                            // Decrypted a piece at a time straight into the new file: a big video is never held in memory.
                            send(Event::Busy("Downloading and decrypting...".into()));
                            let path = unique_download_path(&safe_file_name(&name));
                            c.save_file(&g, &file_id, &path)?;
                            send(Event::Notice(format!("Saved to {}", path.display())));
                            return Ok(());
                        }
                        Command::JoinCall { guild, channel } => {
                            let (g, ch) = ids(&guild, &channel)?;
                            send(Event::Busy("Connecting to voice...".into()));
                            c.join_call(&g, &ch)?;
                            send(Event::Call(call_snap(c)));
                        }
                        Command::LeaveCall => {
                            c.leave_call()?;
                            send(Event::Call(None));
                        }
                        Command::SetAudio { audio } => c.set_audio(audio),
                        Command::SetVoiceBitrate { guild, channel, kbps, lossless } => {
                            let (g, ch) = ids(&guild, &channel)?;
                            c.set_voice_bitrate(&g, &ch, kbps, lossless)?;
                        }
                        Command::SetCallState { muted, deafened, live, priority } => {
                            c.set_call_state(muted, deafened, live, priority)?;
                            send(Event::Call(call_snap(c)));
                        }
                        Command::Kick { guild, member } => c.kick(&gid16(&guild)?, &member)?,
                        Command::Ban { guild, member } => c.ban(&gid16(&guild)?, &member)?,
                        Command::Unban { guild, member } => c.unban(&gid16(&guild)?, &member)?,
                        Command::SaveRole { guild, role, name, color, permissions, default } => {
                            let spec = cryptiom_client::RoleSpec { name, color, permissions, default };
                            match role {
                                Some(role) => c.edit_role(&gid16(&guild)?, &role, &spec)?,
                                None => c.create_role_with(&gid16(&guild)?, &spec)?,
                            }
                        }
                        Command::Timeout { guild, member, secs } => c.timeout(&gid16(&guild)?, &member, secs)?,
                        Command::EndTimeout { guild, member } => c.end_timeout(&gid16(&guild)?, &member)?,
                        Command::SendPoll { guild, channel, question, options, multi, ends_secs } => {
                            let (g, ch) = ids(&guild, &channel)?;
                            c.send_poll(&g, &ch, &question, &options, multi, (ends_secs > 0).then(|| std::time::Duration::from_secs(ends_secs)), None)?;
                        }
                        Command::Vote { guild, channel, poll, choices } => {
                            let (g, ch) = ids(&guild, &channel)?;
                            c.vote(&g, &ch, &poll, &choices)?;
                        }
                        Command::SendInThread { guild, channel, root, text } => {
                            let (g, ch) = ids(&guild, &channel)?;
                            c.send_in_thread(&g, &ch, &root, &text)?;
                        }
                        Command::SaveEvent { guild, id, title, description, starts_at, ends_at, place, channel } => {
                            let channel = channel.map(|ch| ids(&guild, &ch)).transpose()?.map(|(_, ch)| ch);
                            c.save_event(&gid16(&guild)?, id.as_deref(), &title, &description, starts_at, ends_at, &place, channel.as_ref())?
                        }
                        Command::DeleteEvent { guild, id } => c.delete_event(&gid16(&guild)?, &id)?,
                        Command::EventInterest { guild, id, interested } => c.event_interest(&gid16(&guild)?, &id, interested)?,
                        Command::VoiceModerate { guild, channel, member, what, to } => {
                            let (g, ch) = ids(&guild, &channel)?;
                            let to = to.map(|t| ids(&guild, &t)).transpose()?.map(|(_, t)| t);
                            c.voice_moderate(&g, &ch, &member, &what, to.as_ref())?;
                            send(Event::Snapshot(snapshot(c)));
                        }
                        Command::CreateThread { guild, channel, name, private, members, root } => {
                            let (g, ch) = ids(&guild, &channel)?;
                            c.create_thread(&g, &ch, &name, private, &members, root.as_deref())?;
                        }
                        Command::UpdateThread { guild, channel, thread, name, archived, members } => {
                            let (g, ch) = ids(&guild, &channel)?;
                            c.update_thread(&g, &ch, &thread, name.as_deref(), archived, members.as_deref())?;
                        }
                        Command::AddExpression { guild, sound, name, path } => {
                            let path = PathBuf::from(path.trim().trim_matches('"'));
                            let bytes = std::fs::read(&path).map_err(|e| cryptiom_client::ClientError::Local(format!("could not read {}: {e}", path.display())))?;
                            let file_name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                            // With no name typed, the file's own name (without its ending) is used, made to fit.
                            let name = if name.trim().is_empty() { path.file_stem().map(|n| n.to_string_lossy().chars().map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' }).take(32).collect::<String>()).unwrap_or_default() } else { name };
                            send(Event::Busy("Adding...".into()));
                            c.add_expression(&gid16(&guild)?, sound, &name, &file_name, bytes)?;
                        }
                        Command::RenameExpression { guild, id, name } => c.rename_expression(&gid16(&guild)?, &id, &name)?,
                        Command::DeleteExpression { guild, id } => c.delete_expression(&gid16(&guild)?, &id)?,
                        Command::FetchExpression { guild, hash } => {
                            let bytes = c.expression_file(&gid16(&guild)?, &hash)?;
                            let file_id = format!("expr.{hash}");
                            // A custom emoji is a picture like any other: looked at here, and hidden by the same settings.
                            scanner.submit(file_id.clone(), bytes.to_vec());
                            send(Event::FileReady { file_id, bytes: bytes.to_vec() });
                            return Ok(());
                        }
                        Command::PlaySound { guild, hash } => match hash {
                            Some(hash) => c.play_sound(&gid16(&guild)?, &hash)?,
                            None => c.stop_sound(),
                        },
                        Command::SaveServerProfile { guild, name, description, traits, default_notify } => {
                            let profile = cryptiom_client::ServerProfile { name, description, traits, default_notify: default_notify.map(|n| match n { NotifyLevel::Nothing => 0, NotifyLevel::Mentions => 1, NotifyLevel::All => 2 }) };
                            c.set_server_profile(&gid16(&guild)?, &profile)?;
                        }
                        Command::Team(action) => {
                            use cryptiom_client_model::app::TeamCommand;
                            match action {
                                TeamCommand::Refresh => c.refresh_team()?,
                                TeamCommand::MakeCode { days, uses } => c.team_make_code(days, uses)?,
                                TeamCommand::SetRegistration { mode, questions } => c.team_set_registration(&mode, &questions)?,
                                TeamCommand::SetPasskeys { enabled, rp_id, origins } => c.team_set_passkeys(enabled, &rp_id, &origins)?,
                                TeamCommand::Act { who, action } => c.team_act(&who, &action)?,
                                TeamCommand::SaveRole { id, name, rights, rank } => c.team_save_role(id.as_deref(), &name, rights, rank)?,
                                TeamCommand::RemoveRole { id } => c.team_remove_role(&id)?,
                                TeamCommand::Assign { who, role, on } => c.team_assign(&who, &role, on)?,
                            }
                            send(Event::Snapshot(snapshot(c)));
                            return Ok(());
                        }
                        Command::SetNickname { guild, member, nickname } => c.set_nickname(&gid16(&guild)?, &member, &nickname)?,
                        Command::DeleteRole { guild, role } => c.delete_role(&gid16(&guild)?, &role)?,
                        Command::SetRole { guild, member, role, assign } => c.set_role(&gid16(&guild)?, &member, &role, assign)?,
                        Command::StartDm { handle } => {
                            let peer = c.start_dm(&handle)?;
                            send(Event::Snapshot(snapshot(c)));
                            send(Event::OpenDm { peer });
                            return Ok(());
                        }
                        Command::StartDmWith { account } => {
                            let peer = c.start_dm_with(&account)?;
                            send(Event::Snapshot(snapshot(c)));
                            send(Event::OpenDm { peer });
                            return Ok(());
                        }
                        Command::Safety { peer, verified } => {
                            if let Some(v) = verified {
                                c.set_verified(&peer, v)?;
                                send(Event::Snapshot(snapshot(c)));
                            }
                            let view = c.safety_number(&peer)?;
                            send(Event::Safety { peer, number: view.number, state: safety_state(Some(view.status)) });
                            return Ok(());
                        }
                        Command::RevokeDevice { device } => c.revoke_device(&device)?,
                        Command::AddComputer => {
                            use cryptiom_client_model::app::PairingUpdate;
                            let outcome = c.pair_new_device(|text| {
                                send(Event::Pairing(PairingUpdate::Code(text.to_owned())));
                            }, cryptiom_client::pairing::PAIRING_WAIT);
                            match outcome {
                                Ok(()) => {
                                    send(Event::Pairing(PairingUpdate::Done("The new computer was added. It can now sign in and join your servers.".into())));
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "adding a computer failed");
                                    send(Event::Pairing(PairingUpdate::Failed(e.user_message())));
                                }
                            }
                            return Ok(());
                        }
                        Command::JoinAccount { .. } | Command::RecoverAccount { .. } => return Ok(()),
                        Command::AddPasskey { phone } => {
                            use cryptiom_client_model::app::PasskeyUpdate;
                            let method = if phone { "phone" } else { "key" };
                            send(Event::Passkey(PasskeyUpdate::Message(if phone { "Starting... a QR code will appear.".into() } else { "Starting... plug in or hold up your security key.".into() })));
                            let outcome = passkey_provider(method, tx, pin_slot).map(|p| c.set_passkey_provider(p)).and_then(|()| c.add_passkey());
                            match outcome {
                                Ok(()) => {
                                    // Remember how to ask for it at the next sign-in.
                                    if let Err(e) = std::fs::write(method_file(&profile), method) {
                                        tracing::warn!(error = %e, "could not remember the passkey method");
                                    }
                                    send(Event::Passkey(PasskeyUpdate::Done("Passkey added. From now on, signing in needs it as well as your password.".into())));
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "adding a passkey failed");
                                    send(Event::Passkey(PasskeyUpdate::Failed(e.user_message())));
                                }
                            }
                            return Ok(());
                        }
                        Command::PasskeyPin { .. } => return Ok(()),
                        Command::ChangePassword { current, new } => {
                            c.change_password(&current, &new)?;
                            send(Event::Notice("Your password was changed. Other devices will be asked to sign in again.".into()));
                            return Ok(());
                        }
                        Command::SendDm { peer, text } => c.dm_send(&peer, &text)?,
                        Command::AcceptDm { peer } => c.dm_accept(&peer)?,
                        Command::DeclineDm { peer } => c.dm_decline(&peer)?,
                        Command::CreateAccount { .. } | Command::Unlock { .. } | Command::SwitchAccount { .. } | Command::AddAccount | Command::RemoveAccount { .. } | Command::Lock | Command::SetDuress { .. } | Command::Quit => return Err(cryptiom_client::ClientError::Local("internal error: a sign-in command reached the signed-in handler".into())),
                    }
                    send(Event::Snapshot(snapshot(c)));
                }
            }
            Ok(())
        })();
        if wiped {
            profile = accounts.first_path();
            sent_avatar = None;
            watching = None;
            labelled = false;
            send(Event::Wiped);
            send(Event::Start { profile_exists: false });
            send(list_of(&profile, false, &parked, &news));
            send(Event::DuressSet(false));
            break 'body;
        }
        if result.is_ok()
            && let Some(next) = go_to.take()
        {
            // The account that was shown stays unlocked and online in the background, except that a call ends:
            // voice is one place at a time.
            if let Some(mut c) = client.take() {
                let _ = c.leave_call();
                // An account that is not shown looks at no guild all the time; it hears of them by ping.
                c.set_watch(Some(Vec::new()));
                parked.insert(accounts.id_for(&profile), c);
            }
            sent_avatar = None;
            let next_id = accounts.id_for(&next);
            profile = next;
            news.remove(&next_id);
            if let Some(c) = parked.remove(&next_id) {
                // Already unlocked: no passphrase needed, it just comes to the front.
                labelled = true;
                send(Event::Reset);
                send(Event::Ready(snapshot(&c)));
                client = Some(c);
            } else {
                labelled = false;
                send(Event::Start { profile_exists: profile.exists() });
                send(Event::DuressSet(crate::security::is_set(&profile)));
            }
            send(list_of(&profile, client.is_some(), &parked, &news));
        }
        if !labelled && let Some(c) = client.as_ref() {
            labelled = true;
            crate::accounts::remember(&profile, c.handle());
            send(list_of(&profile, true, &parked, &news));
        }
        if let Err(e) = result {
            tracing::warn!(error = %e, "command failed");
            if let cryptiom_client::ClientError::ApplicationNeeded(questions) = &e {
                send(Event::ApplicationQuestions(questions.clone()));
            }
            if !send(Event::Error(e.user_message())) {
                ended = true;
            }
        }
        }
        core.profile = profile;
        core.client = client;
        core.labelled = labelled;
        core.watching = watching;
        core.typers = typers;
        core.sent_avatar = sent_avatar;
        pk.clients = parked;
        pk.news = news;
        drop(pk);
        drop(core);
        if kick_typing {
            let _ = ctx.typing_kick.send(());
        }
    }
    // The window closed: say so, so others do not wait for the declaration to expire.
    ctx.closed.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut core = ctx.core.lock().await;
    if let Some(c) = core.client.as_mut() {
        c.go_offline();
    }
    for c in ctx.parked.lock().await.clients.values_mut() {
        c.go_offline();
    }
    let _ = ctx.publish.send(());
    let _ = ctx.typing_kick.send(());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The controller on a thread of its own (the engine is not running in a test, so `exec::spawn` falls back to one).
    fn start_for_test(profile: PathBuf) -> (CommandSender<Command>, EventReceiver<Event>) {
        let (tx, rx, work) = start(profile);
        exec::spawn(work);
        (tx, rx)
    }

    #[test]
    fn a_fresh_install_says_so_and_refuses_commands_before_sign_in() {
        let dir = std::env::temp_dir().join(format!("cryptiom-controller-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (tx, rx) = start_for_test(dir.join("nothing.profile"));
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::Start { profile_exists: false });
        assert!(matches!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::Accounts { list, .. } if list.len() == 1));
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::DuressSet(false));
        tx.send(Command::Send { guild: "00".repeat(16), channel: "00".repeat(16), text: "hi".into(), reply_to: None, reply_ping: true, mode: Default::default() }).unwrap();
        assert!(matches!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::Error(m) if m.contains("sign in")));
        tx.send(Command::Unlock { passphrase: "x".into() }).unwrap();
        assert!(matches!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::Busy(_)));
        assert!(matches!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), Event::Error(_)), "there is no profile to unlock");
        drop(tx);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_duress_password_wipes_every_account_without_a_word_and_a_wrong_one_does_not() {
        let dir = std::env::temp_dir().join(format!("cryptiom-duress-controller-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = dir.join("profile.bin");
        // Two accounts' worth of files (their contents are not read before the duress check).
        for name in ["profile.bin", "profile-2.bin"] {
            std::fs::write(dir.join(name), b"encrypted profile").unwrap();
            std::fs::write(dir.join(name).with_extension("label"), "someone").unwrap();
        }
        crate::security::set(&first, Some("panic word")).unwrap();
        let (tx, rx) = start_for_test(first.clone());
        let next = || rx.recv_timeout(Duration::from_secs(20)).unwrap();
        assert_eq!(next(), Event::Start { profile_exists: true });
        assert!(matches!(next(), Event::Accounts { list, .. } if list.len() == 2));
        assert_eq!(next(), Event::DuressSet(true));

        // A wrong passphrase is only wrong: nothing is deleted.
        tx.send(Command::Unlock { passphrase: "not it".into() }).unwrap();
        assert!(matches!(next(), Event::Busy(_)));
        assert!(matches!(next(), Event::Error(_)));
        assert!(first.exists() && dir.join("profile-2.bin").exists());

        // The duress password says nothing and takes everything.
        tx.send(Command::Unlock { passphrase: "panic word".into() }).unwrap();
        assert_eq!(next(), Event::Wiped);
        assert_eq!(next(), Event::Start { profile_exists: false });
        assert!(matches!(next(), Event::Accounts { list, .. } if list.len() == 1 && !list[0].named));
        assert_eq!(next(), Event::DuressSet(false));
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name()).collect();
        assert!(left.is_empty(), "nothing is left on disk: {left:?}");
        drop(tx);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn locking_returns_to_the_passphrase_and_deletes_nothing() {
        let dir = std::env::temp_dir().join(format!("cryptiom-lock-controller-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = dir.join("profile.bin");
        std::fs::write(&first, b"encrypted profile").unwrap();
        let (tx, rx) = start_for_test(first.clone());
        let next = || rx.recv_timeout(Duration::from_secs(20)).unwrap();
        assert_eq!(next(), Event::Start { profile_exists: true });
        let _accounts = next();
        assert_eq!(next(), Event::DuressSet(false));
        tx.send(Command::Lock).unwrap();
        assert_eq!(next(), Event::Start { profile_exists: true }, "back to the unlock screen");
        assert!(first.exists());
        drop(tx);
        std::fs::remove_dir_all(&dir).ok();
    }
}

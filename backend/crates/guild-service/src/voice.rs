//! Voice and stage presence: who is in which call, and in what role.
//!
//! RFC 0001 section 16. Media never touches this code: the server only coordinates membership,
//! enforces who may join and speak, and announces changes. Presence is ephemeral (never persisted).
//! Every voice and stage channel has an attached text channel, so a call's chat is an ordinary
//! encrypted channel that anyone who can see the call can read.

use cryptiom_core::MutexExt;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Mutex;

use cryptiom_core::{AccountRef, ChannelId, DeviceId, ErrorCode, GuildId, ProtocolError, UtcMicros};
use cryptiom_eventing::Event;
use cryptiom_guild_state::{ChannelKind, GuildState, Permissions};
use cryptiom_rate_limit::{Operation, Request};
use cryptiom_storage::GuildBackend;
use cryptiom_voice::CallJoin;
use cryptiom_voice::relay::MediaTicket;

use crate::service::{GuildService, Session};

pub use cryptiom_constants::backend::guild_service::voice::MEDIA_SESSION_SECS;

/// Where the media relay is and the key tickets are sealed to.
#[derive(Clone)]
pub struct MediaRelayInfo {
    /// `host:port` (UDP) that clients send media to.
    pub address: String,
    pub public_key: cryptiom_crypto_suite::hpke::HpkePublicKey,
}

/// What a participant needs to start sending and receiving media.
#[derive(Clone, Debug)]
pub struct MediaGrant {
    pub relay_address: String,
    pub participant: u32,
    pub session_key: [u8; 32],
    pub ticket: Vec<u8>,
    pub session_until: UtcMicros,
}

pub use cryptiom_constants::backend::guild_service::voice::IDLE_TTL_MICROS;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Participant {
    pub account: AccountRef,
    /// The small number the media relay shows on this person's packets, so other participants know whose
    /// SFrame key to use. Unique within the call for as long as they are in it.
    pub slot: u32,
    pub device: DeviceId,
    pub joined_at: UtcMicros,
    pub last_seen: UtcMicros,
    pub muted: bool,
    pub deafened: bool,
    /// May transmit. In a voice channel: holds SPEAK. In a stage: a moderator or someone promoted.
    pub speaker: bool,
    pub hand_raised: bool,
    /// A moderator muted them: the relay is given a ticket that does not let them transmit, whatever their own client does.
    pub server_muted: bool,
    /// A moderator deafened them: the relay is given a ticket that never forwards the call to them.
    pub server_deafened: bool,
    /// Speaking with priority: they may (PRIORITY_SPEAKER) and they asked to (`wants_priority`). Every client turns the others down while they talk.
    pub priority: bool,
    /// Holds PRIORITY_SPEAKER. Having it does nothing by itself: priority speaking is a tool the person switches on.
    pub may_priority: bool,
    /// Their own client asked for priority speaking.
    pub wants_priority: bool,
    /// Broadcasting (the red LIVE mark beside their name): their own client says so.
    pub live: bool,
    /// Their camera is on (allowed only with VIDEO in the channel). Everyone shows a person's picture only while this says it is on.
    pub camera: bool,
    /// When the call began, in Unix microseconds by the server's clock: the moment the first person joined an empty call, kept until it is empty again. The same for
    /// everyone in it. Filled in when a roster is handed out (zero elsewhere).
    pub call_started_micros: i64,
    /// What the server's clock said when the roster was made, in Unix microseconds: with the start it gives the length of the call without the client having to
    /// trust its own clock (the difference between this and the client's own clock is how far apart they are).
    pub server_now_micros: i64,
}

/// What a moderator may do to someone in a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoiceAction {
    Mute(bool),
    Deafen(bool),
    Move(ChannelId),
}

/// Sealed keys waiting for one device: `(position, bytes)`, oldest first.
type Mailbox = VecDeque<(u64, Vec<u8>)>;

#[derive(Default)]
struct Inner {
    rooms: HashMap<(GuildId, ChannelId), BTreeMap<AccountRef, Participant>>,
    location: HashMap<(GuildId, AccountRef), ChannelId>,
    next_slot: HashMap<(GuildId, ChannelId), u32>,
    /// Sealed call keys waiting for a device, oldest first. The server cannot read them.
    mail: HashMap<(GuildId, ChannelId, DeviceId), Mailbox>,
    mail_seq: u64,
    /// Where a moderator sent someone, until their client has asked.
    moved: HashMap<(GuildId, AccountRef), ChannelId>,
    /// When each call began: the moment its first person joined, kept until the last one leaves.
    started: HashMap<(GuildId, ChannelId), UtcMicros>,
}

use cryptiom_constants::backend::guild_service::voice::MAX_MAIL;
use cryptiom_constants::backend::guild_service::voice::MAX_RECIPIENTS;
use cryptiom_constants::backend::guild_service::voice::MAX_SEALED_KEY;

#[derive(Default)]
pub struct VoiceRegistry {
    inner: Mutex<Inner>,
}

impl VoiceRegistry {
    /// Remembers that a moderator moved someone, so their client can follow (it asks once).
    fn note_moved(&self, guild: GuildId, account: AccountRef, to: ChannelId) {
        self.inner.lock_or_recover().moved.insert((guild, account), to);
    }

    fn take_moved(&self, guild: GuildId, account: &AccountRef, _now: UtcMicros) -> Option<ChannelId> {
        self.inner.lock_or_recover().moved.remove(&(guild, *account))
    }

    pub fn participants(&self, guild: &GuildId, channel: &ChannelId) -> Vec<Participant> {
        self.inner.lock_or_recover().rooms.get(&(*guild, *channel)).map(|r| r.values().cloned().collect()).unwrap_or_default()
    }

    pub fn location(&self, guild: &GuildId, account: &AccountRef) -> Option<ChannelId> {
        self.inner.lock_or_recover().location.get(&(*guild, *account)).copied()
    }

    fn remove(&self, guild: &GuildId, account: &AccountRef) -> Option<(ChannelId, Participant)> {
        let mut i = self.inner.lock_or_recover();
        let ch = i.location.remove(&(*guild, *account))?;
        let room = i.rooms.get_mut(&(*guild, ch))?;
        let p = room.remove(account)?;
        // Keys waiting for a device that has left go with it.
        i.mail.remove(&(*guild, ch, p.device));
        if i.rooms.get(&(*guild, ch)).is_some_and(BTreeMap::is_empty) {
            i.rooms.remove(&(*guild, ch));
            i.next_slot.remove(&(*guild, ch));
            // The call is over: the next person to join begins another.
            i.started.remove(&(*guild, ch));
        }
        Some((ch, p))
    }

    /// Slots count up from 1 and are never reused while the call exists.
    fn alloc_slot(&self, guild: GuildId, channel: ChannelId) -> u32 {
        let mut i = self.inner.lock_or_recover();
        let n = i.next_slot.entry((guild, channel)).or_insert(0);
        *n += 1;
        *n
    }

    /// When the call in this channel began, if there is one.
    pub fn started(&self, guild: &GuildId, channel: &ChannelId) -> Option<UtcMicros> {
        self.inner.lock_or_recover().started.get(&(*guild, *channel)).copied()
    }

    fn put(&self, guild: GuildId, channel: ChannelId, p: Participant) {
        let mut i = self.inner.lock_or_recover();
        // The first person into an empty room starts the call.
        if i.rooms.get(&(guild, channel)).is_none_or(BTreeMap::is_empty) {
            i.started.insert((guild, channel), p.joined_at);
        }
        i.location.insert((guild, p.account), channel);
        i.rooms.entry((guild, channel)).or_default().insert(p.account, p);
    }

    fn update(&self, guild: &GuildId, account: &AccountRef, f: impl FnOnce(&mut Participant)) -> Option<(ChannelId, Participant)> {
        let mut i = self.inner.lock_or_recover();
        let ch = *i.location.get(&(*guild, *account))?;
        let p = i.rooms.get_mut(&(*guild, ch))?.get_mut(account)?;
        f(p);
        Some((ch, p.clone()))
    }

    /// Queues sealed keys for devices that are in the room. Returns false when the sender is not in it.
    fn post_mail(&self, guild: GuildId, channel: ChannelId, sender: &AccountRef, items: Vec<(DeviceId, Vec<u8>)>) -> bool {
        let mut i = self.inner.lock_or_recover();
        let Some(room) = i.rooms.get(&(guild, channel)) else { return false };
        if !room.contains_key(sender) {
            return false;
        }
        let here: Vec<DeviceId> = room.values().map(|p| p.device).collect();
        for (device, blob) in items {
            if !here.contains(&device) {
                continue;
            }
            i.mail_seq += 1;
            let n = i.mail_seq;
            let q = i.mail.entry((guild, channel, device)).or_default();
            q.push_back((n, blob));
            while q.len() > MAX_MAIL {
                q.pop_front();
            }
        }
        true
    }

    fn mail_for(&self, guild: GuildId, channel: ChannelId, device: DeviceId, after: u64) -> Vec<(u64, Vec<u8>)> {
        self.inner.lock_or_recover().mail.get(&(guild, channel, device)).map(|q| q.iter().filter(|(n, _)| *n > after).cloned().collect()).unwrap_or_default()
    }

    fn all(&self) -> Vec<(GuildId, ChannelId, Participant)> {
        self.inner.lock_or_recover().rooms.iter().flat_map(|((g, c), r)| r.values().map(move |p| (*g, *c, p.clone()))).collect()
    }
}

fn perr(code: ErrorCode, msg: &str) -> ProtocolError {
    ProtocolError { message: Some(msg.to_owned()), ..ProtocolError::new(code) }
}

impl<S: GuildBackend + 'static> GuildService<S> {
    /// Tells the media relay to end a participant's session now, so someone who was removed, moved or went silent stops being heard at once and not when their ticket
    /// runs out. Best effort (a datagram): a relay that does not get it still ends the session with the ticket.
    fn revoke_on_relay(&self, guild: GuildId, channel: ChannelId, slot: u32) {
        use std::net::ToSocketAddrs;
        let Some(relay) = self.media_relay() else { return };
        let Some(addr) = relay.address.to_socket_addrs().ok().and_then(|mut a| a.next()) else { return };
        let datagram = cryptiom_voice::relay::revoke_datagram(self.installation_signing_key(), (*guild.as_bytes(), *channel.as_bytes()), slot, self.directory_public().now());
        let bind = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        // Best effort: nothing to do about a failure but let the ticket run out.
        let _ = std::net::UdpSocket::bind(bind).and_then(|s| s.send_to(&datagram, addr));
    }

    fn announce_voice(&self, guild: GuildId, channel: ChannelId, p: &Participant, present: bool) {
        if !present {
            self.revoke_on_relay(guild, channel, p.slot);
        }
        self.publish(Event::VoiceStateChanged { guild, channel, account: p.account, present, speaker: p.speaker, muted: p.muted, deafened: p.deafened, hand_raised: p.hand_raised, server_muted: p.server_muted, server_deafened: p.server_deafened, priority: p.priority, live: p.live, camera: p.camera });
    }

    fn voice_channel_state(&self, session: &Session, guild: &GuildId, channel: &ChannelId, need: Permissions) -> Result<(GuildState, ChannelKind), ProtocolError> {
        self.authenticate_public(session)?;
        let state = self.state_public(guild)?;
        let ch = state.channel(channel).ok_or_else(|| perr(ErrorCode::NotFound, "unknown channel"))?;
        if !ch.kind.is_voice() {
            return Err(perr(ErrorCode::Forbidden, "not a voice or stage channel"));
        }
        if !state.permissions_in(&session.account, channel).contains(need) {
            return Err(perr(ErrorCode::Forbidden, "missing permission"));
        }
        let kind = ch.kind;
        Ok((state, kind))
    }

    /// Joins a voice or stage channel with a device-signed `call-join` (which carries the MLS key
    /// package for the call group). Needs VIEW_CHANNEL and CONNECT_VOICE; enforces the user limit; leaves
    /// any other call in this guild. Returns the participants after the join.
    pub fn voice_join(&self, session: &Session, guild: &GuildId, channel: &ChannelId, call_join: &[u8]) -> Result<Vec<Participant>, ProtocolError> {
        let (state, kind) = self.voice_channel_state(session, guild, channel, Permissions::VIEW_CHANNEL | Permissions::CONNECT_VOICE)?;
        self.refuse_if_moved(&state)?;
        let cj = CallJoin::decode(call_join).map_err(|e| perr(ErrorCode::Forbidden, &e.to_string()))?;
        if cj.guild != *guild || cj.channel != *channel || cj.account != session.account || cj.device != session.device {
            return Err(perr(ErrorCode::Forbidden, "the call-join names another guild, channel, or device"));
        }
        let key = self.directory_public().active_key(&session.account, &session.device).ok_or_else(|| perr(ErrorCode::Unauthenticated, "unknown, expired, or revoked device"))?;
        let now = self.directory_public().now();
        cj.verify(&key, now).map_err(|e| perr(ErrorCode::InvalidSignature, &e.to_string()))?;
        self.rate_limit_public(&Request { op: Operation::VoiceJoin, account: session.account, device: session.device, channel: None, guild: Some(*guild), override_limit: None, slow_mode_secs: None })?;

        let limit = state.channel(channel).map_or(0, |c| c.user_limit) as usize;
        let already_here = self.voice().location(guild, &session.account) == Some(*channel);
        if limit > 0 && !already_here && self.voice().participants(guild, channel).len() >= limit {
            return Err(perr(ErrorCode::Forbidden, "the channel is full"));
        }
        if let Some((old, p)) = self.voice().remove(guild, &session.account) {
            self.announce_voice(*guild, old, &p, false);
        }
        let perms = state.permissions_in(&session.account, channel);
        let speaker = match kind {
            ChannelKind::Stage => perms.contains(Permissions::MANAGE_CHANNELS),
            _ => perms.contains(Permissions::SPEAK),
        };
        let p = Participant { account: session.account, slot: self.voice().alloc_slot(*guild, *channel), device: session.device, joined_at: now, last_seen: now, muted: false, deafened: false, speaker, hand_raised: false, server_muted: false, server_deafened: false, priority: false, may_priority: perms.contains(Permissions::PRIORITY_SPEAKER), wants_priority: false, live: false, camera: false, call_started_micros: 0, server_now_micros: 0 };
        self.voice().put(*guild, *channel, p.clone());
        self.announce_voice(*guild, *channel, &p, true);
        Ok(self.roster_of(guild, channel))
    }

    /// Who is in the call, each with when the call began and what time the server thinks it is (the server's count, so everyone sees the same start).
    fn roster_of(&self, guild: &GuildId, channel: &ChannelId) -> Vec<Participant> {
        let now = self.directory_public().now();
        let started = self.voice().started(guild, channel).unwrap_or(now).as_unix_micros();
        self.voice().participants(guild, channel).into_iter().map(|p| Participant { call_started_micros: started, server_now_micros: now.as_unix_micros(), ..p }).collect()
    }

    /// Authorisation to use the media relay for the call the caller is in: a short-lived sealed ticket for
    /// the relay and the session key the client shares with it. Ticket renewal is the same call.
    pub fn voice_media_grant(&self, session: &Session, guild: &GuildId, channel: &ChannelId) -> Result<MediaGrant, ProtocolError> {
        self.authenticate_public(session)?;
        let relay = self.media_relay().ok_or_else(|| perr(ErrorCode::NotFound, "this server has no media relay"))?;
        let me = self.voice().participants(guild, channel).into_iter().find(|p| p.account == session.account).ok_or_else(|| perr(ErrorCode::Forbidden, "join the call first"))?;
        self.rate_limit_public(&Request { op: Operation::VoiceJoin, account: session.account, device: session.device, channel: None, guild: Some(*guild), override_limit: None, slow_mode_secs: None })?;
        let now = self.directory_public().now();
        let micros = |secs: i64| UtcMicros::from_unix_micros(now.as_unix_micros() + secs * 1_000_000);
        let session_until = micros(MEDIA_SESSION_SECS);
        // What the relay lets this person do is decided here, from what moderators did, and not by their own client.
        let mut ticket = MediaTicket::new((*guild.as_bytes(), *channel.as_bytes()), me.slot, micros(60), me.speaker && !me.server_muted, session_until).map_err(|_| perr(ErrorCode::StateConflict, "no entropy available"))?;
        if me.server_deafened {
            ticket = ticket.without_receiving();
        }
        Ok(MediaGrant { relay_address: relay.address.clone(), participant: me.slot, session_key: ticket.session_key, ticket: ticket.seal(self.installation_signing_key(), &relay.public_key).map_err(|e| perr(ErrorCode::StateConflict, &format!("could not seal the media ticket to the relay's key (is the relay's public key in the guild server's config correct?): {e}")))?, session_until })
    }

    pub fn voice_leave(&self, session: &Session, guild: &GuildId) -> Result<bool, ProtocolError> {
        self.authenticate_public(session)?;
        Ok(match self.voice().remove(guild, &session.account) {
            Some((ch, p)) => {
                self.announce_voice(*guild, ch, &p, false);
                true
            }
            None => false,
        })
    }

    /// The heartbeat of a device in a call, every [`HEARTBEAT_SECS`] seconds: it is still there. A device that stops sending it (the app was closed, the computer lost
    /// power or its network) is dropped from the call by [`sweep_voice`](Self::sweep_voice) once [`IDLE_TTL_MICROS`] has passed. `NotFound` says the device is no longer in a
    /// call (it was dropped, moved, or taken out), which the caller sees in the call's list as well.
    pub fn voice_heartbeat(&self, session: &Session, guild: &GuildId) -> Result<(), ProtocolError> {
        self.authenticate_public(session)?;
        let now = self.directory_public().now();
        self.voice().update(guild, &session.account, |p| p.last_seen = now).map(|_| ()).ok_or_else(|| perr(ErrorCode::NotFound, "not in a voice channel"))
    }

    /// Self mute, deafen, live (the LIVE mark), camera and priority speaking (which only takes effect with PRIORITY_SPEAKER). Also counts as a sign of life.
    ///
    /// The server cannot see what is sent, so this is where a camera is allowed: turning one on needs VIDEO in the channel, and what everyone else shows of a person is only
    /// what this says they have on. A person without the right who sends video anyway is not shown.
    #[allow(clippy::too_many_arguments)]
    pub fn voice_update(&self, session: &Session, guild: &GuildId, muted: bool, deafened: bool, live: bool, priority: bool, camera: bool) -> Result<(), ProtocolError> {
        self.authenticate_public(session)?;
        if camera {
            let (channel, _) = self.voice().update(guild, &session.account, |_| {}).ok_or_else(|| perr(ErrorCode::NotFound, "not in a voice channel"))?;
            let state = self.state_public(guild)?;
            if !state.permissions_in(&session.account, &channel).contains(Permissions::VIDEO) {
                return Err(perr(ErrorCode::Forbidden, "you may not turn a camera on in this channel"));
            }
        }
        let now = self.directory_public().now();
        let (ch, p) = self.voice().update(guild, &session.account, |p| {
            p.muted = muted;
            p.deafened = deafened;
            p.live = live;
            p.camera = camera;
            p.wants_priority = priority;
            p.priority = priority && p.may_priority;
            p.last_seen = now;
        }).ok_or_else(|| perr(ErrorCode::NotFound, "not in a voice channel"))?;
        self.announce_voice(*guild, ch, &p, true);
        Ok(())
    }

    /// A moderator acts on someone in a call. Each action needs its own permission in the call's channel (MUTE_MEMBERS, DEAFEN_MEMBERS,
    /// MOVE_MEMBERS), the target must rank below the moderator, and the owner cannot be touched. Mute and deafen reach the relay
    /// through the ticket the target is given (within a minute, when their session is renewed); a move takes them out of the call.
    pub fn voice_moderate(&self, session: &Session, guild: &GuildId, channel: &ChannelId, target: &AccountRef, action: VoiceAction) -> Result<(), ProtocolError> {
        let (state, _) = self.voice_channel_state(session, guild, channel, Permissions::VIEW_CHANNEL | Permissions::CONNECT_VOICE)?;
        let held = state.permissions_in(&session.account, channel);
        let (need, what) = match action {
            VoiceAction::Mute(_) => (Permissions::MUTE_MEMBERS, "mute"),
            VoiceAction::Deafen(_) => (Permissions::DEAFEN_MEMBERS, "deafen"),
            VoiceAction::Move(_) => (Permissions::MOVE_MEMBERS, "move"),
        };
        if !held.contains(need) {
            return Err(perr(ErrorCode::Forbidden, &format!("you may not {what} members here")));
        }
        if *target == *state.owner() || (*target != session.account && state.rank(target) >= state.rank(&session.account)) {
            return Err(perr(ErrorCode::Forbidden, "that person ranks as high as you or higher"));
        }
        if self.voice().location(guild, target) != Some(*channel) {
            return Err(perr(ErrorCode::NotFound, "that person is not in this call"));
        }
        match action {
            VoiceAction::Mute(on) => {
                let (ch, p) = self.voice().update(guild, target, |p| p.server_muted = on).ok_or_else(|| perr(ErrorCode::NotFound, "that person is not in this call"))?;
                self.announce_voice(*guild, ch, &p, true);
            }
            VoiceAction::Deafen(on) => {
                let (ch, p) = self.voice().update(guild, target, |p| p.server_deafened = on).ok_or_else(|| perr(ErrorCode::NotFound, "that person is not in this call"))?;
                self.announce_voice(*guild, ch, &p, true);
            }
            VoiceAction::Move(to) => {
                let destination = state.channel(&to).filter(|c| c.kind.is_voice()).ok_or_else(|| perr(ErrorCode::NotFound, "that is not a voice channel"))?;
                if to == *channel || !held.contains(Permissions::VIEW_CHANNEL) || !state.permissions_in(&session.account, &destination.id).contains(Permissions::VIEW_CHANNEL | Permissions::CONNECT_VOICE) || !state.permissions_in(target, &destination.id).contains(Permissions::VIEW_CHANNEL | Permissions::CONNECT_VOICE) {
                    return Err(perr(ErrorCode::Forbidden, "you and they must both be able to join that channel"));
                }
                if let Some((old, p)) = self.voice().remove(guild, target) {
                    self.voice().note_moved(*guild, *target, to);
                    self.announce_voice(*guild, old, &p, false);
                }
            }
        }
        Ok(())
    }

    /// Where a moderator sent the caller, if they were just moved (once: asking clears it).
    pub fn voice_moved(&self, session: &Session, guild: &GuildId) -> Result<Option<ChannelId>, ProtocolError> {
        self.authenticate_public(session)?;
        Ok(self.voice().take_moved(*guild, &session.account, self.directory_public().now()))
    }

    /// Marks an account as alive in every call it is in (the gateway calls this on heartbeats).
    pub fn voice_touch(&self, account: &AccountRef) {
        let now = self.directory_public().now();
        let mut i = self.voice().inner.lock_or_recover();
        for room in i.rooms.values_mut() {
            if let Some(p) = room.get_mut(account) {
                p.last_seen = now;
            }
        }
    }

    /// Raise or lower your hand in a stage channel.
    pub fn stage_raise_hand(&self, session: &Session, guild: &GuildId, channel: &ChannelId, raised: bool) -> Result<(), ProtocolError> {
        let (_, kind) = self.voice_channel_state(session, guild, channel, Permissions::VIEW_CHANNEL | Permissions::CONNECT_VOICE)?;
        if kind != ChannelKind::Stage || self.voice().location(guild, &session.account) != Some(*channel) {
            return Err(perr(ErrorCode::Forbidden, "you must be in the stage channel"));
        }
        let (ch, p) = self.voice().update(guild, &session.account, |p| p.hand_raised = raised && !p.speaker).ok_or_else(|| perr(ErrorCode::NotFound, "not in a voice channel"))?;
        self.announce_voice(*guild, ch, &p, true);
        Ok(())
    }

    /// Promote an audience member to speaker or move a speaker back to the audience. Moderators
    /// (MANAGE_CHANNELS) do either; a speaker may always step down. The promoted account must itself hold SPEAK.
    pub fn stage_set_speaker(&self, session: &Session, guild: &GuildId, channel: &ChannelId, target: &AccountRef, speaker: bool) -> Result<(), ProtocolError> {
        let (state, kind) = self.voice_channel_state(session, guild, channel, Permissions::VIEW_CHANNEL | Permissions::CONNECT_VOICE)?;
        if kind != ChannelKind::Stage {
            return Err(perr(ErrorCode::Forbidden, "not a stage channel"));
        }
        let moderator = state.permissions_in(&session.account, channel).contains(Permissions::MANAGE_CHANNELS);
        let stepping_down = !speaker && *target == session.account;
        if !moderator && !stepping_down {
            return Err(perr(ErrorCode::Forbidden, "only a stage moderator can change who speaks"));
        }
        if self.voice().location(guild, target) != Some(*channel) {
            return Err(perr(ErrorCode::NotFound, "that account is not on this stage"));
        }
        if speaker && !state.permissions_in(target, channel).contains(Permissions::SPEAK) {
            return Err(perr(ErrorCode::Forbidden, "that account may not speak here"));
        }
        let (ch, p) = self.voice().update(guild, target, |p| {
            p.speaker = speaker;
            p.hand_raised = false;
        }).ok_or_else(|| perr(ErrorCode::NotFound, "that account is not on this stage"))?;
        self.announce_voice(*guild, ch, &p, true);
        Ok(())
    }

    /// Passes sealed call keys from the caller to other devices in the same call. The server checks only that the
    /// sender is in the call and that each recipient is too; it cannot read, alter, or add to what is sealed.
    pub fn voice_post_keys(&self, session: &Session, guild: &GuildId, channel: &ChannelId, items: Vec<(DeviceId, Vec<u8>)>) -> Result<(), ProtocolError> {
        self.voice_channel_state(session, guild, channel, Permissions::VIEW_CHANNEL | Permissions::CONNECT_VOICE)?;
        if items.len() > MAX_RECIPIENTS || items.iter().any(|(_, b)| b.is_empty() || b.len() > MAX_SEALED_KEY) {
            return Err(perr(ErrorCode::Forbidden, "too many call keys, or one is the wrong size"));
        }
        self.rate_limit_public(&Request { op: Operation::VoiceJoin, account: session.account, device: session.device, channel: None, guild: Some(*guild), override_limit: None, slow_mode_secs: None })?;
        if !self.voice().post_mail(*guild, *channel, &session.account, items) {
            return Err(perr(ErrorCode::Forbidden, "join the call first"));
        }
        Ok(())
    }

    /// The sealed call keys other participants have sent to the caller's device, after position `after`.
    pub fn voice_keys(&self, session: &Session, guild: &GuildId, channel: &ChannelId, after: u64) -> Result<Vec<(u64, Vec<u8>)>, ProtocolError> {
        self.voice_channel_state(session, guild, channel, Permissions::VIEW_CHANNEL)?;
        if !self.voice().participants(guild, channel).iter().any(|p| p.account == session.account && p.device == session.device) {
            return Err(perr(ErrorCode::Forbidden, "join the call first"));
        }
        Ok(self.voice().mail_for(*guild, *channel, session.device, after))
    }

    pub fn voice_participants(&self, session: &Session, guild: &GuildId, channel: &ChannelId) -> Result<Vec<Participant>, ProtocolError> {
        self.voice_channel_state(session, guild, channel, Permissions::VIEW_CHANNEL)?;
        Ok(self.roster_of(guild, channel))
    }

    /// Drops everyone who may no longer be there: removed or banned from the guild, lost VIEW_CHANNEL or
    /// CONNECT_VOICE, or in a channel that was deleted. Called after every guild event.
    pub(crate) fn reconcile_voice(&self, guild: &GuildId, state: &GuildState) {
        for (g, ch, p) in self.voice().all().into_iter().filter(|(g, _, _)| g == guild) {
            let ok = state.channel(&ch).is_some_and(|c| c.kind.is_voice()) && state.is_member(&p.account) && state.permissions_in(&p.account, &ch).contains(Permissions::VIEW_CHANNEL | Permissions::CONNECT_VOICE);
            if !ok {
                if let Some((c, gone)) = self.voice().remove(&g, &p.account) {
                    self.announce_voice(g, c, &gone, false);
                }
            } else if p.may_priority != state.permissions_in(&p.account, &ch).contains(Permissions::PRIORITY_SPEAKER) {
                let may = state.permissions_in(&p.account, &ch).contains(Permissions::PRIORITY_SPEAKER);
                if let Some((c, changed)) = self.voice().update(&g, &p.account, |x| {
                    x.may_priority = may;
                    x.priority = may && x.wants_priority;
                }) {
                    self.announce_voice(g, c, &changed, true);
                }
            } else if state.channel(&ch).is_some_and(|c| c.kind == ChannelKind::Stage) && p.speaker && !state.permissions_in(&p.account, &ch).contains(Permissions::SPEAK | Permissions::MANAGE_CHANNELS) && !state.permissions_in(&p.account, &ch).contains(Permissions::SPEAK) {
                // A speaker whose SPEAK permission was revoked goes back to the audience.
                if let Some((c, demoted)) = self.voice().update(&g, &p.account, |x| x.speaker = false) {
                    self.announce_voice(g, c, &demoted, true);
                }
            }
        }
    }

    /// Drops participants with no sign of life for [`IDLE_TTL_MICROS`]. Returns how many.
    pub fn sweep_voice(&self) -> usize {
        let now = self.directory_public().now();
        let stale: Vec<_> = self.voice().all().into_iter().filter(|(_, _, p)| now.since(p.last_seen) > IDLE_TTL_MICROS).collect();
        for (g, _, p) in &stale {
            if let Some((c, gone)) = self.voice().remove(g, &p.account) {
                self.announce_voice(*g, c, &gone, false);
            }
        }
        stale.len()
    }
}

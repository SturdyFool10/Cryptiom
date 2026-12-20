//! The whole client in one object: unlock a profile, connect, create or join guilds, send and receive.
//!
//! Blocking and single-threaded: the UI runs it on a worker thread and talks to it by messages. Every
//! change is saved to the encrypted profile before the call returns.

use cryptiom_core::MutexExt;
use std::net::ToSocketAddrs;
use std::time::{Duration, Instant};
use cryptiom_core::{ChannelId, ErrorCode, GuildId, UtcMicros};
use cryptiom_crypto_suite::hash::sha256;
use cryptiom_crypto_suite::sign::VerifyingKey;
use cryptiom_group_keys::mls::MlsDevice;
use cryptiom_guild_state::{
    Channel, ChannelKind, EventBody, GuildState, HistoryPolicy, Permissions, Role,
};

use cryptiom_invites::{InviteId, parse_link};
use invite_links::resolve_invite;
use names::{Kind, NameRing};
use cryptiom_pinned_tls::enroll::{Enrollment, parse_share_link, share_link};
use cryptiom_wire::{Obj, Value, cbor};
use crate::audio::EngineAudio;
use crate::call::{CallHandle, CallSetup};
use crate::dm::{open_payload, seal_payload};
use crate::guild::{
    ChannelSession, ChannelSnapshot, GuildServer, GuildSession, InviteSettings, MessageKind,
    Outgoing, Participant, Presence, mls_device,
};

use crate::identity::{DeviceIdentity, IdentityServer, RegisterOptions, Tokens};
use crate::peers::PeerKeys;
use crate::profile::{ChannelEntry, DmEntry, GuildEntry, Profile, ProfileStore, StoredMessage};
use crate::profile::{ModKind, StoredFile, StoredMod, StoredPoll, StoredReaction, StoredSystem, StoredVote};
use crate::transport::PinnedTls;
use crate::{ClientError, Result};
use cryptiom_attachments::AttachmentRef;
use cryptiom_core::AccountRef;
use cryptiom_dm::DmEnvelope;
use cryptiom_constants::frontend::client::client::TIMEOUT;

#[macro_use]
mod macros;

mod accounts;
mod admin_view;
mod attachments;
mod blocking;
mod camera;
mod camera_test;
mod call_state;
mod cards;
mod connection;
mod direct;
mod events;
mod expressions;
mod files;
mod guilds;
mod live;
mod meta;
mod moderation;
mod news;
mod deletion;
mod dm_moves;
mod hints;
mod moving;
mod polling;
mod standing;
mod roles;
mod sending;
mod team;
mod threads;
mod util;
mod vault_pins;
mod views;
mod voice;

pub mod applications;

pub(crate) mod invite_links;

pub(crate) mod names;

pub mod pings;

pub mod reports;

use cryptiom_constants::frontend::client::client::MAX_FILES_PER_MESSAGE;
use cryptiom_constants::frontend::client::client::GUILD_LIST_ENTRY;

pub(crate) use cryptiom_constants::frontend::client::client::PASSWORD_SEAL_ENTRY;

use cryptiom_constants::frontend::client::client::VAULT_PIN_PREFIX;
use cryptiom_constants::frontend::client::client::BEAT;

pub struct Client {
    /// Where sound goes and how loud each person in a call is, as the window last said (see `cryptiom_client_model::audio`).
    audio_settings: cryptiom_client_model::audio::Audio,
    store: ProfileStore,
    profile: Profile,
    pub(crate) me: DeviceIdentity,
    dev: MlsDevice,
    home: Enrollment,
    pub(crate) ident: IdentityServer<PinnedTls>,
    tokens: Tokens,
    peers: PeerKeys,
    guilds: Vec<LiveGuild>,
    dms: Vec<DmEntry>,
    dm_cursor: u64,
    call: Option<ActiveCall>,
    /// Usernames by hex account id, learned from the Identity Server.
    names: std::collections::HashMap<String, String>,
    notices: Vec<String>,
    /// What this client declares to the guilds it is in.
    status: Presence,
    /// When statuses were last sent and fetched; `None` means do it on the next poll.
    last_beat: Option<Instant>,
    /// Files of emoji and sounds already fetched this run, by hex hash.
    expression_files: std::collections::HashMap<String, std::sync::Arc<Vec<u8>>>,
    /// Reminders already given this session: (event id, which reminder).
    reminded: std::collections::HashSet<(String, u8)>,
    /// What this account may do on its identity server, and the team there (None until asked, or when it holds no role).
    team: Option<TeamView>,
    /// Set once, when this account was made as the first on its identity server: the app tells its owner so.
    owner_welcome: bool,
    /// A call to join next, because a moderator moved this device out of the one it was in.
    pending_follow: Option<(GuildId, ChannelId)>,
    /// The thread the next message sent is written in (taken by the send).
    next_thread: Option<[u8; 16]>,
    /// When waiting applications were last looked at.
    applications_checked: Option<Instant>,
    /// Set when a beat changed who is shown online, so the app can redraw.
    presence_changed: bool,
    /// Pings from guilds, and which guilds are being looked at (see `pings`).
    pings: pings::PingState,
    rejoin_grace: Duration,
    /// The community list as last written to the account vault.
    synced_guilds: Vec<GuildListItem>,
    /// The connections that bring news from the guild servers as it happens.
    push: crate::push::Push,
    /// How a camera is used (the settings this computer was given).
    video: cryptiom_client_model::video::Video,
    /// The camera being tried out from the settings (see `camera_test`).
    camera_test: Option<camera_test::CameraTest>,
    /// When the notes left at the identity server about guilds that moved were last looked at, and when each guild's standby servers were last tried.
    hints: hints::Hints,
    /// Other people's verified profile cards and avatars, and whether ours still has to be published.
    cards: crate::card::Cards,
    /// Reports addressed to this device, and the messages they made visible.
    reports: reports::ReportState,
    /// What makes and uses passkeys, if the app set one.
    pub(crate) passkeys: Option<Box<dyn crate::passkeys::PasskeyProvider>>,
}

// What the parts define, in reach of every part (each begins with `use super::*`).
#[allow(unused_imports)]
pub(crate) use self::accounts::*;
#[allow(unused_imports)]
pub(crate) use self::admin_view::*;
#[allow(unused_imports)]
pub(crate) use self::attachments::*;
#[allow(unused_imports)]
pub(crate) use self::blocking::*;
#[allow(unused_imports)]
pub(crate) use self::call_state::*;
#[allow(unused_imports)]
pub(crate) use self::camera::*;
#[allow(unused_imports)]
pub(crate) use self::cards::*;
#[allow(unused_imports)]
pub(crate) use self::connection::*;
#[allow(unused_imports)]
pub(crate) use self::direct::*;
#[allow(unused_imports)]
pub(crate) use self::events::*;
#[allow(unused_imports)]
pub(crate) use self::expressions::*;
#[allow(unused_imports)]
pub(crate) use self::files::*;
#[allow(unused_imports)]
pub(crate) use self::guilds::*;
#[allow(unused_imports)]
pub(crate) use self::live::*;
#[allow(unused_imports)]
pub(crate) use self::meta::*;
#[allow(unused_imports)]
pub(crate) use self::moderation::*;
#[allow(unused_imports)]
pub(crate) use self::news::*;
#[allow(unused_imports)]
pub(crate) use self::polling::*;
#[allow(unused_imports)]
pub(crate) use self::roles::*;
#[allow(unused_imports)]
pub(crate) use self::sending::*;
#[allow(unused_imports)]
pub(crate) use self::team::*;
#[allow(unused_imports)]
pub(crate) use self::threads::*;
#[allow(unused_imports)]
pub(crate) use self::util::*;
#[allow(unused_imports)]
pub(crate) use self::vault_pins::*;
#[allow(unused_imports)]
pub use self::views::*;
#[allow(unused_imports)]
pub(crate) use self::voice::*;

impl Client {
    /// Opens an existing profile and signs in.
    pub fn unlock(
        profile_path: &std::path::Path,
        passphrase: &str,
        mut passkeys: Option<Box<dyn crate::passkeys::PasskeyProvider>>,
    ) -> Result<Self> {
        let (store, profile) = ProfileStore::open(profile_path, passphrase)?;
        let me = DeviceIdentity::import(&profile.identity)?;
        let cert = me
            .log
            .devices()
            .find(|d| d.cert.device_id == me.device_id())
            .map(|d| d.cert.clone())
            .ok_or_else(|| local("this device has no certificate"))?;
        let dev = MlsDevice::restore(&me.device, &cert, &profile.mls_state).map_err(local)?;
        let home = Enrollment::parse(
            profile
                .home
                .as_deref()
                .ok_or_else(|| local("the profile has no home server"))?,
        )
        .map_err(local)?;
        let mut ident = IdentityServer::open(transport(&home)?, pinned(&home)?)?;
        let tokens = match sign_in(
            &mut ident,
            &me,
            profile.password_verifier.as_deref(),
            passkeys.as_deref_mut(),
        ) {
            Ok(t) => t,
            Err(ClientError::Server {
                code: ErrorCode::Forbidden,
                ..
            }) => {
                return Err(local(
                    "Your account is not active yet. If this server needs an administrator to approve registrations, ask them to approve yours.",
                ));
            }
            Err(e) => return Err(e),
        };
        let mut guilds = Vec::new();
        for g in &profile.guilds {
            let mut channels = Vec::new();
            for c in &g.channels {
                let session =
                    ChannelSession::restore(ChannelSnapshot::decode(&c.snapshot)?, &dev, &me)?;
                channels.push(LiveChannel {
                    id: ChannelId::from_bytes(unhex(&c.id)?),
                    name: c.name.clone(),
                    voice: c.voice,
                    roster: vec![],
                    session,
                    history: c.history.clone(),
                    deferred: c.deferred.clone(),
                    keyed: None,
                });
            }
            guilds.push(LiveGuild {
                reach: Reach { last_ok: g.last_ok_micros, ..Reach::default() },
                admin: GuildAdmin::default(),
                presence: Default::default(),
                invite_links: g.invite_links.iter().cloned().collect(),
                names: NameRing::from_saved(GuildId::from_bytes(unhex(&g.guild)?), &g.name_keys),
                webhook_urls: g.webhook_urls.iter().cloned().collect(),
                moved: None,
                known_log: g
                    .log
                    .iter()
                    .filter_map(|h| {
                        unhex_vec(h).and_then(|b| cryptiom_guild_state::GuildEvent::decode(&b).ok())
                    })
                    .collect(),
                warning: None,
                id: GuildId::from_bytes(unhex(&g.guild)?),
                server: Enrollment::parse(&g.server).map_err(local)?,
                name: g.name.clone(),
                conn: None,
                channels,
            });
        }
        let (dms, dm_cursor) = (profile.dms.clone(), profile.dm_cursor);
        let pins = pins_of(&profile);
        let mut client = Self {
            store,
            profile,
            me,
            dev,
            home,
            ident,
            tokens,
            peers: PeerKeys::with_pins(pins),
            guilds,
            dms,
            dm_cursor,
            call: None,
            audio_settings: Default::default(),
            names: Default::default(),
            notices: vec![],
            status: Presence::default(),
            last_beat: None,
            applications_checked: None,
            pending_follow: None,
            reminded: Default::default(),
            team: None,
            owner_welcome: false,
            expression_files: Default::default(),
            next_thread: None,
            presence_changed: false,
            pings: Default::default(),
            rejoin_grace: Duration::from_secs(10),
            synced_guilds: vec![],
            push: Default::default(),
            video: Default::default(),
            camera_test: None,
            hints: Default::default(),
            cards: crate::card::Cards {
                dirty: true,
                ..Default::default()
            },
            reports: Default::default(),
            passkeys,
        };
        // A computer that was off for months comes back with a certificate that has run out (or is about to): renewed now, while the identity server still lets it in.
        if let Err(e) = client.renew_device_cert() {
            tracing::warn!(error = %e, "could not renew this computer's certificate yet");
        }
        Ok(client)
    }

    pub fn handle(&self) -> &str {
        &self.me.handle
    }

    pub fn home(&self) -> &Enrollment {
        &self.home
    }

    pub fn guilds(&self) -> Vec<GuildView> {
        let speaking: Vec<u32> = self
            .call
            .as_ref()
            .map(|c| c.handle.status.lock_or_recover().speaking())
            .unwrap_or_default();
        self.guilds
            .iter()
            .map(|g| GuildView {
                id: g.id,
                standing: g.standing(),
                name: g.name.clone(),
                channels: g
                    .channels
                    .iter()
                    .map(|c| ChannelView {
                        id: c.id,
                        name: c.name.clone(),
                        voice: c.voice,
                        keyed: c.keyed.clone(),
                        older: c.session.older_before != 0,
                        participants: c
                            .roster
                            .iter()
                            .map(|p| {
                                let account = Self::peer_hex(&p.account);
                                ParticipantView {
                                    name: self.display_name(&account),
                                    speaking: speaking.contains(&p.slot)
                                        && self.call.as_ref().is_some_and(|k| k.channel == c.id),
                                    muted: p.muted,
                                    deafened: p.deafened,
                                    server_muted: p.server_muted,
                                    server_deafened: p.server_deafened,
                                    priority: p.priority,
                                    live: p.live,
                                    camera: p.camera,
                                    account,
                                }
                            })
                            .collect(),
                    })
                    .collect(),
            })
            .collect()
    }

    pub fn history(&self, guild: &GuildId, channel: &ChannelId) -> &[StoredMessage] {
        self.guilds
            .iter()
            .find(|g| &g.id == guild)
            .and_then(|g| g.channels.iter().find(|c| &c.id == channel))
            .map_or(&[], |c| c.history.as_slice())
    }

    /// The hex form of this account, as stored in message senders.
    pub fn my_sender_id(&self) -> String {
        hex(&[
            self.me.account.issuer.as_bytes().as_slice(),
            self.me.account.subject.as_bytes().as_slice(),
        ]
        .concat())
    }

    /// What `guild` calls someone: their nickname there, else the name they use everywhere.
    pub fn display_name_in(&self, guild: &GuildId, account: &str) -> String {
        self.guilds
            .iter()
            .find(|g| g.id == *guild)
            .and_then(|g| g.admin.members.iter().find(|m| m.account == account))
            .and_then(|m| m.nickname.clone())
            .unwrap_or_else(|| self.display_name(account))
    }

    /// A name for someone, from what they have called themselves in messages we have seen.
    pub fn display_name(&self, account: &str) -> String {
        if account == self.my_sender_id() {
            return if self.profile.card.card.display_name.is_empty() {
                self.me.handle.clone()
            } else {
                self.profile.card.card.display_name.clone()
            };
        }
        if let Some((view, _)) = self.cards.seen.get(account)
            && !view.card.display_name.is_empty()
        {
            return view.card.display_name.clone();
        }
        if let Some(n) = self.names.get(account) {
            return n.clone();
        }
        let from_guilds = self
            .guilds
            .iter()
            .flat_map(|g| &g.channels)
            .flat_map(|c| &c.history)
            .rev()
            .find(|m| m.sender == account && !m.name.is_empty())
            .map(|m| m.name.clone());
        let from_dms = self
            .dms
            .iter()
            .find(|d| d.peer == account && !d.name.is_empty())
            .map(|d| d.name.clone());
        from_guilds
            .or(from_dms)
            .unwrap_or_else(|| account.chars().take(8).collect())
    }

    pub(crate) fn save_profile(&mut self) -> Result<()> {
        self.save()
    }

    /// A client from parts that are already signed in (used after pairing a new computer).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn assemble(
        store: ProfileStore,
        profile: Profile,
        me: DeviceIdentity,
        dev: MlsDevice,
        home: Enrollment,
        ident: IdentityServer<PinnedTls>,
        tokens: Tokens,
        passkeys: Option<Box<dyn crate::passkeys::PasskeyProvider>>,
    ) -> Self {
        let pins = pins_of(&profile);
        Self {
            store,
            profile,
            me,
            dev,
            home,
            ident,
            tokens,
            peers: PeerKeys::with_pins(pins),
            guilds: vec![],
            dms: vec![],
            dm_cursor: 0,
            call: None,
            audio_settings: Default::default(),
            names: Default::default(),
            notices: vec![],
            status: Presence::default(),
            last_beat: None,
            applications_checked: None,
            pending_follow: None,
            reminded: Default::default(),
            team: None,
            owner_welcome: false,
            expression_files: Default::default(),
            next_thread: None,
            presence_changed: false,
            pings: Default::default(),
            rejoin_grace: Duration::from_secs(10),
            synced_guilds: vec![],
            push: Default::default(),
            video: Default::default(),
            camera_test: None,
            hints: Default::default(),
            cards: crate::card::Cards {
                dirty: true,
                ..Default::default()
            },
            reports: Default::default(),
            passkeys,
        }
    }

    pub(crate) fn note(&mut self, message: String) {
        self.notices.push(message);
    }

    pub(crate) fn guilds_for_pairing(&self) -> Vec<&LiveGuild> {
        self.guilds.iter().collect()
    }

    /// Lists a community this account is in, with no channels yet: the next poll joins them with this computer's keys.
    pub(crate) fn add_known_guild(&mut self, server: Enrollment, id: [u8; 16], name: String, keys: Vec<(u32, [u8; 32])>) {
        self.guilds.push(LiveGuild {
            reach: Reach { last_ok: UtcMicros::now().as_unix_micros(), ..Reach::default() },
            admin: GuildAdmin::default(),
            presence: Default::default(),
            invite_links: Default::default(),
            names: NameRing::from_keys(GuildId::from_bytes(id), keys),
            webhook_urls: Default::default(),
            moved: None,
            known_log: vec![],
            warning: None,
            id: GuildId::from_bytes(id),
            server,
            name,
            conn: None,
            channels: vec![],
        });
    }

    /// Joins the channels of every listed community. One that cannot be reached now says so and is tried again later.
    pub(crate) fn join_known_guilds(&mut self) {
        for gi in 0..self.guilds.len() {
            if let Err(e) = self.poll_one(gi) {
                let name = self
                    .guilds
                    .get(gi)
                    .map(|g| g.name.clone())
                    .unwrap_or_default();
                self.notices
                    .push(format!("Could not join {name} yet: {}", e.user_message()));
            }
        }
    }

    pub(super) fn save(&mut self) -> Result<()> {
        self.profile.identity = self.me.export();
        self.profile.mls_state = self.dev.export_state().map_err(local)?;
        self.profile.guilds = self
            .guilds
            .iter()
            .map(|g| GuildEntry {
                server: g.server.to_link(),
                guild: hex(g.id.as_bytes()),
                name: g.name.clone(),
                invite_links: g
                    .invite_links
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                webhook_urls: g
                    .webhook_urls
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                log: g.known_log.iter().map(|e| hex(&e.encode())).collect(),
                name_keys: g.names.to_saved(),
                last_ok_micros: g.reach.last_ok,
                channels: g
                    .channels
                    .iter()
                    .map(|c| ChannelEntry {
                        id: hex(c.id.as_bytes()),
                        name: c.name.clone(),
                        snapshot: c.session.snapshot().encode(),
                        history: c.history.clone(),
                        deferred: c.deferred.clone(),
                        voice: c.voice,
                    })
                    .collect(),
            })
            .collect();
        self.profile.dms = self.dms.clone();
        self.profile.dm_cursor = self.dm_cursor;
        self.profile.peer_pins = self.peers.pins().iter().map(|(a, seq, hash)| (Self::peer_hex(a), *seq, hex(hash))).collect();
        self.store.save(&self.profile)?;
        // Whenever the set of communities changed, keep the account vault's copy current.
        self.sync_guild_list();
        Ok(())
    }

    pub(crate) fn fresh_access(&mut self) -> Result<String> {
        if self.tokens.access_expires_at.as_unix_micros() - UtcMicros::now().as_unix_micros()
            < 60_000_000
        {
            // The session is nearly over: renew it with this device's key, and sign in again only if that is refused.
            self.tokens = match self.ident.refresh(&self.me, &self.tokens) {
                Ok(t) => t,
                Err(_) => sign_in(
                    &mut self.ident,
                    &self.me,
                    self.profile.password_verifier.as_deref(),
                    self.passkeys.as_deref_mut(),
                )?,
            };
        }
        Ok(self.tokens.access.clone())
    }

    pub(super) fn connect_guild(
        &mut self,
        server: &Enrollment,
    ) -> Result<(GuildServer<PinnedTls>, GuildSession)> {
        let access = self.fresh_access()?;
        let mut conn = GuildServer::open(transport(server)?, pinned(server)?)?;
        match conn.login(&mut self.ident, &access, &self.me) {
            Ok(session) => Ok((conn, session)),
            // The guild does not know our realm yet. Present it (the nonce is spent, so on a fresh connection), then log in.
            Err(ClientError::Server {
                code: ErrorCode::Forbidden,
                message,
                ..
            }) if message.contains("realm is not trusted") => {
                let mut conn = GuildServer::open(transport(server)?, pinned(server)?)?;
                conn.introduce_realm(&self.home.to_link())
                    .map_err(|e| match e {
                        ClientError::Server { message, .. } => local(format!(
                            "This server does not accept your account's realm: {message}"
                        )),
                        other => other,
                    })?;
                let mut conn = GuildServer::open(transport(server)?, pinned(server)?)?;
                let session = conn.login(&mut self.ident, &access, &self.me)?;
                Ok((conn, session))
            }
            Err(e) => Err(e),
        }
    }

    pub(super) fn ensure_conn(&mut self, gi: usize) -> Result<()> {
        if live_mut!(self, gi).conn.is_none() {
            let server = live_mut!(self, gi).server.clone();
            let c = self.connect_guild(&server)?;
            live_mut!(self, gi).conn = Some(c);
        }
        Ok(())
    }

    /// Runs `f`, reconnecting once if the connection or the login had gone stale.
    pub(super) fn with_retry<R>(&mut self, gi: usize, mut f: impl FnMut(&mut Self) -> Result<R>) -> Result<R> {
        self.ensure_conn(gi)?;
        match f(self) {
            Err(e) if e.needs_reconnect() => {
                if let Some(g) = self.guilds.get_mut(gi) {
                    g.conn = None;
                }
                self.ensure_conn(gi)?;
                f(self)
            }
            other => other,
        }
    }

    /// Lends the guild's connection out while `f` also uses the rest of the client. A connection that
    /// failed in a way that needs a fresh login is dropped, so the next attempt makes a new one.
    pub(super) fn with_conn<R>(
        &mut self,
        gi: usize,
        f: impl FnOnce(&mut GuildServer<PinnedTls>, &GuildSession, &mut Self) -> Result<R>,
    ) -> Result<R> {
        let (mut conn, session) = self.guilds.get_mut(gi).and_then(|g| g.conn.take()).ok_or_else(|| local("not connected to this server (the connection was lost while another request was using it); try again"))?;
        let r = f(&mut conn, &session, self);
        if !matches!(&r, Err(e) if e.needs_reconnect()) {
            // The call's heartbeat has a connection of its own and beats with this guild's session: it follows whenever the session is made again.
            if let Some(call) = self.call.as_ref().filter(|c| self.guilds.get(gi).is_some_and(|g| g.id == c.guild)) {
                *call.heartbeat.token.lock_or_recover() = session.token.clone();
            }
            live_mut!(self, gi).conn = Some((conn, session));
        }
        r
    }

    pub(super) fn index(&self, guild: &GuildId) -> Result<usize> {
        self.guilds
            .iter()
            .position(|g| &g.id == guild)
            .ok_or_else(|| local("you are not in that guild"))
    }

    // ---- members, roles and moderation ------------------------------------------------------------

    /// Things the person should be told (for example, that they were removed from a server). Returns and clears them.
    pub fn take_notices(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notices)
    }
}

#[cfg(test)]
mod tests;

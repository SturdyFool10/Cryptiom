use cryptiom_core::MutexExt;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use cryptiom_core::{AccountRef, ChannelId, DeviceId, ErrorCode, GuildId, GuildScope, Head, ProtocolError, UtcMicros, time};
use cryptiom_eventing::{Event, EventPublisher};
use cryptiom_guild_state::{GuildEvent, GuildState, Permissions};
use cryptiom_messaging::{Accepted, EpochView, Header, Receipt, SecurityMode, SubmissionCtx, VisibleKind, peek_header, validate_submission};
use cryptiom_rate_limit::{Operation, RateLimiter, Request, Scope};
use cryptiom_storage::{BlobMeta, GuildBackend, NewMessage, ReportRecord, StoredMessage};

use crate::directory::DeviceDirectory;

mod transfer;

/// An authenticated connection: the account and the device whose certificate was verified at login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    pub account: AccountRef,
    pub device: DeviceId,
}

pub struct GuildServiceConfig {
    pub installation_key: cryptiom_server_trust::InstallationKey,
}

/// The server's view of each channel's epochs (RFC 0001 sections 10.4 and 11.4 step 4).
#[derive(Default)]
pub struct ChannelEpochs {
    views: Mutex<HashMap<(GuildId, ChannelId), EpochView>>,
}

use cryptiom_constants::backend::guild_service::service::PREVIOUS_EPOCH_GRACE_MICROS;

impl ChannelEpochs {
    pub fn view(&self, guild: &GuildId, channel: &ChannelId) -> Option<EpochView> {
        self.views.lock_or_recover().get(&(*guild, *channel)).copied()
    }

    pub fn set_initial(&self, guild: GuildId, channel: ChannelId, epoch: u64) {
        self.views.lock_or_recover().insert((guild, channel), EpochView { current: epoch, previous: None, previous_closed_by_removal: false, removal_pending: false });
    }

    /// Records a new epoch. A removal closes the old one at once; otherwise it stays valid for 5 minutes.
    pub fn advance(&self, guild: GuildId, channel: ChannelId, new_epoch: u64, now: UtcMicros, closed_by_removal: bool) {
        let mut v = self.views.lock_or_recover();
        let old = v.get(&(guild, channel)).map(|e| e.current);
        v.insert(
            (guild, channel),
            EpochView {
                current: new_epoch,
                previous: old.map(|o| (o, UtcMicros::from_unix_micros(now.as_unix_micros() + PREVIOUS_EPOCH_GRACE_MICROS))),
                previous_closed_by_removal: closed_by_removal,
                removal_pending: false,
            },
        );
    }

    /// A member left the channel's audience: until a newer epoch is published, nothing may be sent under the current one.
    pub fn mark_removal_pending(&self, guild: GuildId, channel: ChannelId) {
        if let Some(v) = self.views.lock_or_recover().get_mut(&(guild, channel)) {
            v.removal_pending = true;
        }
    }
}

pub struct GuildService<S> {
    store: Arc<S>,
    publisher: Arc<dyn EventPublisher>,
    directory: Arc<DeviceDirectory>,
    installation: cryptiom_server_trust::InstallationKey,
    limiter: Mutex<RateLimiter<(Operation, Scope)>>,
    states: Mutex<HashMap<GuildId, GuildState>>,
    /// Which guild an invite is in, learned as invites are looked up (an invite id is derived from its code, so it cannot be guessed to be enumerated).
    invite_index: Mutex<HashMap<cryptiom_invites::InviteId, GuildId>>,
    /// When the guilds were last searched for an invite no index entry named, and how many searches that second: a search of every guild is the one costly thing a stranger can ask for.
    invite_scans: Mutex<(i64, u32)>,
    epochs: ChannelEpochs,
    voice: crate::voice::VoiceRegistry,
    presence: crate::presence::PresenceBoard,
    pings: crate::pings::PingBoard,
    ping_sink: std::sync::OnceLock<std::sync::Arc<dyn crate::pings::PingSink>>,
    typing: crate::typing::TypingBoard,
    profiles: crate::profiles::ProfileBoard,
    pub(crate) expiry: crate::expiry::ExpiryBoard,
    media: std::sync::OnceLock<crate::voice::MediaRelayInfo>,
    /// Set after a restore from backup: `(restored_at, until)`. See [`GuildService::enter_recovery`].
    recovery: Mutex<Option<(UtcMicros, UtcMicros)>>,
}

use cryptiom_constants::backend::guild_service::service::MAX_GROUP_INFO;
use cryptiom_constants::backend::guild_service::service::MAX_MLS_MESSAGE;

fn perr(code: ErrorCode, msg: &str) -> ProtocolError {
    ProtocolError { message: Some(msg.to_owned()), ..ProtocolError::new(code) }
}

fn store_err(e: cryptiom_storage::StoreError) -> ProtocolError {
    perr(e.code(), &e.to_string())
}

impl<S: GuildBackend + 'static> GuildService<S> {
    pub fn new(store: Arc<S>, publisher: Arc<dyn EventPublisher>, directory: Arc<DeviceDirectory>, config: GuildServiceConfig) -> Self {
        Self { store, publisher, directory, installation: config.installation_key, limiter: Mutex::new(RateLimiter::default()), states: Mutex::new(HashMap::new()), invite_index: Mutex::new(HashMap::new()), invite_scans: Mutex::new((0, 0)), epochs: ChannelEpochs::default(), voice: Default::default(), presence: Default::default(), pings: Default::default(), ping_sink: std::sync::OnceLock::new(), typing: Default::default(), profiles: Default::default(), expiry: Default::default(), media: std::sync::OnceLock::new(), recovery: Mutex::new(None) }
    }

    /// Tells this server where its media relay is. Without it, `voice_media_grant` refuses.
    /// Puts the server in recovery for `window`, to be called when it starts from a restored backup (RFC 0001 section
    /// 19.5). The log may be shorter than clients remember. Until the window ends, only guild events signed before
    /// now are accepted (clients sending back what the restore lost), and new messages are refused, so clients can
    /// repair the history before anything new is built on top of the old head.
    pub fn enter_recovery(&self, window: std::time::Duration) {
        let now = self.directory.now();
        *self.recovery.lock_or_recover() = Some((now, UtcMicros::from_unix_micros(now.as_unix_micros() + window.as_micros() as i64)));
    }

    /// Whether the server is in recovery, with the time it began and how long remains.
    pub fn recovering(&self) -> Option<(UtcMicros, std::time::Duration)> {
        let now = self.directory.now();
        let mut r = self.recovery.lock_or_recover();
        match *r {
            Some((from, until)) if now < until => Some((from, std::time::Duration::from_micros(until.since(now).max(0) as u64))),
            Some(_) => {
                *r = None;
                None
            }
            None => None,
        }
    }

    fn refuse_while_recovering(&self, signed_at: Option<UtcMicros>) -> Result<(), ProtocolError> {
        let Some((from, left)) = self.recovering() else { return Ok(()) };
        if signed_at.is_some_and(|t| t < from) {
            return Ok(());
        }
        Err(ProtocolError { retry_after_ms: Some(left.as_millis() as u64), ..perr(ErrorCode::RateLimited, "this server was just restored from a backup and is waiting for members to send back what it lost; try again shortly") })
    }

    pub fn enable_media_relay(&self, relay: crate::voice::MediaRelayInfo) {
        let _ = self.media.set(relay);
    }

    /// The key that signs this server's media tickets; a relay is configured to trust it.
    pub fn installation_public_key(&self) -> cryptiom_crypto_suite::sign::VerifyingKey {
        self.installation.public()
    }

    /// For tests: the guild's current head and the kind of every event in its log, oldest first.
    #[doc(hidden)]
    pub fn state_for_test(&self, guild: &GuildId) -> Result<(cryptiom_core::Head, Vec<&'static str>), ProtocolError> {
        let events = self.store.guild_log(&GuildScope::new(*guild), None, 100_000).map_err(store_err)?;
        let kinds = events.iter().map(|e| e.body.kind_name()).collect();
        Ok((self.state(guild)?.head(), kinds))
    }

    /// For tests: every event of the guild's log as the server stores it (the bytes it could read), oldest first.
    #[doc(hidden)]
    pub fn log_bytes_for_test(&self, guild: &GuildId) -> Result<Vec<Vec<u8>>, ProtocolError> {
        Ok(self.store.guild_log(&GuildScope::new(*guild), None, 100_000).map_err(store_err)?.iter().map(|e| e.encode()).collect())
    }

    /// For tests: forgets cached guild states so the next call re-reads (and re-verifies) the stored log, as after
    /// a restart.
    #[doc(hidden)]
    pub fn forget_cached_states_for_test(&self) {
        self.states.lock_or_recover().clear();
    }

    pub(crate) fn media_relay(&self) -> Option<&crate::voice::MediaRelayInfo> {
        self.media.get()
    }

    pub(crate) fn installation_signing_key(&self) -> &cryptiom_crypto_suite::sign::SigningKey {
        self.installation.signing_key()
    }

    /// The channel's epoch view, loading the latest stored epoch the first time it is needed (after a restart).
    fn epoch_view(&self, guild: &GuildId, channel: &ChannelId) -> Result<Option<EpochView>, ProtocolError> {
        if let Some(v) = self.epochs.view(guild, channel) {
            return Ok(Some(v));
        }
        match self.store.latest_epoch(&GuildScope::new(*guild), channel).map_err(store_err)? {
            Some(e) => {
                self.epochs.set_initial(*guild, *channel, e);
                Ok(self.epochs.view(guild, channel))
            }
            None => Ok(None),
        }
    }

    pub(crate) fn profile_board(&self) -> &crate::profiles::ProfileBoard {
        &self.profiles
    }

    pub(crate) fn typing_board(&self) -> &crate::typing::TypingBoard {
        &self.typing
    }

    pub(crate) fn ping_board(&self) -> &crate::pings::PingBoard {
        &self.pings
    }

    pub(crate) fn ping_sink(&self) -> &std::sync::OnceLock<std::sync::Arc<dyn crate::pings::PingSink>> {
        &self.ping_sink
    }

    pub(crate) fn presence_board(&self) -> &crate::presence::PresenceBoard {
        &self.presence
    }

    pub(crate) fn voice(&self) -> &crate::voice::VoiceRegistry {
        &self.voice
    }

    pub(crate) fn publish(&self, e: Event) {
        self.publisher.publish(e);
    }

    pub(crate) fn authenticate_public(&self, session: &Session) -> Result<(), ProtocolError> {
        self.authenticate(session)
    }

    pub(crate) fn state_public(&self, guild: &GuildId) -> Result<GuildState, ProtocolError> {
        self.state(guild)
    }

    pub(crate) fn directory_public(&self) -> &DeviceDirectory {
        &self.directory
    }

    /// Forgets what the rate limits have counted (for tests that need to write a long history quickly).
    #[cfg(feature = "test-support")]
    pub fn forget_rate_limits(&self) {
        *self.limiter.lock_or_recover() = RateLimiter::default();
    }

    pub(crate) fn rate_limit_public(&self, req: &Request) -> Result<(), ProtocolError> {
        self.rate_limit(req)
    }

    pub fn epochs(&self) -> &ChannelEpochs {
        &self.epochs
    }

    pub fn directory(&self) -> &DeviceDirectory {
        &self.directory
    }

    pub fn directory_arc(&self) -> Arc<DeviceDirectory> {
        self.directory.clone()
    }

    pub fn store(&self) -> &Arc<S> {
        &self.store
    }

    /// Fails closed unless the session's device is currently certified, unexpired, and unrevoked.
    fn authenticate(&self, session: &Session) -> Result<(), ProtocolError> {
        self.directory.active_key(&session.account, &session.device).map(|_| ()).ok_or_else(|| perr(ErrorCode::Unauthenticated, "unknown, expired, or revoked device"))
    }

    fn rate_limit(&self, req: &Request) -> Result<(), ProtocolError> {
        let now = self.directory.now().as_unix_micros();
        cryptiom_rate_limit::check(&mut self.limiter.lock_or_recover(), now, req).map_err(|d| ProtocolError {
            retry_after_ms: Some(d.retry_after_ms),
            scope: Some(if d.cooldown { "cooldown" } else { "account" }.to_owned()),
            ..perr(ErrorCode::RateLimited, "rate limited")
        })
    }

    /// Why `account` is refused something in a guild: banned, not a member (never was, left or was removed), or a member without `what`. Each is its own code, so a
    /// client can tell being out of the guild (which ends what it holds from it) from being refused one thing (which does not).
    pub(crate) fn refusal(state: &GuildState, account: &AccountRef, what: &str) -> ProtocolError {
        if state.is_banned(account) {
            perr(ErrorCode::Banned, "you are banned from this guild")
        } else if !state.is_member(account) {
            perr(ErrorCode::NotAMember, "you are not a member of this guild")
        } else {
            perr(ErrorCode::MissingPermission, &format!("missing permission: {what}"))
        }
    }

    /// The current state of a guild: cached, or replayed from the stored log (re-verifying every event).
    fn state(&self, guild: &GuildId) -> Result<GuildState, ProtocolError> {
        let mut cache = self.states.lock_or_recover();
        if let Some(s) = cache.get(guild) {
            return Ok(s.clone());
        }
        let scope = GuildScope::new(*guild);
        let log = self.store.guild_log(&scope, None, usize::MAX >> 1).map_err(store_err)?;
        if log.is_empty() {
            return Err(perr(ErrorCode::NotFound, "unknown guild"));
        }
        let state = GuildState::from_log(&log, &self.directory.historical_view()).map_err(|e| perr(ErrorCode::Internal, &format!("stored guild log does not verify: {e}")))?;
        cache.insert(*guild, state.clone());
        Ok(state)
    }

    /// The signed invite with this id, for someone who holds its code and so can ask for it by id without being a member (or signed in): they check it against
    /// the code themselves, which is what makes it safe to hand to anyone. Revoked, expired and used-up invites are not found.
    pub fn find_invite(&self, id: &cryptiom_invites::InviteId) -> Result<cryptiom_invites::Invite, ProtocolError> {
        let missing = || perr(ErrorCode::NotFound, "no such invite");
        let now = self.directory.now();
        let usable = |state: &GuildState| {
            state.invite(id).filter(|r| !r.revoked && !r.invite.is_expired(now) && (r.invite.max_uses == 0 || r.uses < r.invite.max_uses)).map(|r| r.invite.clone())
        };
        let known = self.invite_index.lock_or_recover().get(id).copied();
        if let Some(guild) = known {
            return usable(&self.state(&guild)?).ok_or_else(missing);
        }
        {
            let mut scans = self.invite_scans.lock_or_recover();
            let second = now.as_unix_micros() / 1_000_000;
            if scans.0 != second {
                *scans = (second, 0);
            }
            scans.1 += 1;
            if scans.1 > cryptiom_constants::backend::guild_service::invites::SCANS_PER_SECOND {
                return Err(ProtocolError { retry_after_ms: Some(1000), ..perr(ErrorCode::RateLimited, "too many invite lookups") });
            }
        }
        for guild in self.store.guilds().map_err(store_err)? {
            let state = self.state(&guild)?;
            if state.invite(id).is_some() {
                self.invite_index.lock_or_recover().insert(*id, guild);
                return usable(&state).ok_or_else(missing);
            }
        }
        Err(missing())
    }

    fn check_clock(&self, sent_at: UtcMicros) -> Result<(), ProtocolError> {
        let now = self.directory.now();
        time::check_client_skew(sent_at, now).map_err(|c| ProtocolError { server_now: Some(now), ..perr(c, "client clock is too far from the server's") })
    }

    // ---- guild state ------------------------------------------------------------------------

    /// Creates a guild from its signed `guild_create` event. The author becomes the owner.
    pub fn create_guild(&self, session: &Session, event_bytes: &[u8]) -> Result<GuildScope, ProtocolError> {
        self.authenticate(session)?;
        let ev = GuildEvent::decode(event_bytes).map_err(|e| perr(e.code(), &e.to_string()))?;
        if ev.author != session.account || ev.device != session.device {
            return Err(perr(ErrorCode::Forbidden, "event author is not the session"));
        }
        self.check_clock(ev.client_sent_at)?;
        let state = GuildState::genesis(&ev, &self.directory.active_view()).map_err(|e| perr(e.code(), &e.to_string()))?;
        let scope = self.store.create_guild(&ev).map_err(store_err)?;
        self.states.lock_or_recover().insert(state.guild_id(), state);
        self.publisher.publish(Event::GuildStateChanged { guild: scope.guild_id(), guild_seq: 0 });
        Ok(scope)
    }

    /// Validates a guild event against the current state with the shared validity rule, persists it,
    /// and announces the change. The server can order and reject; it cannot author or alter events.
    pub fn submit_guild_event(&self, session: &Session, guild: &GuildId, event_bytes: &[u8]) -> Result<Head, ProtocolError> {
        self.authenticate(session)?;
        let ev = GuildEvent::decode(event_bytes).map_err(|e| perr(e.code(), &e.to_string()))?;
        if ev.author != session.account || ev.device != session.device {
            return Err(perr(ErrorCode::Forbidden, "event author is not the session"));
        }
        self.check_clock(ev.client_sent_at)?;
        self.refuse_while_recovering(Some(ev.client_sent_at))?;
        // Adding emoji and sounds is not throttled: a guild may have as many as it likes, and importing a whole set must not take an hour. Only
        // members the guild trusted with the right to add (checked below, by the state) get that far.
        if !matches!(ev.body, cryptiom_guild_state::EventBody::ExpressionUpsert { .. }) {
            self.rate_limit(&Request { op: Operation::GuildEvent, account: session.account, device: session.device, channel: None, guild: Some(*guild), override_limit: None, slow_mode_secs: None })?;
        }

        let mut state = self.state(guild)?;
        self.refuse_if_moved(&state)?;
        state.apply(&ev, &self.directory.active_view()).map_err(|e| perr(e.code(), &e.to_string()))?;
        let scope = GuildScope::new(*guild);
        if let Err(e) = self.store.append_guild_event(&scope, &ev) {
            // Another writer won the compare-and-swap; drop the cache so the next call reloads.
            self.states.lock_or_recover().remove(guild);
            return Err(store_err(e));
        }
        let head = state.head();
        // A removal ends the old epoch for the removed party: until a newer epoch is published, nothing
        // may be accepted under the current one (RFC 0001 section 10.5).
        if matches!(ev.body, cryptiom_guild_state::EventBody::Remove { .. } | cryptiom_guild_state::EventBody::Ban { .. } | cryptiom_guild_state::EventBody::Leave) {
            for c in state.channels().map(|c| c.id).collect::<Vec<_>>() {
                let _ = self.epoch_view(guild, &c);
                self.epochs.mark_removal_pending(*guild, c);
            }
        }
        // A single-shard channel's epoch advances with the `shard_commit` that carries the new `ces_commit`.
        if let cryptiom_guild_state::EventBody::ShardCommit { channel_id, shard_epoch, ces_commit: Some(_), .. } = &ev.body {
            let pending = self.epoch_view(guild, channel_id)?.is_some_and(|v| v.removal_pending);
            if self.epoch_view(guild, channel_id)?.is_none_or(|v| *shard_epoch > v.current) {
                self.epochs.advance(*guild, *channel_id, *shard_epoch, self.directory.now(), pending);
                self.publisher.publish(Event::ChannelEpochAdvanced { guild: *guild, channel: *channel_id, epoch: *shard_epoch });
            }
        }
        self.states.lock_or_recover().insert(*guild, state.clone());
        self.reconcile_voice(guild, &state);
        self.publisher.publish(Event::GuildStateChanged { guild: *guild, guild_seq: head.seq });
        Ok(head)
    }

    /// The stored log from `after_seq`. Any authenticated device may read it: joiners must verify
    /// admissions before they are members, and names and metadata are encrypted (section 9.1).
    pub fn guild_log(&self, session: &Session, guild: &GuildId, after_seq: Option<u64>, limit: usize) -> Result<Vec<GuildEvent>, ProtocolError> {
        self.authenticate(session)?;
        self.store.guild_log(&GuildScope::new(*guild), after_seq, limit).map_err(store_err)
    }

    pub fn guild_head(&self, guild: &GuildId) -> Result<Head, ProtocolError> {
        Ok(self.state(guild)?.head())
    }

    /// Guilds this account belongs to, with each guild's head (for the gateway's READY).
    pub fn member_guilds(&self, account: &AccountRef) -> Result<Vec<(GuildId, Head)>, ProtocolError> {
        let mut out = vec![];
        for g in self.store.guilds().map_err(store_err)? {
            let st = self.state(&g)?;
            if st.is_member(account) {
                out.push((g, st.head()));
            }
        }
        Ok(out)
    }

    /// Channels an account may currently view in a guild.
    pub fn viewable_channels(&self, guild: &GuildId, account: &AccountRef) -> Result<Vec<ChannelId>, ProtocolError> {
        let st = self.state(guild)?;
        Ok(st.channels().filter(|c| st.permissions_in(account, &c.id).contains(Permissions::VIEW_CHANNEL)).map(|c| c.id).collect())
    }

    /// Accounts that may currently read a channel: the delivery fan-out set.
    pub fn viewers(&self, guild: &GuildId, channel: &ChannelId) -> Result<Vec<AccountRef>, ProtocolError> {
        let st = self.state(guild)?;
        Ok(st.members().filter(|a| st.permissions_in(a, channel).contains(Permissions::VIEW_CHANNEL)).copied().collect())
    }

    // ---- messages ---------------------------------------------------------------------------

    /// Runs the acceptance pipeline and, if it passes, commits the message and returns the signed receipt.
    pub fn submit_message(&self, session: &Session, guild: &GuildId, envelope: &[u8]) -> Result<Receipt, ProtocolError> {
        let sender_key = self.directory.active_key(&session.account, &session.device).ok_or_else(|| perr(ErrorCode::Unauthenticated, "unknown, expired, or revoked device"))?;
        self.refuse_while_recovering(None)?;
        let state = self.state(guild)?;
        self.refuse_if_moved(&state)?;
        let scope = GuildScope::new(*guild);
        let header = peek_header(envelope)?;

        // Things only storage knows, fetched before the (pure) pipeline runs.
        let stored_hash = self.store.lookup_envelope_hash(&scope, &header.message_id).map_err(store_err)?;
        let target_author = match header.target_id {
            Some(t) => self.store.lookup_author(&scope, &t).map_err(store_err)?,
            None => None,
        };
        let slow = state.channel(&header.channel_id).map(|c| c.slow_mode_secs).filter(|s| *s > 0);
        let op = match (header.mode, header.kind) {
            (SecurityMode::Encrypted, _) => Operation::EncryptedMessage,
            (SecurityMode::SignOnly, Some(VisibleKind::SignOnlyMessage)) => Operation::SignOnlyMessage,
            (SecurityMode::SignOnly, _) => Operation::Edit,
        };
        let now = self.directory.now();

        let lookup_hash = |_: &cryptiom_core::MessageId| stored_hash;
        let lookup_author = |_: &[u8; 16]| target_author;
        let rate = |h: &Header| {
            self.rate_limit(&Request { op, account: h.sender, device: h.sender_device, channel: Some(h.channel_id), guild: Some(*guild), override_limit: None, slow_mode_secs: slow })
        };
        let ctx = SubmissionCtx {
            now,
            session_account: session.account,
            session_device: session.device,
            guild: &state,
            epoch: self.epoch_view(guild, &header.channel_id)?,
            sender_key: Some(sender_key),
            lookup_envelope_hash: &lookup_hash,
            lookup_message_author: &lookup_author,
            rate_limit: &rate,
        };
        let accepted = validate_submission(envelope, &ctx)?;
        let header = match &accepted {
            Accepted::New { header, .. } => (**header).clone(),
            Accepted::Duplicate { .. } => header,
        };

        let accepted_at = self.directory.now();
        let guild_seq = state.head().seq;
        let sign = |d: &cryptiom_storage::ReceiptDraft| Receipt::issue(self.installation.signing_key(), d.message_id, d.channel_id, d.channel_seq, envelope, now, accepted_at, guild_seq, &d.prev_chain_hash);
        let out = self.store.accept(&scope, &NewMessage { header: &header, envelope, received_at: now, accepted_at, guild_seq }, &sign).map_err(store_err)?;

        if !out.duplicate {
            // Control events act on a stored message.
            if let (Some(kind), Some(target)) = (header.kind, header.target_id) {
                match kind {
                    VisibleKind::Delete => {
                        self.store.tombstone(&scope, &target).map_err(store_err)?;
                        // Blobs bound to a deleted message go with it (RFC 0001 section 15.2).
                        self.store.delete_blobs_for_message(&scope, &cryptiom_core::MessageId::from_bytes(target)).map_err(store_err)?;
                    }
                    VisibleKind::Pin => {
                        self.store.set_pinned(&scope, &target, true).map_err(store_err)?;
                    }
                    VisibleKind::Unpin => {
                        self.store.set_pinned(&scope, &target, false).map_err(store_err)?;
                    }
                    VisibleKind::SignOnlyMessage => {}
                }
            }
            self.expiry_note_message(guild, &header.channel_id, state.channel(&header.channel_id).map_or(0, |c| c.expire_secs));
            self.publisher.publish(Event::MessageAccepted { guild: *guild, channel: header.channel_id, channel_seq: out.receipt.channel_seq, message_id: header.message_id, guild_seq });
            // Tell the people it is for, who may be nowhere near this guild (see `pings`). Only new messages, not edits, reactions or deletes.
            if header.kind.is_none() || header.kind == Some(VisibleKind::SignOnlyMessage) {
                self.route_pings(&state, &header, out.receipt.channel_seq);
            }
        }
        Ok(out.receipt)
    }

    /// History retrieval: the server enforces VIEW_CHANNEL and READ_HISTORY even if a client holds keys it should not.
    pub fn messages(&self, session: &Session, guild: &GuildId, channel: &ChannelId, after_seq: u64, limit: usize) -> Result<Vec<StoredMessage>, ProtocolError> {
        self.authenticate(session)?;
        let state = self.state(guild)?;
        state.channel(channel).ok_or_else(|| perr(ErrorCode::NotFound, "unknown channel"))?;
        let perms = state.permissions_in(&session.account, channel);
        if !perms.contains(Permissions::VIEW_CHANNEL | Permissions::READ_HISTORY) {
            return Err(Self::refusal(&state, &session.account, "VIEW_CHANNEL and READ_HISTORY"));
        }
        self.store.messages(&GuildScope::new(*guild), channel, after_seq, limit.min(500)).map_err(store_err)
    }

    /// A page of history read backwards, newest first: up to `limit` messages before `before_seq` (0: from the newest). The same checks as [`messages`](Self::messages).
    pub fn messages_before(&self, session: &Session, guild: &GuildId, channel: &ChannelId, before_seq: u64, limit: usize) -> Result<Vec<StoredMessage>, ProtocolError> {
        self.authenticate(session)?;
        let state = self.state(guild)?;
        state.channel(channel).ok_or_else(|| perr(ErrorCode::NotFound, "unknown channel"))?;
        let perms = state.permissions_in(&session.account, channel);
        if !perms.contains(Permissions::VIEW_CHANNEL | Permissions::READ_HISTORY) {
            return Err(Self::refusal(&state, &session.account, "VIEW_CHANNEL and READ_HISTORY"));
        }
        self.store.messages_before(&GuildScope::new(*guild), channel, before_seq, limit.clamp(1, 100)).map_err(store_err)
    }

    pub fn channel_head(&self, session: &Session, guild: &GuildId, channel: &ChannelId) -> Result<Head, ProtocolError> {
        self.authenticate(session)?;
        self.store.channel_head(&GuildScope::new(*guild), channel).map_err(store_err)
    }
}

impl<S: GuildBackend + 'static> cryptiom_delivery::Audience for GuildService<S> {
    fn viewers(&self, guild: &GuildId, channel: &ChannelId) -> Result<Vec<AccountRef>, ProtocolError> {
        GuildService::viewers(self, guild, channel)
    }

    fn guild_seq(&self, guild: &GuildId) -> Result<u64, ProtocolError> {
        Ok(self.guild_head(guild)?.seq)
    }
}

/// Largest attachment accepted by default (RFC 0001 section 15.1; operators set the ceiling).
pub const MAX_ATTACHMENT_BYTES: usize = cryptiom_attachments::MAX_STORED_BYTES;
/// What `begin_upload` has checked, for `finish_upload` to store.
pub struct UploadSlot {
    scope: GuildScope,
    meta: BlobMeta,
}

pub use cryptiom_constants::backend::guild_service::service::UPLOAD_BYTES_PER_HOUR;
pub use cryptiom_constants::backend::guild_service::service::UNBOUND_UPLOAD_TTL_MICROS;
use cryptiom_constants::backend::guild_service::service::MAX_REPORT_BYTES;
pub use cryptiom_constants::backend::guild_service::service::MAX_EXPRESSION_BYTES;

impl<S: GuildBackend + 'static> GuildService<S> {
    fn require_in_channel(&self, session: &Session, guild: &GuildId, channel: &ChannelId, need: Permissions) -> Result<GuildState, ProtocolError> {
        self.authenticate(session)?;
        let state = self.state(guild)?;
        state.channel(channel).ok_or_else(|| perr(ErrorCode::NotFound, "unknown channel"))?;
        if !state.permissions_in(&session.account, channel).contains(need) {
            return Err(Self::refusal(&state, &session.account, &format!("{need:?}")));
        }
        Ok(state)
    }

    /// Stores an uploaded attachment. The server checks that the bytes hash to the id the client
    /// declared (so ids stay ciphertext hashes), the size limit, the rate limit, and the hourly volume.
    /// It never learns the file's content, name, or key.
    pub fn upload_attachment(&self, session: &Session, guild: &GuildId, channel: &ChannelId, id: [u8; 32], bytes: &[u8]) -> Result<(), ProtocolError> {
        let slot = self.begin_upload(session, guild, channel, id, bytes.len() as u64)?;
        self.finish_upload(slot, &mut &bytes[..])
    }

    /// The first half of an upload that arrives as a stream: everything that can be checked before the file is read (who may attach files
    /// here, the size limit, the rate limit and the hourly volume, all by the length the sender declared).
    pub fn begin_upload(&self, session: &Session, guild: &GuildId, channel: &ChannelId, id: [u8; 32], len: u64) -> Result<UploadSlot, ProtocolError> {
        let state = self.require_in_channel(session, guild, channel, Permissions::VIEW_CHANNEL | Permissions::ATTACH_FILES)?;
        self.refuse_if_moved(&state)?;
        if len > MAX_ATTACHMENT_BYTES as u64 {
            return Err(perr(ErrorCode::PayloadTooLarge, "attachment is over the size limit"));
        }
        self.rate_limit(&Request { op: Operation::AttachmentUpload, account: session.account, device: session.device, channel: None, guild: None, override_limit: None, slow_mode_secs: None })?;
        let now = self.directory.now();
        let hour_ago = UtcMicros::from_unix_micros(now.as_unix_micros() - 3_600_000_000);
        if self.store.uploaded_bytes_since(&session.account, hour_ago).map_err(store_err)?.saturating_add(len) > UPLOAD_BYTES_PER_HOUR {
            return Err(ProtocolError { retry_after_ms: Some(60_000), ..perr(ErrorCode::RateLimited, "hourly upload volume reached") });
        }
        Ok(UploadSlot { scope: GuildScope::new(*guild), meta: BlobMeta { id, channel: *channel, uploader: session.account, len, message: None, created_at: now } })
    }

    /// The second half: reads the file from `source` into storage. It is kept only if it is as long as declared and hashes to its id (the
    /// server never learns the file's content, name or key: it is ciphertext, written to disk as it arrives).
    pub fn finish_upload(&self, slot: UploadSlot, source: &mut dyn std::io::Read) -> Result<(), ProtocolError> {
        match self.store.put_blob_stream(&slot.scope, &slot.meta, source).map_err(store_err)? {
            cryptiom_storage::BlobWrite::Stored => Ok(()),
            cryptiom_storage::BlobWrite::WrongHash => Err(perr(ErrorCode::Forbidden, "the upload does not hash to its declared id")),
            cryptiom_storage::BlobWrite::WrongLength => Err(perr(ErrorCode::Forbidden, "the upload is not the length it was declared to be")),
        }
    }

    /// Stores the file of a custom emoji or soundboard sound. Whoever may add expressions may upload one; it is kept by its hash (the guild's
    /// record names the hash, and members check what they download against it). The count is not limited; one file is at most
    /// [`MAX_EXPRESSION_BYTES`], which is only there so that one request cannot fill the disk. Not encrypted: every member is meant to see it.
    pub fn upload_expression(&self, session: &Session, guild: &GuildId, hash: [u8; 32], bytes: &[u8]) -> Result<(), ProtocolError> {
        self.authenticate(session)?;
        let state = self.state(guild)?;
        if !state.base_permissions(&session.account).intersects(Permissions::CREATE_EXPRESSIONS | Permissions::MANAGE_EXPRESSIONS) {
            return Err(perr(ErrorCode::Forbidden, "missing permission"));
        }
        if bytes.is_empty() || bytes.len() > MAX_EXPRESSION_BYTES {
            return Err(perr(ErrorCode::PayloadTooLarge, "an emoji or sound file is over the size limit"));
        }
        cryptiom_attachments::verify_upload(&hash, bytes).map_err(|_| perr(ErrorCode::Forbidden, "the upload does not hash to its declared id"))?;
        // No rate limit and no count limit: only members the guild trusted with CREATE_EXPRESSIONS get this far.
        // Stored like an attachment that is already bound to something, so the 24-hour sweep leaves it alone: its "channel" is the guild's own id
        // and its "message" is the start of its hash.
        let message = cryptiom_core::MessageId::from_bytes(cryptiom_core::prefix(&hash));
        let meta = BlobMeta { id: hash, channel: ChannelId::from_bytes(*guild.as_bytes()), uploader: session.account, len: bytes.len() as u64, message: Some(message), created_at: self.directory.now() };
        self.store.put_blob(&GuildScope::new(*guild), &meta, bytes).map_err(store_err)
    }

    /// The file of an emoji or sound, for any member, if the guild's record names it.
    pub fn download_expression(&self, session: &Session, guild: &GuildId, hash: &[u8; 32]) -> Result<Vec<u8>, ProtocolError> {
        self.authenticate(session)?;
        let state = self.state(guild)?;
        if !state.is_member(&session.account) || state.expression_by_hash(hash).is_none() {
            return Err(perr(ErrorCode::NotFound, "unknown emoji or sound"));
        }
        self.store.blob_bytes(&GuildScope::new(*guild), hash).map_err(store_err)?.ok_or_else(|| perr(ErrorCode::NotFound, "unknown emoji or sound"))
    }

    /// Binds an upload to an accepted message by the same account. For encrypted messages the server
    /// cannot see attachment ids inside the ciphertext, so the client binds explicitly after acceptance.
    pub fn bind_attachment(&self, session: &Session, guild: &GuildId, id: &[u8; 32], message: &cryptiom_core::MessageId) -> Result<(), ProtocolError> {
        self.authenticate(session)?;
        let scope = GuildScope::new(*guild);
        let meta = self.store.blob_meta(&scope, id).map_err(store_err)?.ok_or_else(|| perr(ErrorCode::NotFound, "unknown attachment"))?;
        if meta.uploader != session.account {
            return Err(perr(ErrorCode::Forbidden, "only the uploader can bind an attachment"));
        }
        if self.store.lookup_author(&scope, message.as_bytes()).map_err(store_err)? != Some(session.account) {
            return Err(perr(ErrorCode::Forbidden, "an attachment can only be bound to the uploader's own accepted message"));
        }
        if !self.store.bind_blob(&scope, id, message).map_err(store_err)? {
            return Err(perr(ErrorCode::StateConflict, "already bound"));
        }
        Ok(())
    }

    /// Download needs VIEW_CHANNEL and READ_HISTORY at request time. An unbound upload is the uploader's alone.
    pub fn download_attachment(&self, session: &Session, guild: &GuildId, id: &[u8; 32]) -> Result<Vec<u8>, ProtocolError> {
        let scope = GuildScope::new(*guild);
        self.allow_download(session, guild, id)?;
        self.store.blob_bytes(&scope, id).map_err(store_err)?.ok_or_else(|| perr(ErrorCode::NotFound, "unknown attachment"))
    }

    /// The stored file, to be read from the start, with its length. Same rules as [`GuildService::download_attachment`].
    pub fn open_attachment(&self, session: &Session, guild: &GuildId, id: &[u8; 32]) -> Result<Option<(u64, std::fs::File)>, ProtocolError> {
        let meta = self.allow_download(session, guild, id)?;
        Ok(self.store.open_blob(&GuildScope::new(*guild), id).map_err(store_err)?.map(|f| (meta.len, f)))
    }

    fn allow_download(&self, session: &Session, guild: &GuildId, id: &[u8; 32]) -> Result<BlobMeta, ProtocolError> {
        self.authenticate(session)?;
        let scope = GuildScope::new(*guild);
        let meta = self.store.blob_meta(&scope, id).map_err(store_err)?.ok_or_else(|| perr(ErrorCode::NotFound, "unknown attachment"))?;
        let state = self.state(guild)?;
        let allowed = state.permissions_in(&session.account, &meta.channel).contains(Permissions::VIEW_CHANNEL | Permissions::READ_HISTORY) && (meta.message.is_some() || meta.uploader == session.account);
        if !allowed {
            // The same answer as a missing blob, so ids cannot be probed.
            return Err(perr(ErrorCode::NotFound, "unknown attachment"));
        }
        Ok(meta)
    }

    /// Deletes unbound uploads older than 24 hours. Returns how many.
    pub fn sweep_attachments(&self) -> Result<usize, ProtocolError> {
        let before = UtcMicros::from_unix_micros(self.directory.now().as_unix_micros() - UNBOUND_UPLOAD_TTL_MICROS);
        self.store.sweep_unbound(before).map_err(store_err)
    }

    // ---- reports (RFC 0001 section 17) ------------------------------------------------------

    /// Accepts a sealed report bundle. The server cannot read it. `destination`: 0 guild moderators, 1 installation operator.
    pub fn submit_report(&self, session: &Session, guild: &GuildId, destination: u8, enc: [u8; 32], ciphertext: Vec<u8>, about: Option<(ChannelId, [u8; 16])>) -> Result<[u8; 16], ProtocolError> {
        self.authenticate(session)?;
        if destination > 1 || ciphertext.is_empty() || ciphertext.len() > MAX_REPORT_BYTES {
            return Err(perr(ErrorCode::Forbidden, "malformed report"));
        }
        let state = self.state(guild)?;
        if !state.is_member(&session.account) {
            return Err(Self::refusal(&state, &session.account, "membership"));
        }
        self.rate_limit(&Request { op: Operation::Report, account: session.account, device: session.device, channel: None, guild: Some(*guild), override_limit: None, slow_mode_secs: None })?;
        let id: [u8; 16] = cryptiom_crypto_suite::random::array().map_err(|_| perr(ErrorCode::Forbidden, "no randomness"))?;
        let rec = ReportRecord { id, destination, reporter: session.account, enc, ciphertext, created_at: self.directory.now() };
        // The one thing the server is told in the open about a report: which message, so its timer can start over if its channel's messages expire.
        if let Some((channel, message)) = about {
            self.expiry_report(session, guild, &channel, &message)?;
        }
        self.store.put_report(&GuildScope::new(*guild), &rec).map_err(store_err)?;
        Ok(id)
    }

    /// Guild moderators (MODERATE_REPORTS) fetch the sealed bundles and open them locally with the guild moderation key.
    pub fn list_reports(&self, session: &Session, guild: &GuildId, limit: usize) -> Result<Vec<ReportRecord>, ProtocolError> {
        self.authenticate(session)?;
        if !self.state(guild)?.base_permissions(&session.account).contains(Permissions::MODERATE_REPORTS) {
            return Err(perr(ErrorCode::Forbidden, "missing MODERATE_REPORTS"));
        }
        self.store.reports(&GuildScope::new(*guild), 0, limit.min(200)).map_err(store_err)
    }

    pub fn delete_report(&self, session: &Session, guild: &GuildId, id: &[u8; 16]) -> Result<bool, ProtocolError> {
        self.authenticate(session)?;
        if !self.state(guild)?.base_permissions(&session.account).contains(Permissions::MODERATE_REPORTS) {
            return Err(perr(ErrorCode::Forbidden, "missing MODERATE_REPORTS"));
        }
        self.store.delete_report(&GuildScope::new(*guild), id).map_err(store_err)
    }

    /// Reports addressed to the installation operator, for the admin channel. Nobody else can list them.
    pub fn operator_reports(&self, guild: &GuildId, limit: usize) -> Result<Vec<ReportRecord>, ProtocolError> {
        self.store.reports(&GuildScope::new(*guild), 1, limit).map_err(store_err)
    }
}

impl<S: GuildBackend + 'static> GuildService<S> {
    /// Accepts a signed channel epoch record (RFC 0001 section 10.3). The server checks the distributor's
    /// signature and membership, and that every shard it lists matches the latest signed `shard_commit`;
    /// concurrent records for one epoch are ordered first-wins. It stores the record verbatim: it cannot
    /// open any of the sealed copies.
    pub fn submit_channel_epoch(&self, session: &Session, guild: &GuildId, channel: &ChannelId, bytes: &[u8]) -> Result<u64, ProtocolError> {
        let key = self.directory.active_key(&session.account, &session.device).ok_or_else(|| perr(ErrorCode::Unauthenticated, "unknown, expired, or revoked device"))?;
        let state = self.require_in_channel(session, guild, channel, Permissions::VIEW_CHANNEL)?;
        self.refuse_if_moved(&state)?;
        let rec = cryptiom_group_keys::epoch::ChannelEpochRecord::decode(bytes).map_err(|e| perr(ErrorCode::UnsupportedCriticalField, &e.to_string()))?;
        if rec.channel_id != *channel || rec.distributor != session.account || rec.distributor_device != session.device {
            return Err(perr(ErrorCode::Forbidden, "the record names another channel or distributor"));
        }
        rec.verify_signature(&key).map_err(|_| perr(ErrorCode::InvalidSignature, "bad distributor signature"))?;
        self.check_clock(rec.sent_at)?;
        let current = self.epoch_view(guild, channel)?;
        if current.is_some_and(|v| rec.epoch <= v.current) {
            return Err(perr(ErrorCode::StateConflict, "a record for this or a later epoch already exists"));
        }
        if rec.shards.is_empty() {
            return Err(perr(ErrorCode::Forbidden, "a record must cover at least one shard"));
        }
        for s in &rec.shards {
            match state.shard(channel, s.shard_id) {
                Some(r) if r.shard_epoch == s.shard_epoch && r.tree_hash == s.tree_hash => {}
                _ => return Err(perr(ErrorCode::StateConflict, "a listed shard does not match its latest shard_commit")),
            }
        }
        let scope = GuildScope::new(*guild);
        if !self.store.put_epoch_record(&scope, channel, rec.epoch, bytes).map_err(store_err)? {
            return Err(perr(ErrorCode::StateConflict, "another record won this epoch"));
        }
        // The old epoch is closed at once if a removal was pending: that is what the new epoch excludes.
        let pending = current.is_some_and(|v| v.removal_pending);
        self.epochs.advance(*guild, *channel, rec.epoch, self.directory.now(), pending);
        self.publisher.publish(Event::ChannelEpochAdvanced { guild: *guild, channel: *channel, epoch: rec.epoch });
        Ok(rec.epoch)
    }

    /// Publishes the MLS GroupInfo for an epoch so a newcomer can join by external commit with nobody
    /// online (RFC 0001 section 9.4). Any member of the channel may publish; the server stores it opaquely
    /// and cannot check it. A newcomer's client verifies the credentials inside before trusting it.
    pub fn publish_group_info(&self, session: &Session, guild: &GuildId, channel: &ChannelId, epoch: u64, bytes: &[u8]) -> Result<(), ProtocolError> {
        if bytes.is_empty() || bytes.len() > MAX_GROUP_INFO {
            return Err(perr(ErrorCode::PayloadTooLarge, "group info is empty or too large"));
        }
        let state = self.require_in_channel(session, guild, channel, Permissions::VIEW_CHANNEL)?;
        self.refuse_if_moved(&state)?;
        self.rate_limit(&Request { op: Operation::GuildEvent, account: session.account, device: session.device, channel: Some(*channel), guild: Some(*guild), override_limit: None, slow_mode_secs: None })?;
        if !self.store.put_group_info(&GuildScope::new(*guild), channel, epoch, bytes).map_err(store_err)? {
            return Err(perr(ErrorCode::StateConflict, "group info for this epoch already exists"));
        }
        Ok(())
    }

    /// The newest GroupInfo and its epoch. Needs VIEW_CHANNEL: a joiner is admitted first, and the
    /// external commit it makes must cite that admission.
    pub fn group_info(&self, session: &Session, guild: &GuildId, channel: &ChannelId) -> Result<(u64, Vec<u8>), ProtocolError> {
        self.require_in_channel(session, guild, channel, Permissions::VIEW_CHANNEL)?;
        self.store.latest_group_info(&GuildScope::new(*guild), channel).map_err(store_err)?.ok_or_else(|| perr(ErrorCode::NotFound, "no group info for this channel"))
    }

    /// Appends an MLS handshake message (a commit) to the channel's ordered log. The server only orders
    /// and relays them: members apply what is valid, and they all see the same order, so they agree.
    pub fn post_mls_message(&self, session: &Session, guild: &GuildId, channel: &ChannelId, bytes: &[u8]) -> Result<u64, ProtocolError> {
        if bytes.is_empty() || bytes.len() > MAX_MLS_MESSAGE {
            return Err(perr(ErrorCode::PayloadTooLarge, "handshake message is empty or too large"));
        }
        let state = self.require_in_channel(session, guild, channel, Permissions::VIEW_CHANNEL)?;
        self.refuse_if_moved(&state)?;
        self.rate_limit(&Request { op: Operation::GuildEvent, account: session.account, device: session.device, channel: Some(*channel), guild: Some(*guild), override_limit: None, slow_mode_secs: None })?;
        let seq = self.store.append_mls_message(&GuildScope::new(*guild), channel, bytes).map_err(store_err)?;
        self.publisher.publish(Event::ChannelEpochAdvanced { guild: *guild, channel: *channel, epoch: seq });
        Ok(seq)
    }

    pub fn mls_messages(&self, session: &Session, guild: &GuildId, channel: &ChannelId, after: u64, limit: usize) -> Result<Vec<(u64, Vec<u8>)>, ProtocolError> {
        self.require_in_channel(session, guild, channel, Permissions::VIEW_CHANNEL)?;
        self.store.mls_messages(&GuildScope::new(*guild), channel, after, limit.min(200)).map_err(store_err)
    }

    /// A member fetches the record for an epoch to learn that epoch's secret from its own shard's copy.
    pub fn channel_epoch_record(&self, session: &Session, guild: &GuildId, channel: &ChannelId, epoch: u64) -> Result<Vec<u8>, ProtocolError> {
        self.require_in_channel(session, guild, channel, Permissions::VIEW_CHANNEL)?;
        self.store.epoch_record(&GuildScope::new(*guild), channel, epoch).map_err(store_err)?.ok_or_else(|| perr(ErrorCode::NotFound, "no record for that epoch"))
    }

    pub fn latest_channel_epoch(&self, session: &Session, guild: &GuildId, channel: &ChannelId) -> Result<Option<u64>, ProtocolError> {
        self.require_in_channel(session, guild, channel, Permissions::VIEW_CHANNEL)?;
        Ok(self.epoch_view(guild, channel)?.map(|v| v.current))
    }
}

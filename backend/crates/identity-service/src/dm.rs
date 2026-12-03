//! Direct messages on the Identity Server (RFC 0001 amendment 21).
//!
//! `sender device -> sender's Identity Server -> recipient's Identity Server -> recipient`.
//!
//! Every account's mailbox lives on its own realm's server. The payload is end-to-end encrypted by the
//! clients; servers handle only a sender-signed [`DmEnvelope`] and see who talks to whom and when, never
//! what. A message to another realm is queued durably, then relayed in a [`RelayFrame`] signed by this
//! installation's key; the receiving server accepts a frame only from a peer it knows, and only for
//! accounts of that peer's own realm.
//!
//! A sender who has been blocked is told so ("this person has blocked you"), on purpose: the person who blocked does not
//! have to keep dealing with them, and the blocked one learns why nothing arrives instead of writing into the void. Senders
//! refused by a "closed" policy still get the same success as anyone else. A full mailbox is reported honestly.

use std::sync::Arc;

use cryptiom_core::{AccountRef, ErrorCode, IssuerId, ProtocolError, UtcMicros};
use cryptiom_crypto_suite::hash::sha256;
use cryptiom_crypto_suite::sign::VerifyingKey;
use cryptiom_dm::{DmEnvelope, RelayFrame};
use cryptiom_rate_limit::Limit;
use cryptiom_server_trust::InstallationKey;
use cryptiom_sessions::{SessionInfo, Token};
use cryptiom_storage::{AccountStatus, DmItem, DmLimits, DmPolicy, DmRelation, DmStored, IdentityStore, NewDm};

use crate::{IdentityService, perr, store_err};

pub use cryptiom_constants::backend::identity_service::dm::RETENTION_MICROS;
pub use cryptiom_constants::backend::identity_service::dm::MAX_RELAY_ATTEMPTS;
pub const LIMITS: DmLimits = DmLimits { max_items: 10_000, max_requests_per_sender: 5, max_request_senders: 50 };

use cryptiom_constants::backend::identity_service::dm::OP_SEND;
use cryptiom_constants::backend::identity_service::dm::OP_INCOMING;

/// Which other realms this server talks to, and the installation key each is pinned to.
pub trait PeerDirectory: Send + Sync {
    fn installation_key(&self, realm: &IssuerId) -> Option<VerifyingKey>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum RelayResult {
    Delivered,
    /// The peer is down or busy: try again later.
    Retry(String),
    /// The peer refused for good (unknown recipient, bad frame): park the message.
    Rejected(String),
}

/// Carries a frame to another realm's Identity Server, over pinned TLS.
pub trait Federator: Send + Sync {
    fn knows(&self, realm: &IssuerId) -> bool;
    fn relay(&self, realm: &IssuerId, frame: &[u8]) -> RelayResult;
}

/// Called after a message is stored for an account (a new inbox item or request), so a transport can wake that account's waiting clients.
pub type Listener = Arc<dyn Fn(&AccountRef) + Send + Sync>;

pub struct Federation {
    pub installation_key: InstallationKey,
    pub peers: Arc<dyn PeerDirectory>,
    pub out: Arc<dyn Federator>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendStatus {
    /// In the recipient's mailbox (or dropped by their settings; the sender cannot tell which).
    Delivered,
    /// Accepted and queued for the recipient's server.
    Queued,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct PumpStats {
    pub delivered: u32,
    pub retried: u32,
    pub dead: u32,
}

impl<S: IdentityStore> IdentityService<S> {
    /// Enables relaying to and from other realms. Call once at start-up.
    pub fn enable_federation(&self, f: Federation) {
        let _ = self.federation.set(f);
    }

    /// Registers the delivery hook. Call once at start-up.
    pub fn set_dm_listener(&self, l: Listener) {
        let _ = self.dm_listener.set(l);
    }

    pub(crate) fn session(&self, access: &Token) -> Result<SessionInfo, ProtocolError> {
        let info = self.authenticate(access)?;
        match self.store.account(&info.account.issuer, &info.account.subject).map_err(store_err)? {
            Some(a) if a.status == AccountStatus::Active => Ok(info),
            _ => Err(perr(ErrorCode::Forbidden, "account is not active")),
        }
    }

    // ---- sending ----

    /// Accepts an envelope from one of this realm's signed-in devices.
    pub fn dm_send(&self, access: &Token, envelope: &[u8]) -> Result<SendStatus, ProtocolError> {
        let info = self.session(access)?;
        let now = self.now();
        let env = DmEnvelope::decode(envelope).map_err(|e| perr(ErrorCode::Forbidden, &e.to_string()))?;
        if env.sender != info.account || env.sender_device != info.device {
            return Err(perr(ErrorCode::Forbidden, "the envelope names another sender or device"));
        }
        env.check_fresh(now).map_err(|_| perr(ErrorCode::ClockSkew, "the envelope is stale or from the future"))?;
        self.rate(OP_SEND, cryptiom_core::prefix(&sha256(&[info.account.issuer.as_bytes().as_slice(), info.account.subject.as_bytes().as_slice()].concat())), Limit::new(60, 60, 30))?;
        let key = self.load_log(&info.account)?.active_device(&info.device, now).map_err(|e| perr(ErrorCode::Unauthenticated, &e.to_string()))?.verifying_key().map_err(|e| perr(ErrorCode::Forbidden, &e.to_string()))?;
        env.verify(&key).map_err(|_| perr(ErrorCode::InvalidSignature, "the envelope signature does not verify"))?;

        if env.recipient.issuer == self.issuer {
            self.deliver_local(&env, envelope)?;
            return Ok(SendStatus::Delivered);
        }
        let fed = self.federation.get().ok_or_else(|| perr(ErrorCode::Forbidden, "this server does not relay to other realms"))?;
        if !fed.out.knows(&env.recipient.issuer) {
            return Err(perr(ErrorCode::NotFound, "unknown realm"));
        }
        // Durable before acknowledged: the queue row is the promise.
        self.store.dm_enqueue(&env.recipient.issuer, envelope, now).map_err(store_err)?;
        self.pump_outbound();
        Ok(SendStatus::Queued)
    }

    /// Attempts every due relay. The runtime calls this on a timer; `dm_send` calls it right away.
    pub fn pump_outbound(&self) -> PumpStats {
        let mut stats = PumpStats::default();
        let Some(fed) = self.federation.get() else { return stats };
        let now = self.now();
        for item in self.store.dm_due(now, 100).unwrap_or_default() {
            let frame = match RelayFrame::sign(fed.installation_key.signing_key(), self.issuer, now, item.envelope.clone()) {
                Ok(f) => f.encode(),
                Err(_) => {
                    let _ = self.store.dm_dead(item.id);
                    stats.dead += 1;
                    continue;
                }
            };
            match fed.out.relay(&item.dest, &frame) {
                RelayResult::Delivered => {
                    let _ = self.store.dm_delivered(item.id);
                    stats.delivered += 1;
                }
                RelayResult::Retry(_) if item.attempts + 1 < MAX_RELAY_ATTEMPTS => {
                    // 30 s, 60 s, 2 min ... capped at one hour.
                    let delay = (30i64 << item.attempts.min(7)).min(3600) * 1_000_000;
                    let _ = self.store.dm_retry(item.id, UtcMicros::from_unix_micros(now.as_unix_micros() + delay));
                    stats.retried += 1;
                }
                RelayResult::Retry(_) | RelayResult::Rejected(_) => {
                    let _ = self.store.dm_dead(item.id);
                    stats.dead += 1;
                }
            }
        }
        stats
    }

    /// Messages parked for an operator because the other realm refused them or stayed unreachable.
    pub fn dm_dead_letters(&self) -> Result<u64, ProtocolError> {
        self.store.dm_dead_count().map_err(store_err)
    }

    // ---- receiving from another realm ----

    /// Accepts a frame from another realm's Identity Server.
    pub fn dm_receive_relay(&self, frame: &[u8]) -> Result<(), ProtocolError> {
        let fed = self.federation.get().ok_or_else(|| perr(ErrorCode::Forbidden, "this server does not accept relays"))?;
        let now = self.now();
        let frame = RelayFrame::decode(frame).map_err(|e| perr(ErrorCode::Forbidden, &e.to_string()))?;
        if frame.origin == self.issuer {
            return Err(perr(ErrorCode::Forbidden, "a realm does not relay to itself"));
        }
        let key = fed.peers.installation_key(&frame.origin).ok_or_else(|| perr(ErrorCode::Forbidden, "unknown realm"))?;
        frame.verify(&key, now).map_err(|e| perr(ErrorCode::InvalidSignature, &e.to_string()))?;
        let env = DmEnvelope::decode(&frame.envelope).map_err(|e| perr(ErrorCode::Forbidden, &e.to_string()))?;
        // A server may vouch only for its own accounts.
        if env.sender.issuer != frame.origin {
            return Err(perr(ErrorCode::Forbidden, "the sender does not belong to the relaying realm"));
        }
        if env.recipient.issuer != self.issuer {
            return Err(perr(ErrorCode::Forbidden, "the recipient does not belong to this realm"));
        }
        self.deliver_local(&env, &frame.envelope)
    }

    fn deliver_local(&self, env: &DmEnvelope, raw: &[u8]) -> Result<(), ProtocolError> {
        let now = self.now();
        match self.store.account(&env.recipient.issuer, &env.recipient.subject).map_err(store_err)? {
            Some(a) if a.status == AccountStatus::Active => {}
            _ => return Err(perr(ErrorCode::NotFound, "unknown recipient")),
        }
        let me = env.sender == env.recipient;
        let request = if me {
            false
        } else {
            // Bound what one remote account can push at one server, whatever the recipient's settings.
            let sender_key: [u8; 16] = cryptiom_core::prefix(&sha256(&[env.sender.issuer.as_bytes().as_slice(), env.sender.subject.as_bytes().as_slice()].concat()));
            self.rate(OP_INCOMING, sender_key, Limit::new(120, 60, 60))?;
            match self.store.dm_relation(&env.recipient, &env.sender).map_err(store_err)? {
                Some(DmRelation::Blocked) => return Err(perr(ErrorCode::Forbidden, "this person has blocked you, so your message was not delivered")),
                Some(DmRelation::Accepted) => false,
                None => match self.store.dm_policy(&env.recipient).map_err(store_err)? {
                    DmPolicy::Open => false,
                    DmPolicy::Requests => true,
                    DmPolicy::Closed => return Ok(()),
                },
            }
        };
        let item = NewDm { sender: env.sender, client_msg_id: env.client_msg_id, received_at: now, envelope: raw.to_vec() };
        match self.store.dm_store(&env.recipient, request, &item, &LIMITS).map_err(store_err)? {
            DmStored::Stored(_) => {
                if let Some(l) = self.dm_listener.get() {
                    l(&env.recipient);
                }
                Ok(())
            }
            DmStored::Duplicate => Ok(()),
            DmStored::Full => Err(ProtocolError { retry_after_ms: Some(3_600_000), ..perr(ErrorCode::RateLimited, "the recipient's mailbox is full") }),
        }
    }

    // ---- the recipient's side ----

    /// The account behind a session, for transports that long-poll.
    /// Finds an active account of this realm by its handle, so one person can message another. Needs a
    /// session and is rate limited, so it cannot be used to enumerate the realm.
    pub fn lookup_handle(&self, access: &Token, handle: &str) -> Result<AccountRef, ProtocolError> {
        let info = self.session(access)?;
        self.rate(9, *info.account.subject.as_bytes(), cryptiom_rate_limit::Limit::new(30, 60, 30))?;
        match self.store.account_by_handle(&info.account.issuer, &handle.trim().to_lowercase()).map_err(store_err)? {
            Some(a) if a.status == AccountStatus::Active => Ok(AccountRef::new(info.account.issuer, a.subject)),
            // Pending, suspended and deleted accounts look the same as missing ones.
            _ => Err(perr(ErrorCode::NotFound, "no one has that username")),
        }
    }

    /// The username of an account of this realm, for showing member lists. Needs a session; rate limited.
    pub fn handle_of(&self, access: &Token, account: &AccountRef) -> Result<String, ProtocolError> {
        let info = self.session(access)?;
        self.rate(10, *info.account.subject.as_bytes(), cryptiom_rate_limit::Limit::new(240, 60, 240))?;
        match self.store.account(&account.issuer, &account.subject).map_err(store_err)? {
            Some(a) if a.status == AccountStatus::Active && account.issuer == info.account.issuer => Ok(a.handle),
            _ => Err(perr(ErrorCode::NotFound, "no such account")),
        }
    }

    pub fn dm_account(&self, access: &Token) -> Result<AccountRef, ProtocolError> {
        Ok(self.session(access)?.account)
    }

    /// Messages from accepted contacts (and everyone, under an open policy) after `after_seq`.
    pub fn dm_inbox(&self, access: &Token, after_seq: u64, limit: u32) -> Result<Vec<DmItem>, ProtocolError> {
        let info = self.session(access)?;
        self.store.dm_list(&info.account, false, after_seq, limit.min(200)).map_err(store_err)
    }

    /// Messages from strangers, held until accepted or declined.
    pub fn dm_requests(&self, access: &Token, after_seq: u64, limit: u32) -> Result<Vec<DmItem>, ProtocolError> {
        let info = self.session(access)?;
        self.store.dm_list(&info.account, true, after_seq, limit.min(200)).map_err(store_err)
    }

    /// Deletes inbox items up to `up_to_seq`. Devices keep their own cursors, so purge only what all of them have read.
    pub fn dm_purge(&self, access: &Token, up_to_seq: u64) -> Result<u64, ProtocolError> {
        let info = self.session(access)?;
        self.store.dm_purge(&info.account, up_to_seq).map_err(store_err)
    }

    pub fn dm_accept(&self, access: &Token, sender: &AccountRef) -> Result<u64, ProtocolError> {
        let info = self.session(access)?;
        self.store.dm_accept(&info.account, sender).map_err(store_err)
    }

    pub fn dm_decline(&self, access: &Token, sender: &AccountRef) -> Result<u64, ProtocolError> {
        let info = self.session(access)?;
        self.store.dm_decline(&info.account, sender).map_err(store_err)
    }

    /// Blocks `peer` and discards their pending requests. Their later messages are dropped silently.
    pub fn dm_block(&self, access: &Token, peer: &AccountRef) -> Result<(), ProtocolError> {
        let info = self.session(access)?;
        self.store.set_dm_relation(&info.account, peer, Some(DmRelation::Blocked)).map_err(store_err)?;
        self.store.dm_decline(&info.account, peer).map_err(store_err)?;
        Ok(())
    }

    /// Forgets a block (the peer becomes a stranger again, not a contact).
    pub fn dm_unblock(&self, access: &Token, peer: &AccountRef) -> Result<(), ProtocolError> {
        let info = self.session(access)?;
        if self.store.dm_relation(&info.account, peer).map_err(store_err)? == Some(DmRelation::Blocked) {
            self.store.set_dm_relation(&info.account, peer, None).map_err(store_err)?;
        }
        Ok(())
    }

    pub fn dm_blocked(&self, access: &Token) -> Result<Vec<AccountRef>, ProtocolError> {
        let info = self.session(access)?;
        self.store.dm_relations(&info.account, DmRelation::Blocked).map_err(store_err)
    }

    pub fn dm_set_policy(&self, access: &Token, policy: DmPolicy) -> Result<(), ProtocolError> {
        let info = self.session(access)?;
        self.store.set_dm_policy(&info.account, policy).map_err(store_err)
    }

    pub fn dm_policy(&self, access: &Token) -> Result<DmPolicy, ProtocolError> {
        let info = self.session(access)?;
        self.store.dm_policy(&info.account).map_err(store_err)
    }

    /// Deletes mail older than the retention period. The runtime calls this periodically.
    pub fn dm_sweep(&self) -> Result<u64, ProtocolError> {
        self.store.dm_sweep(UtcMicros::from_unix_micros(self.now().as_unix_micros() - RETENTION_MICROS)).map_err(store_err)
    }
}

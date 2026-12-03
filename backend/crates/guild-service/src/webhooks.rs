//! Incoming webhooks (RFC 0001 section 18.2, as amended by the owner).
//!
//! A webhook lets a script post plain text into one channel with nothing but a secret URL. It is not an account:
//! it has no certificates, so its posts are neither signed nor encrypted, and every reader must show them as
//! unverified. The guild log records that a webhook exists (who made it, which channel, a hash of its token); the
//! token itself never enters the log or the server's storage, only its hash does.
//!
//! Anyone holding the token can post, so a leaked URL is revoked with a `webhook_revoke` event. Unknown, revoked and
//! wrong-token requests all get the same answer, so a probe learns nothing about which webhooks exist.

use cryptiom_core::{ChannelId, ErrorCode, GuildId, GuildScope, ProtocolError};
use cryptiom_crypto_suite::hash::sha256;
use cryptiom_guild_state::{Permissions, WebhookId};
use cryptiom_rate_limit::{Operation, Request};
use cryptiom_storage::{GuildBackend, WebhookPost, WebhookStore};

use crate::service::{GuildService, Session};

pub use cryptiom_constants::backend::guild_service::webhooks::MAX_WEBHOOK_TEXT;

fn perr(code: ErrorCode, msg: &str) -> ProtocolError {
    ProtocolError { message: Some(msg.to_owned()), ..ProtocolError::new(code) }
}

fn unknown() -> ProtocolError {
    perr(ErrorCode::NotFound, "unknown webhook")
}

/// The value a webhook's `token_hash` must hold for `token`.
pub fn token_hash(token: &[u8]) -> [u8; 32] {
    sha256(token)
}

impl<S: GuildBackend + 'static> GuildService<S> {
    /// Posts `text` through a webhook. No account: the token is the credential.
    pub fn post_webhook(&self, guild: &GuildId, webhook: &WebhookId, token: &[u8], text: &str) -> Result<u64, ProtocolError> {
        let state = self.state_public(guild).map_err(|_| unknown())?;
        let rec = state.webhook(webhook).filter(|r| !r.revoked).ok_or_else(unknown)?;
        if token_hash(token) != rec.webhook.token_hash {
            return Err(unknown());
        }
        let channel = rec.webhook.channel_id;
        if state.channel(&channel).is_none() {
            return Err(unknown());
        }
        if text.trim().is_empty() || text.chars().count() > MAX_WEBHOOK_TEXT || text.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
            return Err(perr(ErrorCode::Forbidden, "a post is 1 to 2000 characters of text"));
        }
        // No account to charge, so the limit is per channel and per guild, keyed off the webhook for cooldowns.
        let stand_in = cryptiom_core::AccountRef::new(cryptiom_core::IssuerId::from_bytes([0; 16]), cryptiom_core::SubjectId::from_bytes(*webhook));
        self.rate_limit_public(&Request {
            op: Operation::WebhookPost,
            account: stand_in,
            device: cryptiom_core::DeviceId::from_bytes([0; 16]),
            channel: Some(channel),
            guild: Some(*guild),
            override_limit: None,
            slow_mode_secs: None,
        })?;
        let at = self.directory_public().now();
        WebhookStore::put_webhook_post(self.store().as_ref(), &GuildScope::new(*guild), &channel, webhook, text, at).map_err(|e| perr(e.code(), &e.to_string()))
    }

    /// The webhook posts in a channel, oldest first, for someone who may read it.
    pub fn webhook_posts(&self, session: &Session, guild: &GuildId, channel: &ChannelId, after: u64, limit: usize) -> Result<Vec<WebhookPost>, ProtocolError> {
        self.authenticate_public(session)?;
        let state = self.state_public(guild)?;
        state.channel(channel).ok_or_else(|| perr(ErrorCode::NotFound, "unknown channel"))?;
        if !state.permissions_in(&session.account, channel).contains(Permissions::VIEW_CHANNEL | Permissions::READ_HISTORY) {
            return Err(perr(ErrorCode::Forbidden, "missing VIEW_CHANNEL or READ_HISTORY"));
        }
        WebhookStore::webhook_posts(self.store().as_ref(), &GuildScope::new(*guild), channel, after, limit.min(500)).map_err(|e| perr(e.code(), &e.to_string()))
    }
}

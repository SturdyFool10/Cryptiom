//! The acceptance pipeline, steps 1-8 (RFC 0001 section 11.4).
//!
//! A pure function: the server supplies what it knows (session, guild state, epoch, rate limiter,
//! stored envelopes) and gets back an accept/duplicate decision or the exact protocol error to
//! return. Step 9 (assign `channel_seq`, persist, sign the receipt, all in one transaction) belongs
//! to the storage layer.

use cryptiom_core::{AccountRef, DeviceId, ErrorCode, MessageId, ProtocolError, UtcMicros, time};
use cryptiom_crypto_suite::hash::sha256;
use cryptiom_crypto_suite::sign::VerifyingKey;
use cryptiom_crypto_suite::suite::ensure_at_least;
use cryptiom_guild_state::{GuildState, Permissions};
use cryptiom_wire::{Reader, cbor};

use crate::encrypted::EncryptedEnvelope;
use crate::error::MessagingError;
use crate::header::{Header, SecurityMode, VisibleKind};
use crate::signonly::SignOnlyEnvelope;
use crate::{MAX_ENCRYPTED_ENVELOPE, MAX_SIGN_ONLY_CONTENT};

/// The server's view of a channel's epochs.
#[derive(Clone, Copy, Debug)]
pub struct EpochView {
    pub current: u64,
    /// The epoch before `current` and how long messages for it are still accepted (5 minutes after
    /// the change), unless a removal closed it.
    pub previous: Option<(u64, UtcMicros)>,
    pub previous_closed_by_removal: bool,
    /// A member or device was removed and no newer epoch has been published yet. Messages encrypted
    /// under the current epoch are refused: the removed party must be excluded before anyone sends
    /// again (RFC 0001 section 10.5).
    pub removal_pending: bool,
}

pub struct SubmissionCtx<'a> {
    /// `server_received_at`.
    pub now: UtcMicros,
    pub session_account: AccountRef,
    pub session_device: DeviceId,
    pub guild: &'a GuildState,
    pub epoch: Option<EpochView>,
    /// The sender device's key, from a verified certificate. Needed to verify sign-only messages.
    pub sender_key: Option<VerifyingKey>,
    /// Envelope hash already stored under a `message_id` (idempotency, section 5.2).
    pub lookup_envelope_hash: &'a dyn Fn(&MessageId) -> Option<[u8; 32]>,
    /// Author of a message, for delete and pin authorization.
    pub lookup_message_author: &'a dyn Fn(&[u8; 16]) -> Option<AccountRef>,
    /// Step 6. Return `RATE_LIMITED` (with `retry_after_ms`) to refuse.
    pub rate_limit: &'a dyn Fn(&Header) -> Result<(), ProtocolError>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Accepted {
    New { header: Box<Header>, envelope_hash: [u8; 32] },
    /// Same `message_id` and identical bytes: return the original receipt.
    Duplicate { envelope_hash: [u8; 32] },
}

fn err(code: ErrorCode, msg: &str) -> ProtocolError {
    ProtocolError { message: Some(msg.to_owned()), ..ProtocolError::new(code) }
}

fn from_messaging(e: MessagingError) -> ProtocolError {
    err(e.code(), &e.to_string())
}

/// Reads just the header, so the server can look things up before full validation.
pub fn peek_header(bytes: &[u8]) -> Result<Header, ProtocolError> {
    if bytes.len() > MAX_SIGN_ONLY_CONTENT + 8 * 1024 {
        return Err(err(ErrorCode::PayloadTooLarge, "envelope too large"));
    }
    let v = cbor::decode(bytes, cbor::Limits::new(bytes.len())).map_err(|e| from_messaging(cryptiom_wire::WireError::from(e).into()))?;
    let r = Reader::new(&v, &[0, 1, 2, 3, 4, 5]).map_err(|e| from_messaging(e.into()))?;
    Header::from_value(r.req(0).map_err(|e| from_messaging(e.into()))?).map_err(from_messaging)
}

pub fn validate_submission(bytes: &[u8], ctx: &SubmissionCtx<'_>) -> Result<Accepted, ProtocolError> {
    // 2 (early): size by mode, canonical decoding, unknown critical fields.
    let header = peek_header(bytes)?;
    if header.mode == SecurityMode::Encrypted && bytes.len() > MAX_ENCRYPTED_ENVELOPE {
        return Err(err(ErrorCode::PayloadTooLarge, "encrypted envelope over 24 KiB"));
    }
    header.validate_shape().map_err(from_messaging)?;

    // 1. The header's sender must be the authenticated session.
    if header.sender != ctx.session_account || header.sender_device != ctx.session_device {
        return Err(err(ErrorCode::Forbidden, "header sender does not match the session"));
    }
    if header.protocol_version != cryptiom_wire::PROTOCOL_VERSION {
        return Err(err(ErrorCode::UnsupportedSuite, "unsupported protocol version"));
    }
    ensure_at_least(ctx.guild.min_suite(), header.suite).map_err(|e| err(e.code(), &e.to_string()))?;
    if header.guild_id != ctx.guild.guild_id() {
        return Err(err(ErrorCode::NotFound, "unknown guild"));
    }

    // 3. Clock skew.
    if time::check_client_skew(header.client_sent_at, ctx.now).is_err() {
        return Err(ProtocolError { server_now: Some(ctx.now), ..err(ErrorCode::ClockSkew, "client clock is too far from the server's") });
    }

    // 4. Mode rules.
    if let (SecurityMode::Encrypted, Some(key)) = (header.mode, header.key) {
        let view = ctx.epoch.ok_or_else(|| err(ErrorCode::NotFound, "channel has no epoch"))?;
        let ok = (key.epoch == view.current && !view.removal_pending)
            || view.previous.is_some_and(|(prev, until)| key.epoch == prev && !view.previous_closed_by_removal && ctx.now <= until);
        if !ok {
            return Err(err(ErrorCode::StaleEpoch, "message was encrypted under a closed epoch"));
        }
    }

    // 5. Permissions at the server's current guild state.
    ctx.guild.channel(&header.channel_id).ok_or_else(|| err(ErrorCode::NotFound, "unknown channel"))?;
    let perms = ctx.guild.permissions_in(&header.sender, &header.channel_id);
    // What a refusal says depends on who is asking: someone banned or not in the guild is told so, and a member who lacks one permission is told which.
    let need = |p: Permissions| {
        if perms.contains(p) {
            Ok(())
        } else if ctx.guild.is_banned(&header.sender) {
            Err(err(ErrorCode::Banned, "you are banned from this guild"))
        } else if !ctx.guild.is_member(&header.sender) {
            Err(err(ErrorCode::NotAMember, "you are not a member of this guild"))
        } else {
            Err(err(ErrorCode::MissingPermission, &format!("missing permission: {p:?}")))
        }
    };
    need(Permissions::VIEW_CHANNEL)?;
    match (header.mode, header.kind) {
        (SecurityMode::Encrypted, _) => need(Permissions::SEND_ENCRYPTED)?,
        (SecurityMode::SignOnly, Some(VisibleKind::SignOnlyMessage)) => need(Permissions::SEND_SIGN_ONLY)?,
        (SecurityMode::SignOnly, Some(_)) => {
            let target = header.target_id.ok_or_else(|| err(ErrorCode::Forbidden, "an edit, reaction or delete must name the message it applies to"))?;
            let author = (ctx.lookup_message_author)(&target).ok_or_else(|| err(ErrorCode::NotFound, "unknown target message"))?;
            if author != header.sender {
                need(Permissions::MANAGE_MESSAGES)?;
            }
        }
        (SecurityMode::SignOnly, None) => return Err(err(ErrorCode::Forbidden, "a sign-only message must say what kind it is")),
    }

    // The mentions a message declares: naming particular people is for anyone who may send it; naming roles, everyone or the people
    // who are online is for those allowed to mention everyone, so the server never pings a crowd on a stranger's say-so.
    if !header.mentions.within_limits() {
        return Err(err(ErrorCode::Forbidden, "a message names too many accounts or roles"));
    }
    if header.mentions.is_broadcast() {
        need(Permissions::MENTION_EVERYONE)?;
        if header.mentions.roles.iter().any(|r| ctx.guild.role(r).is_none()) {
            return Err(err(ErrorCode::NotFound, "a mentioned role does not exist"));
        }
    }

    // 6. Rate limits.
    (ctx.rate_limit)(&header)?;

    // 7. Sign-only: verify the signature and attachment rules.
    if header.mode == SecurityMode::SignOnly {
        let env = SignOnlyEnvelope::decode(bytes).map_err(from_messaging)?;
        if !env.attachment_digests.is_empty() {
            need(Permissions::ATTACH_FILES)?;
        }
        let key = ctx.sender_key.as_ref().ok_or_else(|| err(ErrorCode::Unauthenticated, "unknown sender device"))?;
        env.verify(key).map_err(from_messaging)?;
    } else {
        EncryptedEnvelope::decode(bytes).map_err(from_messaging)?;
    }

    // 8. Idempotency.
    let envelope_hash = sha256(bytes);
    match (ctx.lookup_envelope_hash)(&header.message_id) {
        None => Ok(Accepted::New { header: Box::new(header), envelope_hash }),
        Some(h) if h == envelope_hash => Ok(Accepted::Duplicate { envelope_hash }),
        Some(_) => Err(err(ErrorCode::DuplicateIdConflict, "message_id already used for different content")),
    }
}

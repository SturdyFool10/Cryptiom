//! The Guild Server's logic, independent of any transport.
//!
//! RFC 0001 sections 9, 11, 12 and 19.4. [`GuildService`] composes the Guild State Log, the message
//! acceptance pipeline, rate limiting, storage, and events. The gateway calls it; the all-in-one
//! binary and the standalone Guild Server both embed it, so the logic exists once.
//!
//! Fail-closed everywhere: an unknown device, an unverifiable account log, or a missing permission
//! refuses the request. The service holds no conversation keys and never sees plaintext of an
//! encrypted message.

mod directory;
mod expiry;
mod pings;
mod presence;
mod profiles;
mod service;
mod typing;
mod voice;
mod webhooks;

pub use expiry::ExpiryBoard;
pub use directory::{Clock, DeviceDirectory, DirectoryError, LogSource, RealmPolicy};
pub use cryptiom_guild_state::companion_id;
pub use pings::{Delivery, Level as PingLevel, Ping, PingBoard, PingSink, Reason as PingReason, SUBSCRIPTION_TTL_MICROS, Subscription};
pub use presence::{PRESENCE_TTL_MICROS, Status};
pub use typing::{TYPING_HEARTBEAT_SECS, TYPING_TTL_SECS, TypingBoard};
pub use profiles::{MAX_AVATAR_BYTES, MAX_CARD_BYTES};
pub use webhooks::{token_hash, MAX_WEBHOOK_TEXT};
pub use voice::{MediaGrant, MediaRelayInfo, Participant, VoiceAction, VoiceRegistry};
pub use service::{ChannelEpochs, MAX_ATTACHMENT_BYTES, MAX_EXPRESSION_BYTES, GuildService, UploadSlot, GuildServiceConfig, Session};

#[cfg(test)]
mod tests;

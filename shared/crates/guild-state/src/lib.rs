//! Signed Guild State Log and permission evaluation. Shared by client and server.
//!
//! RFC 0001 sections 9.1 and 9.2. Guild authority lives in a hash-chained log that every client
//! verifies with the same code the server uses. A server can order, enforce, and remove; it cannot
//! add a member, grant a permission, or forge an admin action, because every such event must carry
//! the author's device signature and be valid in the state produced by the events before it.

mod error;
mod event;
mod model;
mod perms;
mod state;

pub use error::GuildError;
pub use event::{ChannelMove, EventBody, GuildEvent, NameWrap, MAX_ANSWER_BYTES, MAX_CHANNEL_MOVES, MAX_NICKNAME_CHARS, MAX_QUESTIONS, MAX_QUESTION_BYTES};
pub use model::{Channel, ChannelKind, companion_id, HistoryPolicy, EventId, Expression, ExpressionId, ExpressionKind, MAX_EXPRESSION_NAME, Overwrite, OverwriteTarget, Role, RoleId, ScheduledEvent, TimedGrant, Webhook, WebhookId, MAX_WEBHOOK_NAME};
pub use perms::Permissions;
pub use state::{AdmissionRecord, DeviceKeys, GuildState, InviteRecord, MapKeys, MovedTo, ShardRecord, WebhookRecord};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable)]
mod tests;

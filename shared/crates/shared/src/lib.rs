//! The one crate the client and every server binary depend on for shared protocol code.
//!
//! It only re-exports. The code lives in `shared/crates/*`, split by RFC 0001 responsibility so each
//! piece stays small and testable, and so verification logic (signatures, certificate chains, guild
//! state, message keys) exists exactly once. Everything here is sans-IO: no sockets, no async runtime,
//! no UI, so it links into the desktop client and the servers alike.

pub use shared_core as core;
pub use wire as wire;
pub use crypto_suite as crypto_suite;
pub use account_keys as account_keys;
pub use guild_state as guild_state;
pub use group_keys as group_keys;
pub use messaging as messaging;
pub use shared_invites as invites;
pub use shared_attachments as attachments;
pub use shared_voice as voice;
pub use shared_moderation as moderation;
pub use auth_recovery as auth_recovery;
pub use server_trust as server_trust;
pub use account_vault as account_vault;
pub use auth_native as auth_native;
pub use history as history;

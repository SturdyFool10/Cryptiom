//! The one crate the client and every server binary depend on for shared protocol code.
//!
//! It only re-exports. The code lives in `shared/crates/*`, split by RFC 0001 responsibility so each
//! piece stays small and testable, and so verification logic (signatures, certificate chains, guild
//! state, message keys) exists exactly once. Everything here is sans-IO: no sockets, no async runtime,
//! no UI, so it links into the desktop client and the servers alike.

pub use cryptiom_core as core;
pub use cryptiom_wire as wire;
pub use cryptiom_crypto_suite as crypto_suite;
pub use cryptiom_account_keys as account_keys;
pub use cryptiom_guild_state as guild_state;
pub use cryptiom_group_keys as group_keys;
pub use cryptiom_messaging as messaging;
pub use cryptiom_invites as invites;
pub use cryptiom_attachments as attachments;
pub use cryptiom_voice as voice;
pub use cryptiom_moderation as moderation;
pub use cryptiom_auth_recovery as auth_recovery;
pub use cryptiom_server_trust as server_trust;
pub use cryptiom_account_vault as account_vault;
pub use cryptiom_auth_native as auth_native;
pub use cryptiom_history as history;

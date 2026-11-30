//! Voice and video: the signed call-join, per-sender call keys, and the end-to-end media encryption.
//!
//! RFC 0001 section 16. Media is end-to-end encrypted with SFrame (RFC 9605) under keys exported from
//! the call's ephemeral MLS group, so the relay forwards packets it cannot read. The relay itself (the
//! SFU, DTLS-SRTP, ICE-lite) is a server component; this crate is what the client and the server share.
//!
//! Every voice and stage channel has an attached text channel (see `guild-state`), so a call's chat is
//! an ordinary encrypted channel with its own epoch secret, independent of the call's media keys.

pub mod call_join;
pub mod call_key;
pub mod relay;
pub mod sframe;

pub use call_join::CallJoin;
pub use call_key::{CallKeyError, CallKeyGrant};

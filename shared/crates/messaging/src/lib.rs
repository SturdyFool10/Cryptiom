//! Envelopes, acceptance pipeline, receipts, chain verification, declared mentions.
//!
//! RFC 0001 section 11. Every message is a signed envelope whose header the server can route on. In
//! encrypted mode the kind of event, its body, mentions, and reply target are inside the ciphertext.
//! The server returns a signed receipt chained to the previous message, so clients can detect
//! dropped, reordered, or forked history.

mod accept;
mod encrypted;
mod error;
mod header;
mod mention;
mod receipt;
mod signonly;

pub use accept::{Accepted, EpochView, SubmissionCtx, peek_header, validate_submission};
pub use encrypted::{EncryptedEnvelope, Inner, InnerKind};
pub use error::MessagingError;
pub use header::{Header, KeyRef, SecurityMode, VisibleKind};
pub use mention::{MAX_MENTIONED_ACCOUNTS, MAX_MENTIONED_ROLES, Mentions};
pub use receipt::{Equivocation, Receipt, SenderSeqTracker, SeqObservation, chain_hash, verify_chain};
pub use signonly::SignOnlyEnvelope;

/// Plaintext limit for an encrypted message, before padding (RFC 0001 section 11.2).
pub const MAX_ENCRYPTED_PLAINTEXT: usize = 16 * 1024;
/// Envelope limit for an encrypted message.
pub const MAX_ENCRYPTED_ENVELOPE: usize = 24 * 1024;
/// Content limit for a sign-only message (section 11.3).
pub const MAX_SIGN_ONLY_CONTENT: usize = 64 * 1024;
pub const MAX_SIGN_ONLY_ATTACHMENTS: usize = 5;
/// Minimum padded plaintext size (section 11.2).
pub const MIN_PADDED_PLAINTEXT: usize = 256;

#[cfg(test)]
mod tests;

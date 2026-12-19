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
mod transfer;

pub use accept::{Accepted, EpochView, SubmissionCtx, peek_header, validate_submission};
pub use encrypted::{EncryptedEnvelope, Inner, InnerKind};
pub use error::MessagingError;
pub use header::{Header, KeyRef, SecurityMode, VisibleKind};
pub use mention::{MAX_MENTIONED_ACCOUNTS, MAX_MENTIONED_ROLES, Mentions};
pub use receipt::{Equivocation, Receipt, SenderSeqTracker, SeqObservation, chain_hash, verify_chain};
pub use signonly::SignOnlyEnvelope;
pub use cryptiom_constants::shared::messaging::transfer::MAX_PAGE_BYTES as MAX_TRANSFER_PAGE_BYTES;
pub use transfer::{MovedBlob, MovedMessage, TransferItem, TransferPage};

pub use cryptiom_constants::shared::messaging::MAX_ENCRYPTED_PLAINTEXT;
pub use cryptiom_constants::shared::messaging::MAX_ENCRYPTED_ENVELOPE;
pub use cryptiom_constants::shared::messaging::MAX_SIGN_ONLY_CONTENT;
pub use cryptiom_constants::shared::messaging::MAX_SIGN_ONLY_ATTACHMENTS;
pub use cryptiom_constants::shared::messaging::MIN_PADDED_PLAINTEXT;

#[cfg(test)]
mod tests;

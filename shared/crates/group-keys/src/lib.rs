//! Channel epoch secrets, per-sender message-key ratchets, sharding, and epoch records.
//!
//! RFC 0001 section 10. Every channel has one secret per epoch, the Channel Epoch Secret (CES).
//! Messages are encrypted once under keys derived from it, so the cost of a message does not depend
//! on how many members a channel has. Small channels take the CES from one MLS group; large ones
//! split their devices into shards and wrap a fresh CES to each shard.
//!
//! The key schedule, the shard planner, and the epoch record with its HPKE sealing (including
//! exclusion encryption) are pure. [`mls`] wraps OpenMLS for the group operations (create, add,
//! welcome, process, remove) and produces the exporter bytes that become the epoch secret.

pub mod ces;
pub mod epoch;
pub mod mls;
pub mod policy;
pub mod ratchet;
pub mod shards;

use cryptiom_crypto_suite::CryptoError;
use cryptiom_wire::WireError;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GroupKeyError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("message number {0} is too far ahead of the ratchet")]
    TooFarAhead(u64),
    #[error("message key already used or expired (replay)")]
    Replayed,
    #[error("sealed epoch secret does not match its commitment")]
    CommitMismatch,
    #[error("no sealed copy of the epoch secret for this recipient")]
    NoCopy,
    #[error("account has more devices than one shard can hold")]
    ShardOverflow,
    #[error("epoch record is invalid: {0}")]
    BadRecord(&'static str),
}

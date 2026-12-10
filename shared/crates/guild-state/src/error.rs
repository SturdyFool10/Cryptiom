use cryptiom_core::ErrorCode;
use cryptiom_wire::WireError;
use thiserror::Error;

use crate::perms::Permissions;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GuildError {
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("event is not next in sequence (expected seq {expected})")]
    BadSeq { expected: u64 },
    #[error("prev_hash does not match the current head")]
    BadPrevHash,
    #[error("unknown author device")]
    UnknownDevice,
    #[error("invalid event signature")]
    InvalidSignature,
    #[error("author is not a member")]
    NotMember,
    #[error("target is not a member")]
    TargetNotMember,
    #[error("account is already a member")]
    AlreadyMember,
    #[error("account is banned")]
    Banned,
    #[error("missing permission {0:?}")]
    MissingPermission(Permissions),
    #[error("role hierarchy forbids this: {0}")]
    Hierarchy(&'static str),
    #[error("cannot grant permissions the author does not hold")]
    CannotGrant,
    #[error("invalid invite: {0}")]
    InvalidInvite(&'static str),
    #[error("not found: {0}")]
    NotFound(&'static str),
    #[error("conflict: {0}")]
    Conflict(&'static str),
    #[error("the owner cannot do this")]
    OwnerRestricted,
    #[error("first event must be guild_create")]
    NotGenesis,
}

impl GuildError {
    /// The protocol error a server returns for this rejection.
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::BadSeq { .. } | Self::BadPrevHash | Self::Conflict(_) => ErrorCode::StateConflict,
            Self::InvalidSignature | Self::UnknownDevice => ErrorCode::InvalidSignature,
            Self::NotFound(_) => ErrorCode::NotFound,
            Self::Wire(_) => ErrorCode::UnsupportedCriticalField,
            Self::NotMember => ErrorCode::NotAMember,
            Self::Banned => ErrorCode::Banned,
            Self::MissingPermission(_) => ErrorCode::MissingPermission,
            _ => ErrorCode::Forbidden,
        }
    }
}

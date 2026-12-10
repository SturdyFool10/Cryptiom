//! Protocol error codes and the error object (RFC 0001 section 6.4).

use std::fmt;

use crate::time::UtcMicros;

macro_rules! error_codes {
    ($($variant:ident => $text:literal),+ $(,)?) => {
        /// The required error codes. The string form is the wire form.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum ErrorCode { $($variant),+ }

        impl ErrorCode {
            pub const ALL: &'static [ErrorCode] = &[$(ErrorCode::$variant),+];

            pub const fn as_str(self) -> &'static str {
                match self { $(ErrorCode::$variant => $text),+ }
            }

            pub fn from_code(code: &str) -> Option<Self> {
                match code { $($text => Some(ErrorCode::$variant),)+ _ => None }
            }
        }
    };
}

error_codes! {
    Unauthenticated => "UNAUTHENTICATED",
    Forbidden => "FORBIDDEN",
    // The specific refusals. `Forbidden` is the general one (a request that is not allowed, for a reason with no code of its own); these say which, so what is done about
    // it can follow: only the first two mean the account is out of the guild, and only they may make a client give up what it holds from it.
    // The account is not a member of the guild (never was, left, or was removed). Affirmative: the server has looked at the guild's state and the account is not in it.
    NotAMember => "NOT_A_MEMBER",
    // The account is banned from the guild.
    Banned => "BANNED",
    // A member without the permission this needs. Being refused one thing is not being out of the guild.
    MissingPermission => "MISSING_PERMISSION",
    // The request itself is wrong (it could not be read, or is the wrong shape): not a question of who is asking.
    BadRequest => "BAD_REQUEST",
    // The server could not answer just now (something it depends on did not): try again later. Nothing about the account is meant by it.
    Unavailable => "UNAVAILABLE",
    // The server failed in a way that is its own, not the asker's.
    Internal => "INTERNAL",
    NotFound => "NOT_FOUND",
    RateLimited => "RATE_LIMITED",
    ClockSkew => "CLOCK_SKEW",
    DuplicateIdConflict => "DUPLICATE_ID_CONFLICT",
    StaleEpoch => "STALE_EPOCH",
    UnsupportedSuite => "UNSUPPORTED_SUITE",
    UnsupportedCriticalField => "UNSUPPORTED_CRITICAL_FIELD",
    InvalidSignature => "INVALID_SIGNATURE",
    PayloadTooLarge => "PAYLOAD_TOO_LARGE",
    StateConflict => "STATE_CONFLICT",
    InvalidSession => "INVALID_SESSION",
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The `Error` CDDL object. Its dCBOR encoding lives in the `wire` crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolError {
    pub code: ErrorCode,
    pub message: Option<String>,
    pub retry_after_ms: Option<u64>,
    /// e.g. "account", "channel".
    pub scope: Option<String>,
    pub server_now: Option<UtcMicros>,
}

impl ProtocolError {
    pub fn new(code: ErrorCode) -> Self {
        Self { code, message: None, retry_after_ms: None, scope: None, server_now: None }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code)?;
        if let Some(m) = &self.message {
            write!(f, ": {m}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ProtocolError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip_and_are_unique() {
        for &c in ErrorCode::ALL {
            assert_eq!(ErrorCode::from_code(c.as_str()), Some(c));
        }
        let mut names: Vec<_> = ErrorCode::ALL.iter().map(|c| c.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), ErrorCode::ALL.len(), "no two codes share a name");
        assert_eq!(ErrorCode::from_code("nope"), None);
    }
}

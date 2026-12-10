//! Timestamps (RFC 0001 section 5.3).
//!
//! All protocol time is UTC microseconds since the Unix epoch. Time zones exist only in the UI.
//! No timestamp ever affects message ordering: that is `channel_seq`'s job.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::ErrorCode;


pub use cryptiom_constants::shared::core_::time::MAX_CLIENT_SKEW;
pub use cryptiom_constants::shared::core_::time::MAX_COMPOSE_AGE;
pub use cryptiom_constants::shared::core_::time::CLOCK_OFFSET_WARN;
pub use cryptiom_constants::shared::core_::time::WRITTEN_OFFLINE_AFTER;
pub use cryptiom_constants::shared::core_::time::DELAYED_AFTER;

/// Signed 64-bit microseconds since 1970-01-01T00:00:00Z, POSIX time (no leap seconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UtcMicros(i64);

impl UtcMicros {
    pub const fn from_unix_micros(micros: i64) -> Self {
        Self(micros)
    }

    pub const fn as_unix_micros(self) -> i64 {
        self.0
    }

    pub fn now() -> Self {
        let micros = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_micros()).unwrap_or(i64::MAX),
            Err(e) => -i64::try_from(e.duration().as_micros()).unwrap_or(i64::MAX),
        };
        Self(micros)
    }

    /// `self - earlier`, saturating.
    pub const fn since(self, earlier: Self) -> i64 {
        self.0.saturating_sub(earlier.0)
    }
}

/// Rule 3: the server rejects a submission whose `client_sent_at` is too far from `server_received_at`.
pub fn check_client_skew(client_sent_at: UtcMicros, server_received_at: UtcMicros) -> Result<(), ErrorCode> {
    if client_sent_at.since(server_received_at).unsigned_abs() > MAX_CLIENT_SKEW as u64 {
        Err(ErrorCode::ClockSkew)
    } else {
        Ok(())
    }
}

/// Rule 4: `client_composed_at` is not later than `client_sent_at` and at most 30 days earlier.
pub fn check_composed_at(composed: UtcMicros, sent: UtcMicros) -> bool {
    let age = sent.since(composed);
    (0..=MAX_COMPOSE_AGE).contains(&age)
}

/// Rule 5: show "written offline".
pub fn written_offline(composed: UtcMicros, sent: UtcMicros) -> bool {
    sent.since(composed) > WRITTEN_OFFLINE_AFTER
}

/// Rule 5: show "delayed".
pub fn delayed(sent: UtcMicros, received: UtcMicros) -> bool {
    received.since(sent) > DELAYED_AFTER
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_constants::shared::core_::time::SECOND;

    fn t(secs: i64) -> UtcMicros {
        UtcMicros::from_unix_micros(secs * SECOND)
    }

    #[test]
    fn skew_boundary_is_300_seconds_in_both_directions() {
        assert!(check_client_skew(t(1000), t(1300)).is_ok());
        assert!(check_client_skew(t(1300), t(1000)).is_ok());
        assert_eq!(check_client_skew(t(1000), t(1301)), Err(ErrorCode::ClockSkew));
        assert_eq!(check_client_skew(t(1301), t(1000)), Err(ErrorCode::ClockSkew));
    }

    #[test]
    fn skew_does_not_overflow_at_extremes() {
        let min = UtcMicros::from_unix_micros(i64::MIN);
        let max = UtcMicros::from_unix_micros(i64::MAX);
        assert_eq!(check_client_skew(min, max), Err(ErrorCode::ClockSkew));
        assert_eq!(check_client_skew(max, min), Err(ErrorCode::ClockSkew));
    }

    #[test]
    fn composed_at_rules() {
        let sent = t(100 * 24 * 3600);
        assert!(check_composed_at(sent, sent));
        assert!(!check_composed_at(t(100 * 24 * 3600 + 1), sent), "later than sent");
        assert!(check_composed_at(t(70 * 24 * 3600), sent), "exactly 30 days");
        assert!(!check_composed_at(t(70 * 24 * 3600 - 1), sent), "over 30 days");
    }

    #[test]
    fn display_hints() {
        assert!(!written_offline(t(0), t(300)));
        assert!(written_offline(t(0), t(301)));
        assert!(!delayed(t(0), t(60)));
        assert!(delayed(t(0), t(61)));
    }

    #[test]
    fn now_is_plausible() {
        assert!(UtcMicros::now().as_unix_micros() > 1_700_000_000 * SECOND);
    }
}

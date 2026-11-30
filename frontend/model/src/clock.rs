//! Timestamp rules every client must follow (RFC 0001 section 5.3).
//!
//! Ordering never uses time (that is `channel_seq`); these rules decide what the person is *shown* and
//! when to warn them that something is off.

/// Largest clock offset before the user is warned (rule 2).
pub const WARN_OFFSET_MICROS: i64 = 60 * 1_000_000;
/// A message composed this long before it was sent is "written offline" (rule 5).
pub const OFFLINE_MICROS: i64 = 5 * 60 * 1_000_000;
/// A message that reached the server this long after it was sent is "delayed" (rule 5).
pub const DELAYED_MICROS: i64 = 60 * 1_000_000;
/// `client_composed_at` may not be more than this before `client_sent_at` (rule 4).
pub const MAX_COMPOSE_AGE_MICROS: i64 = 30 * 86_400 * 1_000_000;

/// How far this device's clock is from the server's, measured from `server_now` in HELLO.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockOffset {
    /// Server time minus local time at the moment HELLO arrived; add it to the local clock to get server time.
    pub micros: i64,
}

impl ClockOffset {
    pub fn measure(server_now: i64, local_now: i64) -> Self {
        Self { micros: server_now.saturating_sub(local_now) }
    }

    /// Whether to warn the user that their clock is wrong.
    pub fn should_warn(&self) -> bool {
        self.micros.abs() > WARN_OFFSET_MICROS
    }

    /// The local clock corrected to server time, for `client_sent_at` after a CLOCK_SKEW rejection.
    pub fn corrected(&self, local_now: i64) -> i64 {
        local_now.saturating_add(self.micros)
    }
}

/// The four times a message carries, in Unix microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageTimes {
    pub client_composed_at: i64,
    pub client_sent_at: i64,
    pub server_received_at: i64,
    pub server_accepted_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeDisplay {
    /// What the timestamp column shows: by default the server's acceptance time (rule 5).
    pub shown_at: i64,
    pub written_offline: bool,
    pub delayed: bool,
}

pub fn display(t: &MessageTimes) -> TimeDisplay {
    TimeDisplay {
        shown_at: t.server_accepted_at,
        written_offline: t.client_sent_at.saturating_sub(t.client_composed_at) > OFFLINE_MICROS,
        delayed: t.server_received_at.saturating_sub(t.client_sent_at) > DELAYED_MICROS,
    }
}

/// Rule 4: a composed time that is in the future of the sent time, or older than 30 days, is not valid.
pub fn composed_at_is_valid(composed: i64, sent: i64) -> bool {
    composed <= sent && sent.saturating_sub(composed) <= MAX_COMPOSE_AGE_MICROS
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: i64 = 1_000_000;

    #[test]
    fn warns_beyond_sixty_seconds_either_way() {
        for (server, local, warn) in [(1000 * S, 1000 * S, false), (1060 * S, 1000 * S, false), (1061 * S, 1000 * S, true), (1000 * S, 1061 * S, true)] {
            assert_eq!(ClockOffset::measure(server, local).should_warn(), warn, "{server} {local}");
        }
        let o = ClockOffset::measure(2000 * S, 1900 * S);
        assert_eq!(o.corrected(1950 * S), 2050 * S);
    }

    #[test]
    fn labels_follow_the_thresholds_exactly() {
        let base = MessageTimes { client_composed_at: 1000 * S, client_sent_at: 1000 * S, server_received_at: 1000 * S, server_accepted_at: 1001 * S };
        let d = display(&base);
        assert_eq!((d.shown_at, d.written_offline, d.delayed), (1001 * S, false, false), "the server's time is shown");
        assert!(!display(&MessageTimes { client_sent_at: 1300 * S, server_received_at: 1300 * S, ..base }).written_offline, "exactly 5 minutes is not over");
        assert!(display(&MessageTimes { client_sent_at: 1301 * S, server_received_at: 1301 * S, ..base }).written_offline);
        assert!(!display(&MessageTimes { server_received_at: 1060 * S, ..base }).delayed);
        assert!(display(&MessageTimes { server_received_at: 1061 * S, ..base }).delayed);
    }

    #[test]
    fn composed_time_bounds() {
        let sent = 100 * 86_400 * S;
        assert!(composed_at_is_valid(sent, sent));
        assert!(composed_at_is_valid(sent - 30 * 86_400 * S, sent));
        assert!(!composed_at_is_valid(sent - 30 * 86_400 * S - 1, sent));
        assert!(!composed_at_is_valid(sent + 1, sent), "not later than sent");
    }
}

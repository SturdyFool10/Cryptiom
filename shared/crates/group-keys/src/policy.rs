//! When epochs advance and how long secrets are kept (RFC 0001 sections 10.4 and 10.6).

use cryptiom_core::UtcMicros;
use cryptiom_guild_state::HistoryPolicy;

pub const ADD_BATCH_WINDOW_DEFAULT_SECS: u32 = 60;
pub const ADD_BATCH_WINDOW_MIN_SECS: u32 = 10;
pub const ADD_BATCH_WINDOW_MAX_SECS: u32 = 300;
/// Single-shard: an MLS update commit at least this often per device.
pub const MLS_UPDATE_INTERVAL_SECS: i64 = 7 * 24 * 3600;
/// Multi-shard: a new CES at least this often.
pub const CES_ROTATION_SECS: i64 = 24 * 3600;
/// Multi-shard: a new CES after this many messages in one epoch.
pub const CES_MAX_MESSAGES: u64 = 1 << 20;
/// Keep a from_join epoch's secret this long after the epoch ends, for delayed messages.
pub const FROM_JOIN_GRACE_SECS: i64 = 24 * 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    MemberOrDeviceRemoved,
    MemberOrDeviceAdded,
    TimeElapsed { secs_since_epoch_start: i64 },
    MessagesInEpoch(u64),
    SuiteRaised,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Advance {
    /// Before the next message is sent.
    Immediately,
    /// Batched: within the window.
    WithinSecs(u32),
    No,
}

/// What a trigger requires. Removals and suite raises are never delayed (the removed device must be
/// cryptographically excluded before the next message); additions in a sharded channel are batched.
pub fn advance_for(trigger: Trigger, sharded: bool, add_window_secs: u32) -> Advance {
    let w = add_window_secs.clamp(ADD_BATCH_WINDOW_MIN_SECS, ADD_BATCH_WINDOW_MAX_SECS);
    match trigger {
        Trigger::MemberOrDeviceRemoved | Trigger::SuiteRaised => Advance::Immediately,
        Trigger::MemberOrDeviceAdded if sharded => Advance::WithinSecs(w),
        Trigger::MemberOrDeviceAdded => Advance::Immediately,
        Trigger::TimeElapsed { secs_since_epoch_start } => {
            let limit = if sharded { CES_ROTATION_SECS } else { MLS_UPDATE_INTERVAL_SECS };
            if secs_since_epoch_start >= limit { Advance::Immediately } else { Advance::No }
        }
        Trigger::MessagesInEpoch(n) if sharded && n >= CES_MAX_MESSAGES => Advance::Immediately,
        Trigger::MessagesInEpoch(_) => Advance::No,
    }
}

/// Should a client still hold the CES of an epoch that ended at `epoch_ended_at` (`None` while current)?
/// This is the client-side retention rule; the server separately enforces READ_HISTORY.
pub fn keep_epoch_secret(policy: HistoryPolicy, epoch_ended_at: Option<UtcMicros>, now: UtcMicros, retention_days: Option<u32>) -> bool {
    let Some(ended) = epoch_ended_at else { return true };
    let age_secs = now.since(ended) / 1_000_000;
    match policy {
        HistoryPolicy::FromJoin => age_secs <= FROM_JOIN_GRACE_SECS,
        HistoryPolicy::Shareable => retention_days.is_none_or(|d| age_secs <= d as i64 * 86_400),
        HistoryPolicy::Bounded { days } => age_secs <= days as i64 * 86_400,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removals_are_immediate_additions_are_batched_only_when_sharded() {
        assert_eq!(advance_for(Trigger::MemberOrDeviceRemoved, true, 60), Advance::Immediately);
        assert_eq!(advance_for(Trigger::MemberOrDeviceRemoved, false, 60), Advance::Immediately);
        assert_eq!(advance_for(Trigger::MemberOrDeviceAdded, false, 60), Advance::Immediately);
        assert_eq!(advance_for(Trigger::MemberOrDeviceAdded, true, 60), Advance::WithinSecs(60));
        assert_eq!(advance_for(Trigger::MemberOrDeviceAdded, true, 1), Advance::WithinSecs(10), "window is clamped");
        assert_eq!(advance_for(Trigger::MemberOrDeviceAdded, true, 9999), Advance::WithinSecs(300));
        assert_eq!(advance_for(Trigger::SuiteRaised, true, 60), Advance::Immediately);
    }

    #[test]
    fn time_and_volume_triggers() {
        let day = 24 * 3600;
        assert_eq!(advance_for(Trigger::TimeElapsed { secs_since_epoch_start: day }, true, 60), Advance::Immediately);
        assert_eq!(advance_for(Trigger::TimeElapsed { secs_since_epoch_start: day - 1 }, true, 60), Advance::No);
        assert_eq!(advance_for(Trigger::TimeElapsed { secs_since_epoch_start: day }, false, 60), Advance::No);
        assert_eq!(advance_for(Trigger::TimeElapsed { secs_since_epoch_start: 7 * day }, false, 60), Advance::Immediately);
        assert_eq!(advance_for(Trigger::MessagesInEpoch(1 << 20), true, 60), Advance::Immediately);
        assert_eq!(advance_for(Trigger::MessagesInEpoch((1 << 20) - 1), true, 60), Advance::No);
        assert_eq!(advance_for(Trigger::MessagesInEpoch(1 << 30), false, 60), Advance::No);
    }

    #[test]
    fn retention_by_history_policy() {
        let t = |s: i64| UtcMicros::from_unix_micros(s * 1_000_000);
        let day = 86_400;
        assert!(keep_epoch_secret(HistoryPolicy::FromJoin, None, t(0), None));
        assert!(keep_epoch_secret(HistoryPolicy::FromJoin, Some(t(0)), t(day), None));
        assert!(!keep_epoch_secret(HistoryPolicy::FromJoin, Some(t(0)), t(day + 1), None), "from_join drops secrets after the grace period");
        assert!(keep_epoch_secret(HistoryPolicy::Shareable, Some(t(0)), t(1000 * day), None));
        assert!(!keep_epoch_secret(HistoryPolicy::Shareable, Some(t(0)), t(31 * day), Some(30)));
        assert!(keep_epoch_secret(HistoryPolicy::Bounded { days: 7 }, Some(t(0)), t(7 * day), None));
        assert!(!keep_epoch_secret(HistoryPolicy::Bounded { days: 7 }, Some(t(0)), t(7 * day + 1), None));
    }
}

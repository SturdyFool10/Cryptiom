use super::*;
use shared_core::{IssuerId, SubjectId};

fn s(n: i64) -> i64 {
    n * MICROS
}

#[test]
fn gcra_burst_then_steady_rate() {
    // 5 per 5 s (one per second), burst 10.
    let l = Limit::new(5, 5, 10);
    let mut tat = i64::MIN;
    let mut allowed = 0;
    for _ in 0..12 {
        match gcra(tat, 0, &l) {
            Ok(t) => {
                tat = t;
                allowed += 1;
            }
            Err(_) => break,
        }
    }
    assert_eq!(allowed, 10, "burst of 10");
    let wait = gcra(tat, 0, &l).unwrap_err();
    assert_eq!(wait, s(1), "the next one is allowed one second later");
    assert!(gcra(tat, s(1), &l).is_ok());
    // After a long idle the bucket is full again, no more.
    let mut n = 0;
    while let Ok(t) = gcra(tat, s(1000), &l) {
        tat = t;
        n += 1;
    }
    assert_eq!(n, 10);
}

#[test]
fn a_single_slow_limit_allows_one_then_waits() {
    let l = Limit::new(1, 60, 1);
    let t1 = gcra(i64::MIN, 0, &l).unwrap();
    assert_eq!(gcra(t1, s(30), &l), Err(s(30)));
    assert!(gcra(t1, s(60), &l).is_ok());
}

fn acct() -> AccountRef {
    AccountRef::new(IssuerId::random(), SubjectId::random())
}

fn req(op: Operation, a: AccountRef, d: DeviceId, ch: ChannelId, g: GuildId) -> Request {
    Request { op, account: a, device: d, channel: Some(ch), guild: Some(g), override_limit: None, slow_mode_secs: None }
}

#[test]
fn sign_only_is_slow_by_default_and_account_limits_span_all_devices() {
    let mut l = RateLimiter::default();
    let (a, ch, g) = (acct(), ChannelId::new_v7(), GuildId::new_v7());
    let (d1, d2) = (DeviceId::from_bytes([1; 16]), DeviceId::from_bytes([2; 16]));
    assert!(check(&mut l, 0, &req(Operation::SignOnlyMessage, a, d1, ch, g)).is_ok());
    // A second device does not get a second allowance: the account limit applies.
    let denied = check(&mut l, s(1), &req(Operation::SignOnlyMessage, a, d2, ch, g)).unwrap_err();
    assert_eq!((denied.scope_index, denied.cooldown), (0, false));
    assert!((58_000..=60_000).contains(&denied.retry_after_ms), "{}", denied.retry_after_ms);
    assert!(check(&mut l, s(60), &req(Operation::SignOnlyMessage, a, d2, ch, g)).is_ok());
    // A different account is unaffected by the first one's budget (but shares the channel/guild caps).
    assert!(check(&mut l, s(1), &req(Operation::SignOnlyMessage, acct(), DeviceId::from_bytes([3; 16]), ch, g)).is_ok());
}

#[test]
fn channel_and_guild_caps_bound_many_accounts() {
    let mut l = RateLimiter::default();
    let (ch, g) = (ChannelId::new_v7(), GuildId::new_v7());
    let results: Vec<_> = (0..7).map(|_| check(&mut l, 0, &req(Operation::SignOnlyMessage, acct(), DeviceId::from_bytes(rand::random()), ch, g)).is_ok()).collect();
    assert_eq!(results.iter().filter(|&&ok| ok).count(), 5, "5 per 10 minutes per channel: {results:?}");
}

#[test]
fn a_denial_does_not_charge_the_other_scopes() {
    let mut l: RateLimiter<u8> = RateLimiter::default();
    let (tight, loose) = (Limit::new(1, 100, 1), Limit::new(100, 1, 100));
    assert!(l.check_all(0, &0, &[(1, tight), (2, loose)]).is_ok());
    assert!(l.check_all(0, &0, &[(1, tight), (2, loose)]).is_err());
    // Key 2 was charged once, not twice: its budget is intact (99 more fit in the burst).
    let ok = (0..99).filter(|_| l.check_all(0, &9, &[(2, loose)]).is_ok()).count();
    assert_eq!(ok, 99);
}

#[test]
fn repeated_violations_escalate_to_doubling_cooldowns() {
    let mut l: RateLimiter<u8> = RateLimiter::default();
    let lim = Limit::new(1, 3600, 1);
    l.check_all(0, &0, &[(0, lim)]).unwrap();
    for i in 0..3 {
        let e = l.check_all(s(i), &0, &[(0, lim)]).unwrap_err();
        assert!(!e.cooldown || i == 2 + 1);
    }
    // Three violations: now in a one-minute cooldown, which also blocks otherwise-fine requests.
    let e = l.check_all(s(3), &0, &[(9, Limit::new(100, 1, 100))]).unwrap_err();
    assert!(e.cooldown && (56_000..=60_000).contains(&e.retry_after_ms), "{e:?}");
    // After it ends, three more violations double it.
    let t = s(70);
    for i in 0..3 {
        let _ = l.check_all(t + s(i), &0, &[(0, lim)]);
    }
    let e = l.check_all(t + s(3), &0, &[(9, Limit::new(100, 1, 100))]).unwrap_err();
    assert!(e.cooldown && (116_000..=120_000).contains(&e.retry_after_ms), "doubled: {e:?}");
    // Each further round doubles it, and it never exceeds an hour.
    let mut now = s(200);
    let mut last = 0;
    for round in 0..12u8 {
        let k = 100 + round; // a fresh, fully-spent bucket each round so the next three calls all violate
        l.check_all(now, &0, &[(k, lim)]).unwrap();
        for i in 1..=3 {
            let _ = l.check_all(now + s(i), &0, &[(k, lim)]);
        }
        let e = l.check_all(now + s(4), &0, &[(9, Limit::new(100, 1, 100))]).unwrap_err();
        assert!(e.cooldown);
        assert!(e.retry_after_ms >= last.min(3_590_000), "never shrinks: {} after {last}", e.retry_after_ms);
        last = e.retry_after_ms;
        now += s(3700);
    }
    assert!((3_590_000..=3_600_000).contains(&last), "capped at one hour, got {last}");
}

#[test]
fn admins_may_tighten_freely_and_loosen_only_to_the_ceiling() {
    let ceiling = Limit::new(20, 5, 20);
    assert_eq!(Limit::new(1, 5, 1).clamp_to(ceiling), Limit::new(1, 5, 1), "tightening is free");
    let loosened = Limit::new(1000, 5, 1000).clamp_to(ceiling);
    assert_eq!((loosened.count, loosened.per_secs, loosened.burst), (20, 5, 20));
    assert!(!loosened.looser_than(&ceiling));
    // Through the request path: an override beyond the ceiling is clamped.
    let mut l = RateLimiter::default();
    let (a, ch, g, d) = (acct(), ChannelId::new_v7(), GuildId::new_v7(), DeviceId::from_bytes([1; 16]));
    let mut r = req(Operation::Edit, a, d, ch, g);
    r.override_limit = Some(Limit::new(1_000_000, 10, 1_000_000));
    let ok = (0..100).filter(|_| check(&mut l, 0, &r).is_ok()).count();
    assert_eq!(ok, 20, "clamped to the edit ceiling of 20 per 10 s");
}

#[test]
fn slow_mode_range_and_effect() {
    assert!(slow_mode(4).is_none() && slow_mode(5).is_some() && slow_mode(6 * 3600).is_some() && slow_mode(6 * 3600 + 1).is_none());
    let mut l = RateLimiter::default();
    let (a, ch, g, d) = (acct(), ChannelId::new_v7(), GuildId::new_v7(), DeviceId::from_bytes([1; 16]));
    let mut r = req(Operation::EncryptedMessage, a, d, ch, g);
    r.slow_mode_secs = Some(30);
    assert!(check(&mut l, 0, &r).is_ok());
    let e = check(&mut l, s(2), &r).unwrap_err();
    assert!(e.retry_after_ms > 27_000, "slow mode wins over the 10-message burst: {e:?}");
}

#[test]
fn the_table_matches_the_rfc() {
    let enc = rules(Operation::EncryptedMessage);
    assert_eq!((enc[0].default, enc[0].ceiling), (Limit::new(5, 5, 10), Limit::new(20, 5, 20)));
    assert_eq!(enc[1].default, Limit::new(30, 10, 30));
    let so = rules(Operation::SignOnlyMessage);
    assert_eq!(so.iter().map(|r| r.default.per_secs).collect::<Vec<_>>(), [60, 60, 600, 600]);
    assert_eq!(rules(Operation::RecoveryAttempt)[0].default, Limit::new(5, 3600, 5));
    assert_eq!(rules(Operation::Report)[0].ceiling, rules(Operation::Report)[0].default, "report limits are not loosenable");
}

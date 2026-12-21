use super::*;
use shared_core::{IssuerId, SubjectId};
use crypto_suite::sign::SigningKey;

fn chain(key: &SigningKey, who: AccountRef, n: usize, tag: &[u8]) -> Vec<GuildEvent> {
    let mut log: Vec<GuildEvent> = vec![];
    for i in 0..n {
        let body = if i == 0 { EventBody::GuildCreate { guild_id: GuildId::from_bytes([1; 16]), meta: tag.to_vec(), min_suite: SuiteId::V1, everyone_permissions: 0 } } else { EventBody::SettingsUpdate { meta: tag.to_vec() } };
        let ev = GuildEvent::new(key, who, log.last().map(GuildEvent::head), UtcMicros::from_unix_micros(i as i64), body);
        log.push(ev);
    }
    log
}

#[test]
fn a_shorter_log_is_a_rollback_a_longer_one_is_normal_and_a_different_one_is_a_fork() {
    let (key, who) = (SigningKey::generate().unwrap(), AccountRef::new(IssuerId::random(), SubjectId::random()));
    let known = chain(&key, who, 5, b"a");
    assert_eq!(compare_logs(&known, &known), LogCheck::Consistent);
    assert_eq!(compare_logs(&known[..3], &known), LogCheck::Consistent, "the server is ahead of what we saw");
    assert_eq!(compare_logs(&known, &known[..3]), LogCheck::Behind { missing: 2 });
    assert_eq!(compare_logs(&[], &known), LogCheck::Consistent, "nothing seen yet");

    // Same length or shorter, but a different event at position 3: a different history, not a rollback.
    let mut other = known[..3].to_vec();
    let alt = GuildEvent::new(&key, who, Some(other[2].head()), UtcMicros::from_unix_micros(99), EventBody::SettingsUpdate { meta: b"different".to_vec() });
    other.push(alt);
    assert_eq!(compare_logs(&known, &other), LogCheck::Fork { at: 3 });
    let diverged = chain(&key, who, 5, b"c");
    assert_eq!(compare_logs(&known, &diverged), LogCheck::Fork { at: 0 });
}

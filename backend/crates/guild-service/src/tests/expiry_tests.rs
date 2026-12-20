//! Messages that expire: when the server looks, what it deletes, and what pins and reports do.

use super::*;

/// Makes the test channel's messages live `secs`.
fn expire_after(g: &Guild, secs: u32) {
    let mut ch = g.w.svc.state_public(&g.id).unwrap().channel(&g.channel).unwrap().clone();
    ch.expire_secs = secs;
    g.submit(&g.owner_ref(), EventBody::ChannelUpsert { channel: ch }).unwrap();
}

fn say(g: &Guild, who: &Acct, n: u64) -> [u8; 16] {
    let m = g.encrypted(who, n + 1, n, 1);
    *g.w.svc.submit_message(&who.session, &g.id, &m).unwrap().message_id.as_bytes()
}

fn envelope_is_there(g: &Guild, who: &Acct, id: [u8; 16]) -> bool {
    g.w.svc.messages(&who.session, &g.id, &g.channel, 0, 100).unwrap().iter().find(|m| *m.message_id.as_bytes() == id).is_some_and(|m| m.envelope.is_some())
}

#[test]
fn messages_are_deleted_once_they_outlive_the_channel_and_the_server_looks_no_more_than_once_a_minute() {
    let g = with_guild();
    let alice = g.w.account(true);
    g.join(&alice);
    expire_after(&g, 120);
    let first = say(&g, &alice, 0);
    g.w.tick(30);
    let second = say(&g, &alice, 1);
    g.w.tick(30);
    let third = say(&g, &alice, 2);

    // Nothing is due, and the look is made (at 60 s). The next is not before a minute after it.
    assert_eq!(g.w.svc.sweep_expired(), 0);
    g.w.tick(30);
    assert_eq!(g.w.svc.sweep_expired(), 0, "90 s: too soon to look again");
    // 121 s: the first is past its two minutes.
    g.w.tick(31);
    assert_eq!(g.w.svc.sweep_expired(), 1, "the first, and only the first");
    assert!(!envelope_is_there(&g, &alice, first) && envelope_is_there(&g, &alice, second) && envelope_is_there(&g, &alice, third));
    // The second falls due at 150 s but is not looked for before 181 s; the third at 180 s, in the same look.
    g.w.tick(30);
    assert_eq!(g.w.svc.sweep_expired(), 0, "151 s: due, but a look was made 30 s ago");
    g.w.tick(31);
    assert_eq!(g.w.svc.sweep_expired(), 2);
    // The devices are told, in order, once.
    let gone: Vec<(u64, [u8; 16])> = g.w.svc.expired_messages(&alice.session, &g.id, &g.channel, 0, 10).unwrap().into_iter().map(|(n, m)| (n, *m.as_bytes())).collect();
    assert_eq!(gone, [(1, first), (2, second), (3, third)]);
    assert_eq!(g.w.svc.expired_messages(&alice.session, &g.id, &g.channel, 2, 10).unwrap().len(), 1);
    // A message that arrives in the now empty channel is found when it is due, not an hour later.
    let late = say(&g, &alice, 3);
    g.w.tick(121);
    assert_eq!(g.w.svc.sweep_expired(), 1);
    assert!(!envelope_is_there(&g, &alice, late));
}

#[test]
fn a_channel_that_never_expires_and_a_pinned_message_keep_their_messages() {
    let g = with_guild();
    let alice = g.w.account(true);
    g.join(&alice);
    let kept = say(&g, &alice, 0);
    g.w.tick(10_000);
    assert_eq!(g.w.svc.sweep_expired(), 0, "a channel with no setting is not looked at");
    expire_after(&g, 60);
    let pinned = say(&g, &alice, 1);
    let owner = g.owner_ref();
    let (pin, _) = g.sign_only(&owner, 1, VisibleKind::Pin, Some(pinned));
    g.w.svc.submit_message(&owner.session, &g.id, &pin).unwrap();
    let plain = say(&g, &alice, 2);
    g.w.tick(10_000);
    // The one from before the setting is as old as it can be and goes too (the setting applies to what is there), and so does the pin itself (a message like any
    // other); the pinned one stays.
    assert_eq!(g.w.svc.sweep_expired(), 3);
    assert!(envelope_is_there(&g, &alice, pinned));
    assert!(!envelope_is_there(&g, &alice, plain) && !envelope_is_there(&g, &alice, kept));
    // Unpinned, it is as old as it is and goes at the next look.
    let (unpin, _) = g.sign_only(&owner, 2, VisibleKind::Unpin, Some(pinned));
    g.w.tick(61);
    g.w.svc.submit_message(&owner.session, &g.id, &unpin).unwrap();
    g.w.tick(3600);
    assert_eq!(g.w.svc.sweep_expired(), 2, "it, and the message that unpinned it");
    assert!(!envelope_is_there(&g, &alice, pinned));
}

#[test]
fn the_first_report_starts_the_timer_over_and_doubles_the_lifespan_and_later_reports_change_nothing() {
    let g = with_guild();
    let (alice, bob) = (g.w.account(true), g.w.account(true));
    g.join(&alice);
    g.join(&bob);
    expire_after(&g, 120);
    let reported = say(&g, &alice, 0);
    let plain = say(&g, &alice, 1);
    g.w.tick(100);
    g.w.svc.submit_report(&bob.session, &g.id, 0, [0; 32], vec![1; 16], Some((g.channel, reported))).unwrap();
    // The plain one is due at 120 s; the reported one lives twice as long from the report: 100 + 240 = 340 s.
    g.w.tick(30);
    assert_eq!(g.w.svc.sweep_expired(), 1);
    assert!(envelope_is_there(&g, &alice, reported) && !envelope_is_there(&g, &alice, plain));
    // More reports, by the same person or another, neither double it again nor start it over.
    g.w.tick(100);
    g.w.svc.submit_report(&bob.session, &g.id, 0, [0; 32], vec![1; 16], Some((g.channel, reported))).unwrap();
    g.w.svc.submit_report(&alice.session, &g.id, 0, [0; 32], vec![1; 16], Some((g.channel, reported))).unwrap();
    g.w.tick(100);
    assert_eq!(g.w.svc.sweep_expired(), 0, "330 s: not yet");
    g.w.tick(11);
    assert_eq!(g.w.svc.sweep_expired(), 1, "341 s: it was due at 340 whatever was reported since");
    assert!(!envelope_is_there(&g, &alice, reported));
    // A report that names a message somewhere it is not is refused.
    assert!(g.w.svc.submit_report(&bob.session, &g.id, 0, [0; 32], vec![1; 16], Some((ChannelId::new_v7(), [3; 16]))).is_err());
}

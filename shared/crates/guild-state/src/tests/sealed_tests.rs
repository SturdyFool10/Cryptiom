//! Name keys and sealed answers.

use super::*;

#[test]
fn the_name_key_is_made_by_the_owner_replaced_by_moderators_and_granted_by_anyone() {
    let (mut w, owner) = World::new();
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (alice, bob, carol) = (user(&mut w.keys), user(&mut w.keys), user(&mut w.keys));
    for u in [&alice, &bob, &carol] {
        w.join(u, &inv, &secret).unwrap();
    }
    assert_eq!(w.state.name_epoch(), 0, "names are plain until a key exists");
    let key = |epoch, who: &[(&User, u8)]| EventBody::NameKey { epoch, wraps: who.iter().map(|(u, t)| wrap_for(u, *t)).collect() };

    // The first key: not by an ordinary member, not skipping an epoch, not for someone outside the guild.
    assert!(w.submit(&alice, key(1, &[(&alice, 1)])).is_err());
    assert!(w.submit(&owner, key(2, &[(&owner, 1)])).is_err());
    let outsider = user(&mut w.keys);
    assert!(w.submit(&owner, key(1, &[(&owner, 1), (&outsider, 2)])).is_err());
    assert!(w.submit(&owner, EventBody::NameKey { epoch: 1, wraps: vec![] }).is_err());
    w.ok(&owner, key(1, &[(&owner, 1), (&alice, 2)]));
    assert_eq!((w.state.name_epoch(), w.state.name_holders().len()), (1, 2));

    // Anyone in the guild adds copies for devices that lack one (a newcomer), but cannot replace the key.
    assert!(w.state.name_wraps_for(&bob.key.verifying_key().device_id()).is_empty());
    w.ok(&alice, key(1, &[(&bob, 3)]));
    assert_eq!(w.state.name_wraps_for(&bob.key.verifying_key().device_id()).len(), 1);
    assert!(w.submit(&alice, key(2, &[(&alice, 4)])).is_err(), "a member with no moderation rights cannot replace the key");
    assert!(w.submit(&outsider, key(1, &[(&owner, 5)])).is_err(), "only members");

    // Copies kept for one device are bounded, newest last.
    for tag in 10..20 {
        w.ok(&alice, key(1, &[(&bob, tag)]));
    }
    let kept = w.state.name_wraps_for(&bob.key.verifying_key().device_id());
    assert_eq!((kept.len(), kept.last().map(|c| c.enc[0])), (4, Some(19)));

    // The owner replaces it when someone is removed: only the listed devices hold the new one.
    w.ok(&owner, EventBody::Remove { target: carol.acct });
    w.ok(&owner, key(2, &[(&owner, 6), (&alice, 7)]));
    assert_eq!((w.state.name_epoch(), w.state.name_holders().len()), (2, 2));
    assert!(w.state.name_wraps_for(&bob.key.verifying_key().device_id()).is_empty(), "bob has no copy of the new key yet");
    assert!(w.submit(&owner, key(1, &[(&owner, 6)])).is_err(), "an old epoch is not current any more");

    // When a member leaves holding the key, anyone may replace it (nobody else can); once replaced, it is no longer stale.
    w.ok(&alice, key(2, &[(&bob, 8)]));
    w.ok(&alice, EventBody::Leave);
    assert!(w.state.name_key_stale());
    assert!(w.submit(&bob, key(3, &[(&bob, 9), (&owner, 9)])).is_ok(), "an ordinary member replaces a key a departed member holds");
    assert!(!w.state.name_key_stale());
    assert!(w.submit(&bob, key(4, &[(&bob, 9)])).is_err(), "and only then");
}

#[test]
fn a_removal_must_follow_a_replacement_of_the_name_key_that_leaves_the_target_out() {
    let (mut w, owner) = World::new();
    let (inv, secret) = w.new_invite(&owner, 0, false, vec![], 1000);
    let (bob, carol) = (user(&mut w.keys), user(&mut w.keys));
    for u in [&bob, &carol] {
        w.join(u, &inv, &secret).unwrap();
    }
    let key = |epoch, who: &[(&User, u8)]| EventBody::NameKey { epoch, wraps: who.iter().map(|(u, t)| wrap_for(u, *t)).collect() };
    w.ok(&owner, key(1, &[(&owner, 1), (&bob, 2)]));
    // Bob holds the current key, so he cannot be removed until it is replaced; carol never had a copy, so she can.
    assert!(w.submit(&owner, EventBody::RemoveRotated { target: bob.acct, rotations: vec![] }).is_err());
    assert!(w.submit(&owner, EventBody::BanRotated { target: bob.acct, rotations: vec![] }).is_err());
    w.ok(&owner, EventBody::RemoveRotated { target: carol.acct, rotations: vec![] });
    w.ok(&owner, key(2, &[(&owner, 3)]));
    w.ok(&owner, EventBody::RemoveRotated { target: bob.acct, rotations: vec![] });
    assert!(!w.state.is_member(&bob.acct));
}

#[test]
fn sealed_answers_carry_copies_of_their_key_for_members_only_and_go_when_the_application_does() {
    let (mut w, owner) = World::new();
    let gate = user(&mut w.keys);
    w.ok(&owner, EventBody::ApplicationForm { questions: vec!["why?".into()] });
    let (inv, _) = w.new_invite(&owner, 0, true, vec![], 1000);
    let applicant = user(&mut w.keys);
    let request = |wraps| EventBody::JoinRequest { invite_id: inv.invite_id, account_log_head: cryptiom_core::Head::new(3, [1; 32]), certs: vec![vec![1]], answers: vec!["sealed:AAAA".into()], wraps };
    assert!(w.submit(&applicant, request(vec![wrap_for(&gate, 1)])).is_err(), "a copy for someone who is not in the guild");
    w.ok(&applicant, request(vec![wrap_for(&owner, 2)]));
    assert_eq!(w.state.application_wraps(&applicant.acct).len(), 1);
    assert!(w.state.application_wraps(&owner.acct).is_empty());
    // Taking the answer back (turning the applicant down) takes the copies too.
    w.ok(&owner, EventBody::JoinReject { target: applicant.acct });
    assert!(w.state.application_wraps(&applicant.acct).is_empty());
    // Plain answers (from before they were sealed) still work and carry none.
    w.ok(&applicant, request(vec![]));
    assert!(w.state.application_wraps(&applicant.acct).is_empty());
}

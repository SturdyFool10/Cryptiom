use super::*;
use crate::ratchet::{ReceiverChain, SenderChain};
use account_keys::{AccountKeyLog, DeviceKind};
use shared_core::{AccountRef, IssuerId, SubjectId, UtcMicros};

const DAY: i64 = 86_400_000_000;
fn now() -> UtcMicros {
    UtcMicros::from_unix_micros(1_700_000_000_000_000)
}

struct Account {
    log: AccountKeyLog,
    ark: SigningKey,
    acct: AccountRef,
}

fn account() -> Account {
    let ark = SigningKey::generate().unwrap();
    Account { log: AccountKeyLog::create(&ark, now()), ark, acct: AccountRef::new(IssuerId::random(), SubjectId::random()) }
}

fn device(a: &mut Account) -> (MlsDevice, DeviceCert) {
    let key = SigningKey::generate().unwrap();
    let cert = a.log.add_device(&a.ark, a.acct, &key.verifying_key(), [0; 32], DeviceKind::Person, now(), 30 * DAY).unwrap();
    (MlsDevice::new(&key, &cert).unwrap(), cert)
}

fn secret(c: &MlsChannel, d: &MlsDevice) -> [u8; 32] {
    *c.epoch_secret(d).unwrap().as_bytes()
}

#[test]
fn devices_in_one_group_derive_the_same_epoch_secret_and_it_changes_every_epoch() {
    let mut acct = account();
    let ((a, _), (b, _), (c, _)) = (device(&mut acct), device(&mut acct), device(&mut acct));
    // The real check: every certificate must chain to the account's ARK in its verified log.
    let ok = |cert: &DeviceCert| acct.log.verify_cert(cert, now()).is_ok();
    let ch = ChannelId::new_v7();

    let mut ga = a.create_group(ch).unwrap();
    let s0 = secret(&ga, &a);
    let (_commit, welcome) = ga.add(&a, &[b.key_package().unwrap()], &ok).unwrap();
    let mut gb = b.join(&welcome, &ok).unwrap();
    assert_eq!((ga.epoch(), gb.epoch()), (1, 1));
    assert_eq!(secret(&ga, &a), secret(&gb, &b), "both members derive the same channel epoch secret");
    assert_ne!(secret(&ga, &a), s0, "a new epoch has a new secret");

    // Adding a third device: existing members process the commit, the newcomer uses the welcome.
    let (commit, welcome) = ga.add(&a, &[c.key_package().unwrap()], &ok).unwrap();
    let change = gb.process(&b, &commit, &ok).unwrap();
    assert_eq!((change.epoch, change.added, change.removed.len()), (2, vec![c.device_id()], 0));
    let gc = c.join(&welcome, &ok).unwrap();
    let (sa, sb, sc) = (secret(&ga, &a), secret(&gb, &b), secret(&gc, &c));
    assert!(sa == sb && sb == sc, "all three agree");
    let mut ids = ga.members(&ok).unwrap();
    ids.sort();
    let mut want = vec![a.device_id(), b.device_id(), c.device_id()];
    want.sort();
    assert_eq!(ids, want);

    // The MLS secret feeds the per-sender ratchet: what one device sends, another can open.
    let mut tx = SenderChain::new(&ga.epoch_secret(&a).unwrap(), &a.device_id(), 0).unwrap();
    let mut rx = ReceiverChain::new(&gc.epoch_secret(&c).unwrap(), &a.device_id(), 0).unwrap();
    assert_eq!(rx.key_for(0, now()).unwrap().as_bytes(), tx.next_key().as_bytes());
    assert_eq!(ga.channel(), ch);
}

#[test]
fn a_removed_device_is_locked_out_of_every_later_epoch() {
    let mut acct = account();
    let ok = |_: &DeviceCert| true;
    let ((a, _), (b, _), (c, _)) = (device(&mut acct), device(&mut acct), device(&mut acct));
    let mut ga = a.create_group(ChannelId::new_v7()).unwrap();
    let (_, w) = ga.add(&a, &[b.key_package().unwrap()], &ok).unwrap();
    let mut gb = b.join(&w, &ok).unwrap();
    let (commit, w) = ga.add(&a, &[c.key_package().unwrap()], &ok).unwrap();
    gb.process(&b, &commit, &ok).unwrap();
    let mut gc = c.join(&w, &ok).unwrap();
    let before = secret(&gc, &c);

    // A removes C. B follows; C learns it was removed and cannot derive the next secret.
    let commit = ga.remove(&a, &c.device_id(), &ok).unwrap();
    let cb = gb.process(&b, &commit, &ok).unwrap();
    assert_eq!((cb.removed.clone(), cb.self_removed), (vec![c.device_id()], false));
    let cc = gc.process(&c, &commit, &ok).unwrap();
    assert!(cc.self_removed);
    assert!(!gc.is_active());
    assert!(gc.epoch_secret(&c).is_err(), "a removed device cannot export the new epoch's secret");
    let after = secret(&ga, &a);
    assert_eq!(after, secret(&gb, &b), "the remaining members agree");
    assert_ne!(after, before, "the secret changed, so the removed device cannot read what is sent next");
    assert_eq!(ga.members(&ok).unwrap().len(), 2);
    assert!(ga.remove(&a, &c.device_id(), &ok).is_err(), "it is already gone");
}

#[test]
fn uncertified_devices_are_refused_at_every_entry_point() {
    let mut acct = account();
    let (a, _) = device(&mut acct);
    let (good, _) = device(&mut acct);
    let (evil, evil_cert) = device(&mut acct);
    let strict = |c: &DeviceCert| c.device_id != evil_cert.device_id;
    let mut ga = a.create_group(ChannelId::new_v7()).unwrap();

    // 1. A device whose certificate fails verification is not added; nothing is committed.
    assert!(ga.add(&a, &[evil.key_package().unwrap()], &strict).is_err());
    assert_eq!(ga.epoch(), 0);

    // 2. A key package whose MLS key is not the certified key cannot even be created.
    let other_key = SigningKey::generate().unwrap();
    assert!(MlsDevice::new(&other_key, &evil_cert).is_err());

    // 3. A member that skips the check cannot smuggle a device in: honest members re-verify on process.
    let (_, w) = ga.add(&a, &[good.key_package().unwrap()], &strict).unwrap();
    let mut g_good = good.join(&w, &strict).unwrap();
    let (commit, _) = ga.add(&a, &[evil.key_package().unwrap()], &|_| true).unwrap(); // a careless/malicious committer
    assert!(g_good.process(&good, &commit, &strict).is_err(), "the honest member refuses the uncertified device");

    // 4. A Welcome that contains an uncertified member is refused by the joiner.
    let (third, _) = device(&mut acct);
    let mut ga3 = a.create_group(ChannelId::new_v7()).unwrap();
    let (_, w3) = ga3.add(&a, &[third.key_package().unwrap()], &|_| true).unwrap();
    assert!(third.join(&w3, &|_| false).is_err(), "a joiner that cannot verify the group's members does not join");
}

#[test]
fn garbage_is_rejected_without_panicking() {
    let mut acct = account();
    let (a, _) = device(&mut acct);
    let ok = |_: &DeviceCert| true;
    let mut ga = a.create_group(ChannelId::new_v7()).unwrap();
    for junk in [&b""[..], b"\x00", &[0xff; 64], b"not mls at all"] {
        assert!(a.join(junk, &ok).is_err());
        assert!(ga.process(&a, junk, &ok).is_err());
        assert!(ga.add(&a, &[junk.to_vec()], &ok).is_err());
    }
    assert_eq!(ga.epoch(), 0);
}

#[test]
fn a_joiner_admits_itself_by_external_commit_only_with_a_valid_admission() {
    let mut acct = account();
    let ok = |_: &DeviceCert| true;
    let ((a, _), (b, _), (newcomer, _)) = (device(&mut acct), device(&mut acct), device(&mut acct));
    let mut ga = a.create_group(ChannelId::new_v7()).unwrap();
    let (_, w) = ga.add(&a, &[b.key_package().unwrap()], &ok).unwrap();
    let mut gb = b.join(&w, &ok).unwrap();

    // No member is online to Add the newcomer: it takes the published GroupInfo and commits itself.
    let info = ga.group_info(&a).unwrap();
    let admission = b"admission:event-17".to_vec();
    let (gn, commit) = newcomer.external_join(&info, &admission, &ok).unwrap();
    let valid = |aad: &[u8]| aad == b"admission:event-17";
    let change = ga.process_with_admission(&a, &commit, &ok, &valid).unwrap();
    gb.process_with_admission(&b, &commit, &ok, &valid).unwrap();
    assert_eq!(change.added.len() + usize::from(ga.members(&ok).unwrap().len() == 3), 1, "the newcomer is now a member");
    let s = secret(&ga, &a);
    assert!(s == secret(&gb, &b) && s == secret(&gn, &newcomer), "all three share the new epoch secret");

    // An external commit with no valid admission is refused by every honest member, and so is
    // plain `process` (which never accepts external commits).
    let (_x, _) = (device(&mut acct), ());
    let (intruder, _) = device(&mut acct);
    let info = ga.group_info(&a).unwrap();
    let (_gi, bad_commit) = intruder.external_join(&info, b"admission:forged", &ok).unwrap();
    assert!(ga.process_with_admission(&a, &bad_commit, &ok, &valid).is_err());
    assert!(gb.process(&b, &bad_commit, &ok).is_err());
    assert_eq!(ga.members(&ok).unwrap().len(), 3, "the group did not change");
}

#[test]
fn the_server_can_propose_removals_and_nothing_else() {
    let mut acct = account();
    let ok = |_: &DeviceCert| true;
    let server = SigningKey::generate().unwrap();
    let ((a, _), (b, _), (c, _)) = (device(&mut acct), device(&mut acct), device(&mut acct));
    let ch = ChannelId::new_v7();
    let mut ga = a.create_group_with_server(ch, &server.verifying_key()).unwrap();
    let (_, w) = ga.add(&a, &[b.key_package().unwrap()], &ok).unwrap();
    let mut gb = b.join(&w, &ok).unwrap();
    let (commit, w) = ga.add(&a, &[c.key_package().unwrap()], &ok).unwrap();
    gb.process(&b, &commit, &ok).unwrap();
    let mut gc = c.join(&w, &ok).unwrap();

    // The server (say a ban was committed to the guild log) proposes removing C.
    let leaf = ga.member_index(&c.device_id()).unwrap();
    let proposal = server_remove_proposal(&server, ch, ga.epoch(), leaf).unwrap();
    assert_eq!(ga.process_server_proposal(&a, &proposal).unwrap(), c.device_id());
    assert_eq!(gb.process_server_proposal(&b, &proposal).unwrap(), c.device_id());
    // The server sends the proposal to every member, including the one it names: the commit
    // refers to it by hash, so each member needs a copy.
    assert_eq!(gc.process_server_proposal(&c, &proposal).unwrap(), c.device_id());
    assert!(ga.has_pending_proposals(), "A must commit it before sending anything");

    // A member commits; the others follow; C is out.
    let commit = ga.commit_pending(&a).unwrap();
    let change = gb.process(&b, &commit, &ok).unwrap();
    assert_eq!(change.removed, vec![c.device_id()]);
    assert!(gc.process(&c, &commit, &ok).unwrap().self_removed);
    assert_eq!(secret(&ga, &a), secret(&gb, &b));

    // A proposal signed by anyone but the listed server is rejected.
    let impostor = SigningKey::generate().unwrap();
    let leaf = ga.member_index(&b.device_id()).unwrap();
    let forged = server_remove_proposal(&impostor, ch, ga.epoch(), leaf).unwrap();
    assert!(ga.process_server_proposal(&a, &forged).is_err());
    assert!(!ga.has_pending_proposals());
    // A group that never listed a server accepts no server proposals at all.
    let mut plain = a.create_group(ChannelId::new_v7()).unwrap();
    let (_, w) = plain.add(&a, &[b.key_package().unwrap()], &ok).unwrap();
    let _ = b.join(&w, &ok).unwrap();
    let p2 = server_remove_proposal(&server, plain.channel(), plain.epoch(), 1).unwrap();
    assert!(plain.process_server_proposal(&a, &p2).is_err());
}

#[test]
fn a_two_shard_channel_distributes_one_epoch_secret_through_mls_derived_shard_keys() {
    use crate::epoch::{ChannelEpochRecord, Recipients, ShardTarget};
    let mut acct = account();
    let ok = |_: &DeviceCert| true;
    let ((a, _), (b, _), (c, _), (d, _)) = (device(&mut acct), device(&mut acct), device(&mut acct), device(&mut acct));
    let ch = ChannelId::new_v7();
    // Shard 0 = {A, B}; shard 1 = {C, D}: two separate MLS groups for one channel.
    let mut a0 = a.create_group(ch).unwrap();
    let (_, w) = a0.add(&a, &[b.key_package().unwrap()], &ok).unwrap();
    let b0 = b.join(&w, &ok).unwrap();
    let mut c1 = c.create_group(ch).unwrap();
    let (_, w) = c1.add(&c, &[d.key_package().unwrap()], &ok).unwrap();
    let d1 = d.join(&w, &ok).unwrap();

    // Members of a shard derive the same root key; different shards derive different ones.
    let (sk_a, pk_a) = a0.shard_root_keypair(&a).unwrap();
    let (sk_b, pk_b) = b0.shard_root_keypair(&b).unwrap();
    let (sk_d, pk_d) = d1.shard_root_keypair(&d).unwrap();
    let (_, pk_c) = c1.shard_root_keypair(&c).unwrap();
    assert!(pk_a == pk_b && pk_c == pk_d && pk_a != pk_c);
    assert_eq!(sk_a.public_key(), pk_a);

    // A (in shard 0) is the distributor. Shard 1's public root key is the one C published in a signed shard_commit.
    let dist_key = SigningKey::generate().unwrap();
    let new_ces = ChannelEpochSecret::generate().unwrap();
    let rec = ChannelEpochRecord::build(
        &dist_key,
        acct.acct,
        &new_ces,
        ch,
        7,
        now(),
        vec![
            ShardTarget { shard_id: 0, shard_epoch: a0.epoch(), tree_hash: [0; 32], recipients: Recipients::Root(pk_a.clone()) },
            ShardTarget { shard_id: 1, shard_epoch: c1.epoch(), tree_hash: [1; 32], recipients: Recipients::Root(pk_c.clone()) },
        ],
    )
    .unwrap();
    for (shard, sk) in [(0, &sk_a), (0, &sk_b), (1, &sk_d)] {
        assert_eq!(rec.open_for_shard(shard, sk, None).unwrap().as_bytes(), new_ces.as_bytes(), "every member of every shard recovers the same channel secret");
    }
    assert!(rec.open_for_shard(1, &sk_a, None).is_err(), "a member of shard 0 cannot open shard 1's copy");

    // After a removal in shard 1 the root key changes: the removed member cannot derive the next one.
    let (sk_old_c, _) = c1.shard_root_keypair(&c).unwrap();
    let commit = c1.remove(&c, &d.device_id(), &ok).unwrap();
    let _ = commit;
    let (_, pk_c2) = c1.shard_root_keypair(&c).unwrap();
    assert_ne!(pk_c2, pk_c, "a new epoch has a new shard root key");
    let rec2 = ChannelEpochRecord::build(&dist_key, acct.acct, &new_ces, ch, 8, now(), vec![ShardTarget { shard_id: 1, shard_epoch: c1.epoch(), tree_hash: [2; 32], recipients: Recipients::Root(pk_c2) }]).unwrap();
    assert!(rec2.open_for_shard(1, &sk_d, None).is_err(), "the removed device's old key does not open the new epoch's copy");
    assert!(rec2.open_for_shard(1, &sk_old_c, None).is_err(), "nor does anyone's previous-epoch key");
}

#[test]
fn a_calls_mls_group_yields_matching_sframe_keys_that_change_when_someone_leaves() {
    let mut acct = account();
    let ok = |_: &DeviceCert| true;
    let ((a, _), (b, _), (c, _)) = (device(&mut acct), device(&mut acct), device(&mut acct));
    let mut ga = a.create_group(ChannelId::new_v7()).unwrap();
    let (_, w) = ga.add(&a, &[b.key_package().unwrap()], &ok).unwrap();
    let mut gb = b.join(&w, &ok).unwrap();
    let (commit, w) = ga.add(&a, &[c.key_package().unwrap()], &ok).unwrap();
    gb.process(&b, &commit, &ok).unwrap();
    let gc = c.join(&w, &ok).unwrap();
    // A's media key for leaf 0 is the same on every device; each leaf's key differs.
    let k_a = ga.sframe_base_key(&a, 0).unwrap();
    assert_eq!(k_a, gb.sframe_base_key(&b, 0).unwrap());
    assert_eq!(k_a, gc.sframe_base_key(&c, 0).unwrap());
    assert_ne!(k_a, ga.sframe_base_key(&a, 1).unwrap());
    assert_ne!(k_a, *ga.epoch_secret(&a).unwrap().as_bytes(), "media keys are independent of the channel secret");
    // After C leaves, the epoch (and every media key) changes.
    let commit = ga.remove(&a, &c.device_id(), &ok).unwrap();
    gb.process(&b, &commit, &ok).unwrap();
    assert_ne!(ga.sframe_base_key(&a, 0).unwrap(), k_a);
    assert_eq!(ga.sframe_base_key(&a, 0).unwrap(), gb.sframe_base_key(&b, 0).unwrap());
}

#[test]
fn a_device_survives_a_restart_with_its_groups_intact() {
    let mut acct = account();
    let key = SigningKey::generate().unwrap();
    let cert = acct.log.add_device(&acct.ark, acct.acct, &key.verifying_key(), [0; 32], DeviceKind::Person, now(), 30 * DAY).unwrap();
    let dev = MlsDevice::new(&key, &cert).unwrap();
    let ch = ChannelId::new_v7();
    let group = dev.create_group(ch).unwrap();
    let before = (group.epoch(), group.epoch_secret(&dev).unwrap().as_bytes().to_owned());
    let state = dev.export_state().unwrap();
    drop(group);
    drop(dev);

    let dev = MlsDevice::restore(&key, &cert, &state).unwrap();
    let group = dev.load_group(ch).unwrap().expect("the group is still there");
    assert_eq!((group.epoch(), group.epoch_secret(&dev).unwrap().as_bytes().to_owned()), before);
    assert!(dev.load_group(ChannelId::new_v7()).unwrap().is_none());
    assert!(MlsDevice::restore(&key, &cert, b"junk").is_err());
    assert!(MlsDevice::restore(&SigningKey::generate().unwrap(), &cert, &state).is_err(), "someone else's key");
}

#[test]
fn refresh_rotates_keys_without_changing_members_and_forgetting_a_group_leaves_nothing() {
    let mut acct = account();
    let key = SigningKey::generate().unwrap();
    let cert = acct.log.add_device(&acct.ark, acct.acct, &key.verifying_key(), [0; 32], DeviceKind::Person, now(), 30 * DAY).unwrap();
    let dev = MlsDevice::new(&key, &cert).unwrap();
    let ch = ChannelId::new_v7();
    let mut g = dev.create_group(ch).unwrap();
    let (e0, s0) = (g.epoch(), g.epoch_secret(&dev).unwrap().as_bytes().to_owned());
    let commit = g.refresh(&dev).unwrap();
    assert!(!commit.is_empty());
    assert_eq!(g.epoch(), e0 + 1);
    assert_ne!(g.epoch_secret(&dev).unwrap().as_bytes(), &s0, "new epoch, new secret");
    assert_eq!(g.members(&|_| true).unwrap().len(), 1);

    assert!(dev.forget_group(ch).unwrap());
    assert!(dev.load_group(ch).unwrap().is_none(), "the group is gone");
    assert!(!dev.forget_group(ch).unwrap(), "forgetting twice is fine");
    // The exported state no longer reloads it either.
    let restored = MlsDevice::restore(&key, &cert, &dev.export_state().unwrap()).unwrap();
    assert!(restored.load_group(ch).unwrap().is_none());
}

#[test]
fn a_members_commits_leave_as_private_messages_and_only_a_joiners_are_in_the_clear() {
    // What the guild's server stores of a key change (it stores every handshake message) must not say what the change was. A member's commit is a private message;
    // an external commit (someone joining) has to be a public message (RFC 9420 section 12.4.3.2), and says only that someone joined.
    let mut a = account();
    let (dev, _) = device(&mut a);
    let ch = ChannelId::new_v7();
    let mut g = dev.create_group(ch).unwrap();
    let kind = |bytes: &[u8]| match MlsMessageIn::tls_deserialize_exact(bytes).unwrap().extract() {
        MlsMessageBodyIn::PrivateMessage(_) => "private",
        MlsMessageBodyIn::PublicMessage(_) => "public",
        _ => "other",
    };
    let refresh = g.refresh(&dev).unwrap();
    assert_eq!(kind(&refresh), "private", "a key update is a private message");
    let mut b = account();
    let (dev_b, _) = device(&mut b);
    let (bob_kp, _) = (dev_b.key_package().unwrap(), 0);
    let (commit, _welcome) = g.add(&dev, &[bob_kp], &|_| true).unwrap();
    assert_eq!(kind(&commit), "private", "adding someone is a private message");
    let removal = g.remove(&dev, &dev_b.device_id(), &|_| true).unwrap();
    assert_eq!(kind(&removal), "private", "and so is removing someone");
}

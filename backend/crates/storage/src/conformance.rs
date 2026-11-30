//! The shared adapter conformance suite (RFC 0001 section 19.2).
//!
//! Each adapter's tests call these with a fresh store. They exercise the guarantees through the
//! public traits only, so a new adapter is correct exactly when it passes.

// Test-support code: a failed check here is reported by panicking, which is how a test fails. It is only ever called
// from tests, never from a running server or app.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable, clippy::indexing_slicing, clippy::string_slice)]

use cryptiom_account_vault::VaultEntry;
use cryptiom_auth_recovery::RecoveryKit;
use cryptiom_core::{AccountRef, ChannelId, GuildId, GuildScope, Head, IssuerId, MessageId, SubjectId, UtcMicros};
use cryptiom_crypto_suite::SuiteId;
use cryptiom_crypto_suite::sign::SigningKey;
use cryptiom_guild_state::{Channel, ChannelKind, EventBody, GuildEvent, HistoryPolicy, Permissions};
use cryptiom_messaging::{Header, Receipt, SecurityMode, VisibleKind, verify_chain};
use cryptiom_wire::Value;

use crate::*;

fn t(s: i64) -> UtcMicros {
    UtcMicros::from_unix_micros(s * 1_000_000)
}

fn expect_conflict<T: std::fmt::Debug>(r: Result<T>) {
    assert!(matches!(r, Err(StoreError::Conflict(_))), "expected Conflict, got {r:?}");
}

struct Owner {
    acct: AccountRef,
    key: SigningKey,
}

fn owner() -> Owner {
    Owner { acct: AccountRef::new(IssuerId::random(), SubjectId::random()), key: SigningKey::generate().unwrap() }
}

fn genesis(o: &Owner) -> GuildEvent {
    GuildEvent::new(
        &o.key,
        o.acct,
        None,
        t(0),
        EventBody::GuildCreate { guild_id: GuildId::new_v7(), meta: vec![], min_suite: SuiteId::V1, everyone_permissions: Permissions::DEFAULT_EVERYONE.bits() },
    )
}

fn sign_only_header(g: GuildId, c: ChannelId, o: &Owner, seq: u64, kind: VisibleKind, target: Option<[u8; 16]>) -> Header {
    let mut h = Header::new(
        SecurityMode::SignOnly,
        g,
        c,
        MessageId::new_v7(),
        o.acct,
        o.key.verifying_key().device_id(),
        seq,
        t(10),
        Head::new(0, [0; 32]),
        Head::new(0, [0; 32]),
        Head::new(0, [0; 32]),
    );
    h.kind = Some(kind);
    h.target_id = target;
    h
}

/// Guild log: genesis, compare-and-swap appends, ordered reads, isolation between guilds.
pub fn guild_log_conformance(store: &dyn GuildStore) {
    let o = owner();
    let g1 = genesis(&o);
    let scope = store.create_guild(&g1).unwrap();
    assert_eq!(store.guild_head(&scope).unwrap(), Some(g1.head()));
    expect_conflict(store.create_guild(&g1));

    let ev1 = GuildEvent::new(&o.key, o.acct, Some(g1.head()), t(1), EventBody::SettingsUpdate { meta: b"a".to_vec() });
    store.append_guild_event(&scope, &ev1).unwrap();
    // A stale event (built on the old head) and a replay both lose the compare-and-swap.
    let stale = GuildEvent::new(&o.key, o.acct, Some(g1.head()), t(2), EventBody::SettingsUpdate { meta: b"b".to_vec() });
    expect_conflict(store.append_guild_event(&scope, &stale));
    expect_conflict(store.append_guild_event(&scope, &ev1));
    let ev2 = GuildEvent::new(&o.key, o.acct, Some(ev1.head()), t(3), EventBody::SettingsUpdate { meta: vec![] });
    store.append_guild_event(&scope, &ev2).unwrap();
    assert_eq!(store.guild_head(&scope).unwrap(), Some(ev2.head()));

    let log = store.guild_log(&scope, None, 100).unwrap();
    assert_eq!(log, vec![g1.clone(), ev1.clone(), ev2.clone()], "events come back byte-identical and in order");
    assert_eq!(store.guild_log(&scope, Some(0), 100).unwrap(), vec![ev1, ev2]);
    assert_eq!(store.guild_log(&scope, None, 2).unwrap().len(), 2);

    // Another guild is a separate tenant: its head and log are untouched.
    let o2 = owner();
    let other = store.create_guild(&genesis(&o2)).unwrap();
    assert_eq!(store.guild_log(&other, None, 100).unwrap().len(), 1);
    assert_eq!(store.guild_head(&scope).unwrap().unwrap().seq, 2);
    assert!(store.guilds().unwrap().len() >= 2);
    let missing = GuildScope::new(GuildId::new_v7());
    assert_eq!(store.guild_head(&missing).unwrap(), None);
}

/// Messages: gapless sequence, idempotency, chained receipts, tombstones, outbox.
pub fn message_conformance<S: GuildStore + MessageStore + Outbox>(store: &S) {
    let o = owner();
    let server = SigningKey::generate().unwrap();
    let g = genesis(&o);
    let scope = store.create_guild(&g).unwrap();
    let guild = scope.guild_id();
    let ch = ChannelId::new_v7();
    let ch_event = GuildEvent::new(
        &o.key,
        o.acct,
        Some(g.head()),
        t(1),
        EventBody::ChannelUpsert { channel: Channel { id: ch, meta: vec![], kind: ChannelKind::Text, overwrites: vec![], history: HistoryPolicy::Shareable, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None } },
    );
    store.append_guild_event(&scope, &ch_event).unwrap();

    let envs: Vec<(Header, Vec<u8>)> = (1..=4)
        .map(|i| {
            let h = sign_only_header(guild, ch, &o, i, VisibleKind::SignOnlyMessage, None);
            let bytes = format!("envelope-{i}").into_bytes();
            (h, bytes)
        })
        .collect();

    let accept = |h: &Header, bytes: &[u8]| {
        let sign = |d: &ReceiptDraft| Receipt::issue(&server, d.message_id, d.channel_id, d.channel_seq, bytes, t(11), t(11), 1, &d.prev_chain_hash);
        store.accept(&scope, &NewMessage { header: h, envelope: bytes, received_at: t(11), accepted_at: t(11), guild_seq: 1 }, &sign)
    };

    let mut receipts = vec![];
    for (h, bytes) in &envs {
        let out = accept(h, bytes).unwrap();
        assert!(!out.duplicate);
        receipts.push(out.receipt);
    }
    // Gapless, 1-based, and the chain verifies from zeros.
    assert_eq!(receipts.iter().map(|r| r.channel_seq).collect::<Vec<_>>(), [1, 2, 3, 4]);
    assert!(verify_chain(&[0; 32], 1, &receipts, &server.verifying_key()).is_ok());
    assert_eq!(store.channel_head(&scope, &ch).unwrap(), Head::new(4, receipts[3].chain_hash));

    // Idempotency: identical retry returns the original receipt and consumes no position.
    let dup = accept(&envs[1].0, &envs[1].1).unwrap();
    assert!(dup.duplicate);
    assert_eq!(dup.receipt, receipts[1]);
    assert_eq!(store.channel_head(&scope, &ch).unwrap().seq, 4);
    // Same message_id, different bytes.
    assert!(matches!(accept(&envs[1].0, b"different"), Err(StoreError::DuplicateIdConflict)));
    assert_eq!(store.channel_head(&scope, &ch).unwrap().seq, 4);

    // Reads.
    let all = store.messages(&scope, &ch, 0, 100).unwrap();
    assert_eq!(all.len(), 4);
    assert_eq!(all[2].envelope.as_deref(), Some(&b"envelope-3"[..]));
    assert_eq!(all[2].receipt, receipts[2]);
    assert_eq!(store.messages(&scope, &ch, 2, 100).unwrap().len(), 2);
    assert_eq!(store.messages(&scope, &ch, 0, 3).unwrap().len(), 3);
    let id2 = *envs[1].0.message_id.as_bytes();
    assert_eq!(store.lookup_envelope_hash(&scope, &envs[1].0.message_id).unwrap(), Some(receipts[1].envelope_hash));
    assert_eq!(store.lookup_author(&scope, &id2).unwrap(), Some(o.acct));

    // Tombstone: the ciphertext goes, the hash and receipt stay, so the chain still verifies.
    assert!(store.tombstone(&scope, &id2).unwrap());
    assert!(!store.tombstone(&scope, &[9; 16]).unwrap());
    let after = store.messages(&scope, &ch, 0, 100).unwrap();
    assert_eq!(after[1].envelope, None);
    assert_eq!(after[1].envelope_hash, receipts[1].envelope_hash);
    let rs: Vec<Receipt> = after.iter().map(|m| m.receipt.clone()).collect();
    assert!(verify_chain(&[0; 32], 1, &rs, &server.verifying_key()).is_ok());
    assert!(store.set_pinned(&scope, &id2, true).unwrap());
    assert!(store.messages(&scope, &ch, 0, 100).unwrap()[1].pinned);

    // Another guild's same-looking channel is isolated.
    let o2 = owner();
    let other = store.create_guild(&genesis(&o2)).unwrap();
    assert_eq!(store.channel_head(&other, &ch).unwrap(), Head::new(0, [0; 32]));
    assert!(store.messages(&other, &ch, 0, 10).unwrap().is_empty());
    assert_eq!(store.lookup_envelope_hash(&other, &envs[0].0.message_id).unwrap(), None);

    outbox_conformance(store, 4);
}

/// Outbox: one row per accepted message (not per duplicate), leases, backoff, dead-lettering.
fn outbox_conformance(store: &dyn Outbox, expected_rows: usize) {
    let now = 1_000_000_000_000i64;
    let first = store.claim(100, now, 30).unwrap();
    assert_eq!(first.len(), expected_rows, "one outbox row per accepted message");
    assert_eq!(first.iter().map(|i| i.channel_seq).collect::<Vec<_>>(), (1..=expected_rows as u64).collect::<Vec<_>>());
    assert!(first.iter().all(|i| i.attempts == 0));
    assert!(store.claim(100, now, 30).unwrap().is_empty(), "leased items are not handed out twice");

    store.complete(first[0].id).unwrap();
    // A failure schedules a retry at now + 2^attempts seconds.
    assert!(!store.fail(first[1].id, now).unwrap());
    assert!(store.claim(100, now + 1_000_000, 30).unwrap().is_empty(), "backing off, others still leased, first is done");
    let retry = store.claim(100, now + 3_000_000, 30).unwrap();
    assert_eq!(retry.iter().map(|i| i.id).collect::<Vec<_>>(), [first[1].id], "the failed item returns after its backoff");
    assert_eq!(retry[0].attempts, 1);
    let lapsed = store.claim(100, now + 31_000_000, 30).unwrap();
    let ids: Vec<_> = lapsed.iter().map(|i| i.id).collect();
    assert!(ids.contains(&first[2].id) && ids.contains(&first[3].id), "unfinished items return once their lease lapses");
    assert!(!ids.contains(&first[0].id), "completed items never return");

    // Ten failures dead-letter an item.
    let mut dead = false;
    for i in 0..MAX_DELIVERY_ATTEMPTS {
        dead = store.fail(first[3].id, now + (i as i64 + 1) * 10_000_000_000).unwrap();
    }
    assert!(dead, "dead-lettered after {MAX_DELIVERY_ATTEMPTS} attempts");
    let dl = store.dead_letters().unwrap();
    assert_eq!(dl.len(), 1);
    assert_eq!(dl[0].id, first[3].id);
    assert!(store.claim(100, now + 1_000_000_000_000, 30).unwrap().iter().all(|i| i.id != first[3].id));
}

fn acct() -> AccountRef {
    AccountRef::new(IssuerId::from_bytes([7; 16]), SubjectId::random())
}

/// Identity store: realms, accounts, handles, log CAS, credentials, vault, recovery, realm invites.
pub fn identity_conformance(store: &dyn IdentityStore) {
    let issuer = IssuerId::from_bytes([7; 16]);
    store.create_realm(&RealmRecord { issuer, public_key: [3; 32] }).unwrap();
    assert_eq!(store.realm(&issuer).unwrap().unwrap().public_key, [3; 32]);
    expect_conflict(store.create_realm(&RealmRecord { issuer, public_key: [4; 32] }));

    let a = acct();
    let rec = AccountRecord { subject: a.subject, handle: "alice".into(), status: AccountStatus::Active, created_at: t(1) };
    store.create_account(&issuer, &rec, b"genesis-0", b"binding").unwrap();
    assert_eq!(store.account(&issuer, &a.subject).unwrap(), Some(rec.clone()));
    assert_eq!(store.account_by_handle(&issuer, "alice").unwrap(), Some(rec.clone()));
    assert_eq!(store.account_binding(&a).unwrap(), Some(b"binding".to_vec()));
    let dup = AccountRecord { subject: SubjectId::random(), handle: "alice".into(), ..rec.clone() };
    expect_conflict(store.create_account(&issuer, &dup, b"g", b"b"));
    assert_eq!(store.account_by_handle(&issuer, "nobody").unwrap(), None);

    store.set_status(&a, AccountStatus::Suspended).unwrap();
    assert_eq!(store.account(&issuer, &a.subject).unwrap().unwrap().status, AccountStatus::Suspended);
    assert!(store.pending_accounts(&issuer).unwrap().is_empty());
    store.set_status(&a, AccountStatus::Pending).unwrap();
    assert_eq!(store.pending_accounts(&issuer).unwrap().iter().map(|r| r.handle.as_str()).collect::<Vec<_>>(), ["alice"]);
    store.set_status(&a, AccountStatus::Suspended).unwrap();

    // The account log is compare-and-swap on its length: no lost updates.
    assert_eq!(store.account_log(&a).unwrap(), vec![b"genesis-0".to_vec()]);
    store.append_account_log(&a, b"event-1", 1).unwrap();
    expect_conflict(store.append_account_log(&a, b"event-1b", 1));
    expect_conflict(store.append_account_log(&a, b"event-3", 3));
    store.append_account_log(&a, b"event-2", 2).unwrap();
    assert_eq!(store.account_log(&a).unwrap().len(), 3);

    let cred = Credential { id: vec![1, 2, 3], kind: CredentialKind::Native, data: vec![9; 32], user_verification: true, created_at: t(2) };
    store.add_credential(&a, &cred).unwrap();
    assert_eq!(store.credentials(&a).unwrap(), vec![cred]);

    // Vault: versioned, quota-bound, per account.
    let dev = SigningKey::generate().unwrap();
    let e1 = VaultEntry::seal(&[1; 32], &dev, [5; 16], 1, &Value::Uint(1)).unwrap();
    store.vault_put(&a, &e1, None, 10_000).unwrap();
    expect_conflict(store.vault_put(&a, &e1, None, 10_000));
    let e2 = VaultEntry::seal(&[1; 32], &dev, [5; 16], 2, &Value::Uint(2)).unwrap();
    store.vault_put(&a, &e2, Some(1), 10_000).unwrap();
    let e3 = VaultEntry::seal(&[1; 32], &dev, [6; 16], 1, &Value::Uint(3)).unwrap();
    assert!(store.vault_put(&a, &e3, None, 10).is_err(), "over quota");
    assert_eq!(store.vault_entries(&a).unwrap(), vec![e2]);
    assert!(store.vault_entries(&acct()).unwrap().is_empty());

    // Recovery kit: replace-all, single-use codes.
    let kit = RecoveryKit::generate().unwrap();
    let verifiers = kit.verifiers().unwrap();
    store.put_recovery_kit(&a, b"sealed-asb", &verifiers).unwrap();
    assert_eq!(store.sealed_asb(&a).unwrap(), Some(b"sealed-asb".to_vec()));
    let (found, used) = store.find_recovery_code(&a, &verifiers[3].lookup).unwrap().unwrap();
    assert_eq!((found, used), (verifiers[3].clone(), false));
    assert!(store.use_recovery_code(&a, &verifiers[3].lookup).unwrap());
    assert!(!store.use_recovery_code(&a, &verifiers[3].lookup).unwrap(), "single use");
    assert!(store.find_recovery_code(&a, &verifiers[3].lookup).unwrap().unwrap().1);
    assert!(store.find_recovery_code(&a, &[0; 16]).unwrap().is_none());
    // A new kit invalidates every old code.
    let kit2 = RecoveryKit::generate().unwrap();
    store.put_recovery_kit(&a, b"sealed-2", &kit2.verifiers().unwrap()).unwrap();
    assert!(store.find_recovery_code(&a, &verifiers[3].lookup).unwrap().is_none());

    // Credential data is compare-and-swap (a passkey's signature counter).
    let cred_id = store.credentials(&a).unwrap()[0].id.clone();
    let old = store.credentials(&a).unwrap()[0].data.clone();
    assert!(store.replace_credential_data(&a, &cred_id, &old, b"new").unwrap());
    assert!(!store.replace_credential_data(&a, &cred_id, &old, b"newer").unwrap(), "the data moved; a stale writer loses");
    assert!(!store.replace_credential_data(&a, b"no-such-credential", b"new", b"x").unwrap());

    // Realm invites: stored hashed, limited uses, expiry.
    let h = [8u8; 32];
    store.create_realm_invite(&issuer, &h, t(100), 2).unwrap();
    assert!(store.consume_realm_invite(&issuer, &h, t(50)).unwrap());
    assert!(store.consume_realm_invite(&issuer, &h, t(50)).unwrap());
    assert!(!store.consume_realm_invite(&issuer, &h, t(50)).unwrap(), "exhausted");
    store.create_realm_invite(&issuer, &[9; 32], t(100), 1).unwrap();
    assert!(!store.consume_realm_invite(&issuer, &[9; 32], t(100)).unwrap(), "expired");
    assert!(!store.consume_realm_invite(&issuer, &[1; 32], t(0)).unwrap(), "unknown");
}

/// Direct-message storage: per-account sequence, idempotency, limits, requests, relations, outbound queue.
pub fn dm_conformance(store: &dyn IdentityStore) {
    use crate::{DmLimits, DmPolicy, DmRelation, DmStored, NewDm};
    let (me, bob, eve) = (acct(), acct(), acct());
    let limits = DmLimits { max_items: 5, max_requests_per_sender: 2, max_request_senders: 2 };
    let dm = |from: AccountRef, id: u8, at: i64| NewDm { sender: from, client_msg_id: [id; 16], received_at: t(at), envelope: vec![id; 4] };

    assert_eq!(store.dm_policy(&me).unwrap(), DmPolicy::Requests, "the default");
    store.set_dm_policy(&me, DmPolicy::Closed).unwrap();
    assert_eq!(store.dm_policy(&me).unwrap(), DmPolicy::Closed);

    assert_eq!(store.dm_store(&me, false, &dm(bob, 1, 10), &limits).unwrap(), DmStored::Stored(1));
    assert_eq!(store.dm_store(&me, false, &dm(bob, 1, 11), &limits).unwrap(), DmStored::Duplicate, "a retry stores nothing new");
    assert_eq!(store.dm_store(&me, false, &dm(bob, 2, 12), &limits).unwrap(), DmStored::Stored(2));
    assert_eq!(store.dm_store(&bob, false, &dm(me, 1, 12), &limits).unwrap(), DmStored::Stored(1), "sequences are per recipient");
    let got = store.dm_list(&me, false, 0, 10).unwrap();
    assert_eq!(got.iter().map(|d| d.seq).collect::<Vec<_>>(), [1, 2]);
    assert_eq!(got[0].sender, bob);
    assert_eq!(store.dm_list(&me, false, 1, 10).unwrap().len(), 1);

    // Purging never reuses sequence numbers.
    assert_eq!(store.dm_purge(&me, 2).unwrap(), 2);
    assert_eq!(store.dm_store(&me, false, &dm(bob, 3, 13), &limits).unwrap(), DmStored::Stored(3));

    // Requests: per-sender and distinct-sender caps; they stay out of the inbox until accepted.
    assert_eq!(store.dm_store(&me, true, &dm(eve, 1, 20), &limits).unwrap(), DmStored::Stored(4));
    assert_eq!(store.dm_store(&me, true, &dm(eve, 2, 21), &limits).unwrap(), DmStored::Stored(5));
    assert_eq!(store.dm_store(&me, true, &dm(eve, 3, 22), &limits).unwrap(), DmStored::Full, "per-sender cap");
    let third = acct();
    assert_eq!(store.dm_store(&me, true, &dm(third, 1, 23), &limits).unwrap(), DmStored::Stored(6));
    assert_eq!(store.dm_store(&me, true, &dm(acct(), 1, 24), &limits).unwrap(), DmStored::Full, "distinct-sender cap (and total cap)");
    assert_eq!(store.dm_list(&me, false, 0, 10).unwrap().len(), 1);
    assert_eq!(store.dm_list(&me, true, 0, 10).unwrap().len(), 3);

    assert_eq!(store.dm_accept(&me, &eve).unwrap(), 2);
    assert_eq!(store.dm_relation(&me, &eve).unwrap(), Some(DmRelation::Accepted));
    assert_eq!(store.dm_list(&me, false, 0, 10).unwrap().iter().map(|d| d.seq).collect::<Vec<_>>(), [3, 4, 5], "accepted messages keep their place");
    assert_eq!(store.dm_decline(&me, &third).unwrap(), 1);
    assert!(store.dm_list(&me, true, 0, 10).unwrap().is_empty());

    store.set_dm_relation(&me, &bob, Some(DmRelation::Blocked)).unwrap();
    assert_eq!(store.dm_relations(&me, DmRelation::Blocked).unwrap(), vec![bob]);
    store.set_dm_relation(&me, &bob, None).unwrap();
    assert_eq!(store.dm_relation(&me, &bob).unwrap(), None);

    // Retention sweep.
    assert_eq!(store.dm_sweep(t(15)).unwrap(), 2, "the t=13 message to me and the t=12 message to bob");

    // Outbound queue: due, retry with backoff, dead letters are kept.
    let dest = IssuerId::from_bytes([9; 16]);
    let (a, b) = (store.dm_enqueue(&dest, b"one", t(100)).unwrap(), store.dm_enqueue(&dest, b"two", t(100)).unwrap());
    assert_eq!(store.dm_due(t(99), 10).unwrap().len(), 0);
    let due = store.dm_due(t(100), 10).unwrap();
    assert_eq!((due.len(), due[0].id, due[0].attempts, due[0].dest), (2, a, 0, dest));
    store.dm_retry(a, t(200)).unwrap();
    assert_eq!(store.dm_due(t(150), 10).unwrap().iter().map(|d| d.id).collect::<Vec<_>>(), [b]);
    assert_eq!(store.dm_due(t(200), 10).unwrap()[0].attempts, 1);
    store.dm_delivered(b).unwrap();
    store.dm_dead(a).unwrap();
    assert!(store.dm_due(t(10_000), 10).unwrap().is_empty());
    assert_eq!(store.dm_dead_count().unwrap(), 1);
}

/// MLS handshake storage: GroupInfo per epoch and a gapless, ordered commit log per channel.
pub fn mls_conformance(store: &dyn crate::EpochStore) {
    use cryptiom_core::{ChannelId, GuildId};
    let scope = cryptiom_core::GuildScope::new(GuildId::new_v7());
    let (a, b) = (ChannelId::new_v7(), ChannelId::new_v7());
    assert_eq!(store.latest_group_info(&scope, &a).unwrap(), None);
    assert!(store.put_group_info(&scope, &a, 1, b"gi-1").unwrap());
    assert!(!store.put_group_info(&scope, &a, 1, b"other").unwrap(), "first one wins an epoch");
    assert!(store.put_group_info(&scope, &a, 3, b"gi-3").unwrap());
    assert!(store.put_group_info(&scope, &a, 2, b"gi-2").unwrap());
    assert_eq!(store.latest_group_info(&scope, &a).unwrap(), Some((3, b"gi-3".to_vec())), "the highest epoch, not the last written");
    assert_eq!(store.latest_group_info(&scope, &b).unwrap(), None, "channels are separate");

    assert_eq!(store.append_mls_message(&scope, &a, b"c1").unwrap(), 1);
    assert_eq!(store.append_mls_message(&scope, &a, b"c2").unwrap(), 2);
    assert_eq!(store.append_mls_message(&scope, &b, b"x1").unwrap(), 1, "each channel counts from 1");
    assert_eq!(store.append_mls_message(&scope, &a, b"c3").unwrap(), 3);
    assert_eq!(store.mls_messages(&scope, &a, 0, 10).unwrap(), vec![(1, b"c1".to_vec()), (2, b"c2".to_vec()), (3, b"c3".to_vec())]);
    assert_eq!(store.mls_messages(&scope, &a, 1, 1).unwrap(), vec![(2, b"c2".to_vec())]);
    assert!(store.mls_messages(&scope, &a, 3, 10).unwrap().is_empty());
}

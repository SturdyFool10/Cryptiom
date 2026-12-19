use cryptiom_storage::{StoreError, conformance};

use super::SqliteStore;

#[test]
fn guild_store_passes_the_conformance_suite() {
    let s = SqliteStore::open_guild_in_memory().unwrap();
    conformance::guild_log_conformance(&s);
    conformance::mls_conformance(&s);
    conformance::message_conformance(&SqliteStore::open_guild_in_memory().unwrap());
}

#[test]
fn identity_store_passes_the_conformance_suite() {
    conformance::identity_conformance(&SqliteStore::open_identity_in_memory().unwrap());
    conformance::dm_conformance(&SqliteStore::open_identity_in_memory().unwrap());
    conformance::account_admin_conformance(&SqliteStore::open_identity_in_memory().unwrap());
    conformance::guild_note_conformance(&SqliteStore::open_identity_in_memory().unwrap());
}

#[test]
fn one_process_per_database_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("guild.db");
    let first = SqliteStore::open_guild(&path).unwrap();
    assert!(matches!(SqliteStore::open_guild(&path), Err(StoreError::Locked)), "a second opener is refused");
    drop(first);
    SqliteStore::open_guild(&path).expect("the lock is released when the store is dropped");
}

#[test]
fn acknowledged_data_survives_a_reopen_and_the_file_is_in_wal_mode() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("guild.db");
    let (scope, head) = {
        let s = SqliteStore::open_guild(&path).unwrap();
        let o = cryptiom_crypto_suite::sign::SigningKey::generate().unwrap();
        let acct = cryptiom_core::AccountRef::new(cryptiom_core::IssuerId::random(), cryptiom_core::SubjectId::random());
        let g = cryptiom_guild_state::GuildEvent::new(
            &o,
            acct,
            None,
            cryptiom_core::UtcMicros::from_unix_micros(0),
            cryptiom_guild_state::EventBody::GuildCreate { guild_id: cryptiom_core::GuildId::new_v7(), meta: vec![], min_suite: cryptiom_crypto_suite::SuiteId::V1, everyone_permissions: 0 },
        );
        use cryptiom_storage::GuildStore;
        (s.create_guild(&g).unwrap(), g.head())
    };
    let s = SqliteStore::open_guild(&path).unwrap();
    use cryptiom_storage::GuildStore;
    assert_eq!(s.guild_head(&scope).unwrap(), Some(head));
    let mode: String = s.lock().pragma_query_value(None, "journal_mode", |r| r.get(0)).unwrap();
    let sync: i64 = s.lock().pragma_query_value(None, "synchronous", |r| r.get(0)).unwrap();
    assert_eq!((mode.as_str(), sync), ("wal", 2), "WAL with synchronous=FULL");
}

#[test]
fn every_guild_table_has_guild_id_in_its_primary_key() {
    let s = SqliteStore::open_guild_in_memory().unwrap();
    let conn = s.lock();
    for table in ["guild_events", "channel_state", "messages"] {
        let pk: Vec<String> = conn
            .prepare(&format!("SELECT name FROM pragma_table_info('{table}') WHERE pk > 0 ORDER BY pk"))
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(pk.first().map(String::as_str), Some("guild_id"), "{table}: {pk:?}");
    }
}

#[test]
fn the_identity_schema_has_no_email_or_phone() {
    let s = SqliteStore::open_identity_in_memory().unwrap();
    let conn = s.lock();
    let cols: Vec<String> = conn
        .prepare("SELECT m.name || '.' || p.name FROM sqlite_master m, pragma_table_info(m.name) p WHERE m.type = 'table'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(cols.len() > 20);
    for c in &cols {
        let lc = c.to_lowercase();
        assert!(!["email", "phone", "sms", "mail", "msisdn"].iter().any(|bad| lc.contains(bad)), "forbidden column {c}");
    }
}

#[test]
fn blobs_and_reports_are_tenant_scoped_bound_swept_and_quota_counted() {
    use cryptiom_core::{AccountRef, ChannelId, GuildId, GuildScope, IssuerId, MessageId, SubjectId, UtcMicros};
    use cryptiom_storage::{BlobMeta, BlobStore, ReportRecord, ReportStore};
    let s = SqliteStore::open_guild_in_memory().unwrap();
    let (g1, g2) = (GuildScope::new(GuildId::new_v7()), GuildScope::new(GuildId::new_v7()));
    let up = AccountRef::new(IssuerId::random(), SubjectId::random());
    let t = |n: i64| UtcMicros::from_unix_micros(n * 1_000_000);
    let meta = |id: u8, at| BlobMeta { id: [id; 32], channel: ChannelId::new_v7(), uploader: up, len: 3, message: None, created_at: t(at) };
    s.put_blob(&g1, &meta(1, 10), b"abc").unwrap();
    s.put_blob(&g1, &meta(1, 10), b"abc").unwrap(); // idempotent
    s.put_blob(&g1, &meta(2, 20), b"def").unwrap();
    assert_eq!(s.blob_bytes(&g1, &[1; 32]).unwrap().as_deref(), Some(&b"abc"[..]));
    assert!(s.blob_meta(&g2, &[1; 32]).unwrap().is_none(), "another guild cannot see it");
    assert_eq!(s.uploaded_bytes_since(&up, t(0)).unwrap(), 6);
    assert_eq!(s.uploaded_bytes_since(&up, t(15)).unwrap(), 3);

    let m = MessageId::new_v7();
    assert!(s.bind_blob(&g1, &[1; 32], &m).unwrap());
    assert!(!s.bind_blob(&g1, &[1; 32], &m).unwrap(), "binding is once");
    assert_eq!(s.sweep_unbound(t(100)).unwrap(), 1, "only the unbound upload is swept");
    assert!(s.blob_meta(&g1, &[1; 32]).unwrap().is_some() && s.blob_meta(&g1, &[2; 32]).unwrap().is_none());
    assert_eq!(s.delete_blobs_for_message(&g1, &m).unwrap(), 1);
    assert!(s.blob_bytes(&g1, &[1; 32]).unwrap().is_none());

    let r = ReportRecord { id: [7; 16], destination: 0, reporter: up, enc: [1; 32], ciphertext: vec![9; 40], created_at: t(5) };
    s.put_report(&g1, &r).unwrap();
    assert_eq!(s.reports(&g1, 0, 10).unwrap(), vec![r.clone()]);
    assert!(s.reports(&g1, 1, 10).unwrap().is_empty() && s.reports(&g2, 0, 10).unwrap().is_empty());
    assert!(s.delete_report(&g1, &[7; 16]).unwrap() && !s.delete_report(&g1, &[7; 16]).unwrap());
}

/// Capacity benchmark for the bundled-SQLite profile (RFC 0001 sections 19.1 and 22 phase 3).
/// `cargo test --release -p cryptiom-adapter-sqlite bench -- --ignored --nocapture`
#[test]
#[ignore = "benchmark: run in release mode with --ignored --nocapture"]
fn bench_message_acceptance_and_history_reads() {
    use cryptiom_core::{AccountRef, ChannelId, GuildId, Head, IssuerId, MessageId, SubjectId, UtcMicros};
    use cryptiom_crypto_suite::SuiteId;
    use cryptiom_crypto_suite::sign::SigningKey;
    use cryptiom_guild_state::{EventBody, GuildEvent};
    use cryptiom_messaging::{Header, Receipt, SecurityMode, VisibleKind};
    use cryptiom_storage::{GuildStore, MessageStore, NewMessage};
    use std::time::Instant;

    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open_guild(&dir.path().join("bench.db")).unwrap();
    let (key, server) = (SigningKey::generate().unwrap(), SigningKey::generate().unwrap());
    let acct = AccountRef::new(IssuerId::random(), SubjectId::random());
    let gid = GuildId::new_v7();
    let g = GuildEvent::new(&key, acct, None, UtcMicros::now(), EventBody::GuildCreate { guild_id: gid, meta: vec![], min_suite: SuiteId::V1, everyone_permissions: 0 });
    let scope = store.create_guild(&g).unwrap();
    let channels: Vec<ChannelId> = (0..10).map(|_| ChannelId::new_v7()).collect();
    let envelope = vec![0x5au8; 1024]; // a typical padded message

    let mk = |ch: ChannelId, i: u64| {
        let mut h = Header::new(SecurityMode::SignOnly, gid, ch, MessageId::new_v7(), acct, key.verifying_key().device_id(), i, UtcMicros::now(), Head::new(0, [0; 32]), Head::new(0, [0; 32]), Head::new(0, [0; 32]));
        h.kind = Some(VisibleKind::SignOnlyMessage);
        h
    };
    let n = 5_000u64;
    let start = Instant::now();
    for i in 0..n {
        let h = mk(channels[(i % 10) as usize], i);
        let sign = |d: &cryptiom_storage::ReceiptDraft| Receipt::issue(&server, d.message_id, d.channel_id, d.channel_seq, &envelope, UtcMicros::now(), UtcMicros::now(), 0, &d.prev_chain_hash);
        store.accept(&scope, &NewMessage { header: &h, envelope: &envelope, received_at: UtcMicros::now(), accepted_at: UtcMicros::now(), guild_seq: 0 }, &sign).unwrap();
    }
    let secs = start.elapsed().as_secs_f64();
    println!("\nACCEPT  : {n} messages in {secs:.2}s = {:.0} msg/s ({:.2} ms each, 1 KiB, fsync per message, WAL+FULL)", n as f64 / secs, secs * 1000.0 / n as f64);

    let start = Instant::now();
    let mut total = 0usize;
    for ch in &channels {
        let mut after = 0;
        loop {
            let page = store.messages(&scope, ch, after, 100).unwrap();
            if page.is_empty() {
                break;
            }
            after = page.last().unwrap().channel_seq;
            total += page.len();
        }
    }
    let secs = start.elapsed().as_secs_f64();
    println!("HISTORY : {total} messages paged in {secs:.3}s = {:.0} msg/s (100 per page)", total as f64 / secs);
    assert_eq!(total as u64, n);
}

#[test]
fn a_backup_is_a_consistent_private_copy_that_opens_as_a_database() {
    use cryptiom_storage::{Backup, IdentityStore};
    let dir = tempfile::tempdir().unwrap();
    let live = SqliteStore::open_identity(&dir.path().join("identity.db")).unwrap();
    live.create_realm(&cryptiom_storage::RealmRecord { issuer: cryptiom_core::IssuerId::from_bytes([1; 16]), public_key: [2; 32] }).unwrap();
    let dest = dir.path().join("snapshot.db");
    live.backup_to(&dest).unwrap();
    assert!(live.backup_to(&dest).is_err(), "never overwrites");
    live.create_realm(&cryptiom_storage::RealmRecord { issuer: cryptiom_core::IssuerId::from_bytes([3; 16]), public_key: [4; 32] }).unwrap();
    // The copy is the state at the time of the snapshot, and opens like any other database.
    let copy = SqliteStore::open_identity(&dest).unwrap();
    assert!(copy.realm(&cryptiom_core::IssuerId::from_bytes([1; 16])).unwrap().is_some());
    assert!(copy.realm(&cryptiom_core::IssuerId::from_bytes([3; 16])).unwrap().is_none());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777, 0o600);
    }
}


#[test]
fn uploaded_files_are_kept_on_disk_as_they_arrived_checked_and_removed_with_their_message() {
    use cryptiom_core::{AccountRef, ChannelId, GuildId, GuildScope, IssuerId, MessageId, SubjectId, UtcMicros};
    use cryptiom_crypto_suite::hash::sha256;
    use cryptiom_storage::{BlobMeta, BlobStore, BlobWrite};
    use std::io::Read;
    let dir = tempfile::tempdir().unwrap();
    let s = SqliteStore::open_guild(&dir.path().join("guild.db")).unwrap();
    let g = GuildScope::new(GuildId::new_v7());
    let up = AccountRef::new(IssuerId::random(), SubjectId::random());
    // Bigger than one read, so it arrives in pieces.
    let body: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
    let meta = |id: [u8; 32], len: u64| BlobMeta { id, channel: ChannelId::new_v7(), uploader: up, len, message: None, created_at: UtcMicros::from_unix_micros(1_000_000) };
    let id = sha256(&body);

    // A wrong hash and a wrong length keep nothing.
    assert_eq!(s.put_blob_stream(&g, &meta([5; 32], body.len() as u64), &mut &body[..]).unwrap(), BlobWrite::WrongHash);
    assert_eq!(s.put_blob_stream(&g, &meta(id, body.len() as u64 + 1), &mut &body[..]).unwrap(), BlobWrite::WrongLength);
    assert_eq!(s.put_blob_stream(&g, &meta(id, body.len() as u64 - 1), &mut &body[..]).unwrap(), BlobWrite::WrongLength);
    assert!(s.open_blob(&g, &id).unwrap().is_none() && s.blob_meta(&g, &id).unwrap().is_none());
    let leftovers = |d: &std::path::Path| walk(d).into_iter().filter(|p| p.extension().is_none() && p.file_name().is_some_and(|n| n.len() != 64 && n != "guild")).count();
    fn walk(d: &std::path::Path) -> Vec<std::path::PathBuf> {
        std::fs::read_dir(d).map(|r| r.flatten().flat_map(|e| if e.path().is_dir() { walk(&e.path()) } else { vec![e.path()] }).collect()).unwrap_or_default()
    }
    assert_eq!(leftovers(&dir.path().join("guild.blobs")), 0, "no half-written file is left behind");

    // The right one is stored: on disk in a file of its own, byte for byte, and read back.
    assert_eq!(s.put_blob_stream(&g, &meta(id, body.len() as u64), &mut &body[..]).unwrap(), BlobWrite::Stored);
    let mut back = Vec::new();
    s.open_blob(&g, &id).unwrap().unwrap().read_to_end(&mut back).unwrap();
    assert_eq!(back, body);
    assert_eq!(s.blob_bytes(&g, &id).unwrap().unwrap(), body);
    let files = walk(&dir.path().join("guild.blobs"));
    assert_eq!(files.len(), 1);
    assert_eq!(std::fs::read(&files[0]).unwrap(), body);
    assert!(std::fs::metadata(dir.path().join("guild.db")).unwrap().len() < 100_000, "the database holds the row, not the file");

    // Deleting the message deletes the file.
    let m = MessageId::new_v7();
    assert!(s.bind_blob(&g, &id, &m).unwrap());
    assert_eq!(s.delete_blobs_for_message(&g, &m).unwrap(), 1);
    assert!(walk(&dir.path().join("guild.blobs")).is_empty());
    assert!(s.open_blob(&g, &id).unwrap().is_none());
}

// ---- SQL injection -------------------------------------------------------------------------------------------------------------------------------------------------

/// Every call that runs SQL passes the text of the query as one of the `cryptiom-sql` crate's embedded files (or says, on the same line, why it is one of the program's own fixed texts: `sql-static`).
/// So nothing that came from outside (a handle, a name, a search) can ever become part of a query's text: it can only be a bound value. This reads the adapters' own source.
#[test]
fn no_query_is_built_from_text_that_could_have_come_from_outside() {
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = vec![];
    for dir in [here.join("src"), here.join("../postgres/src")] {
        for entry in std::fs::read_dir(&dir).map(|d| d.flatten().collect::<Vec<_>>()).unwrap_or_default() {
            let path = entry.path();
            // This file only talks about queries; it does not run any.
            if path.extension().is_some_and(|e| e == "rs") && path.file_name().is_some_and(|n| n != "tests.rs") {
                files.push(path);
            }
        }
    }
    assert!(!files.is_empty());
    // The calls that take the text of a query. (A prepared statement's own `query_map(params)` and `execute(params)` take values, not text: those begin with `params!` or a list.)
    let calls = [".execute(", ".execute_batch(", ".prepare(", ".prepare_cached(", ".query_row(", ".query_one(", ".batch_execute(", ".simple_query("];
    let mut checked = 0;
    let mut bad = vec![];
    for path in files {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        // Only what is not test code: from the start of the file to a `#[cfg(test)]` that opens a test module.
        let code = text.split("#[cfg(test)]").next().unwrap_or_default();
        let lines: Vec<&str> = code.lines().collect();
        for (n, line) in lines.iter().enumerate() {
            for call in calls {
                let mut from = 0;
                while let Some(at) = line.get(from..).and_then(|l| l.find(call)) {
                    let after = &line[from + at + call.len()..];
                    // The query text may start on the next line (a raw string after the bracket).
                    let rest = if after.trim().is_empty() { lines.get(n + 1).copied().unwrap_or_default() } else { after };
                    let rest = rest.trim_start().trim_start_matches('&').trim_start();
                    let values = rest.starts_with("params!") || rest.starts_with('[') || rest.starts_with("&[") || rest.starts_with("rusqlite::params");
                    let literal = values || rest.starts_with("sql::");
                    checked += 1;
                    if !literal && !line.contains("sql-static") {
                        bad.push(format!("{}:{}: {}", path.display(), n + 1, line.trim()));
                    }
                    from += at + call.len();
                }
            }
        }
    }
    assert!(checked > 50, "the scan looked at {checked} calls: it is not finding the queries");
    assert!(bad.is_empty(), "a query is not a literal:\n{}", bad.join("\n"));
}

/// Hostile text is only ever data: it is stored and found as it is, and nothing else happens.
#[test]
fn text_made_to_break_a_query_is_stored_and_found_as_it_is_and_breaks_nothing() {
    use cryptiom_core::{AccountRef, IssuerId, SubjectId, UtcMicros};
    use cryptiom_storage::{AccountRecord, AccountStatus, IdentityStore, RealmRecord};
    let store = SqliteStore::open_identity_in_memory().unwrap();
    let issuer = IssuerId::from_bytes([9; 16]);
    store.create_realm(&RealmRecord { issuer, public_key: [3; 32] }).unwrap();
    let hostile = ["x'); DROP TABLE accounts; --", "' OR '1'='1", "\" OR 1=1 --", "a%", "_", "robert'); DELETE FROM accounts WHERE ('1'='1", "\\", "; PRAGMA key = 'x'; --", "\u{0}nul", "emoji \u{1F9E8}"];
    for (i, handle) in hostile.iter().enumerate() {
        let subject = SubjectId::random();
        let rec = AccountRecord { subject, handle: (*handle).to_owned(), status: AccountStatus::Active, created_at: UtcMicros::from_unix_micros(i as i64 + 1) };
        store.create_account(&issuer, &rec, b"genesis", b"binding").unwrap();
        assert_eq!(store.account_by_handle(&issuer, handle).unwrap().map(|r| r.handle), Some((*handle).to_owned()), "{handle:?}");
        assert_eq!(store.account(&issuer, &subject).unwrap().map(|r| r.handle), Some((*handle).to_owned()));
        let _ = AccountRef::new(issuer, subject);
    }
    // Every account is still there, and none was found by a handle that only looks like another through SQL's own rules.
    assert_eq!(store.account_count().unwrap(), hostile.len() as u64);
    assert!(store.account_by_handle(&issuer, "' OR '1'='1' --").unwrap().is_none());
    assert!(store.account_by_handle(&issuer, "%").unwrap().is_none(), "a wildcard is not a wildcard in a lookup");
    // Settings (keys and values the server's own admins write) are the same.
    store.set_setting("k'); DROP TABLE settings; --", Some(b"v'); DROP TABLE settings; --")).unwrap();
    assert_eq!(store.setting("k'); DROP TABLE settings; --").unwrap().as_deref(), Some(&b"v'); DROP TABLE settings; --"[..]));
    assert_eq!(store.account_count().unwrap(), hostile.len() as u64);
}

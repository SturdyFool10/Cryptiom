//! Moving a guild between two servers, at the level of the service.

use cryptiom_messaging::{TransferItem, TransferPage};

use super::*;

/// A second server for the same realm: its own store and key, the same accounts.
fn another_server(g: &Guild) -> (GuildService<SqliteStore>, cryptiom_crypto_suite::sign::VerifyingKey) {
    let key = InstallationKey::generate().unwrap();
    let public = key.public();
    let svc = GuildService::new(Arc::new(SqliteStore::open_guild_in_memory().unwrap()), Arc::new(LocalBus::new(64)), g.w.dir.clone(), GuildServiceConfig { installation_key: key });
    (svc, public)
}

fn whole_log(svc: &GuildService<SqliteStore>, who: &Acct, id: &GuildId) -> Vec<GuildEvent> {
    svc.guild_log(&who.session, id, None, 10_000).unwrap()
}

fn export_everything(svc: &GuildService<SqliteStore>, who: &Acct, id: &GuildId) -> Vec<TransferPage> {
    let (mut pages, mut cursor) = (vec![], vec![]);
    loop {
        let page = svc.export_page(&who.session, id, &cursor).unwrap();
        let next = page.next.clone();
        pages.push(page);
        match next {
            Some(n) => cursor = n,
            None => return pages,
        }
    }
}

#[test]
fn a_guild_that_moved_is_frozen_here_and_only_administrators_can_take_it_out_or_put_it_in() {
    let g = with_guild();
    let alice = g.w.account(true);
    g.join(&alice);
    let owner = g.owner_ref();
    for n in 1..=3 {
        g.w.tick(1);
        g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, n, n - 1, 1)).unwrap();
    }
    let (new, new_key) = another_server(&g);
    new.epochs().set_initial(g.id, g.channel, 1);

    // An ordinary member can neither read it out nor put it anywhere.
    assert_eq!(code(g.w.svc.export_page(&alice.session, &g.id, &[])), ErrorCode::MissingPermission);
    let log: Vec<Vec<u8>> = whole_log(&g.w.svc, &owner, &g.id).iter().map(|e| e.encode()).collect();
    let events: Vec<GuildEvent> = whole_log(&g.w.svc, &owner, &g.id);
    assert_eq!(code(new.import_begin(&alice.session, &events.iter().map(GuildEvent::encode).collect::<Vec<_>>())), ErrorCode::MissingPermission);
    assert!(log.len() > 3);
    assert_eq!(code(g.submit(&alice, EventBody::GuildMoved { to: "new:1".into(), installation: new_key.to_bytes(), renumbered: false }).map(|_| ())), ErrorCode::MissingPermission, "nor can they say it moved");

    // The guild is said to have moved: from then on this server takes nothing new, but still answers.
    g.submit(&owner, EventBody::GuildMoved { to: "new:1".into(), installation: new_key.to_bytes(), renumbered: false }).unwrap();
    assert_eq!(code(g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 4, 3, 1))), ErrorCode::Forbidden);
    assert_eq!(code(g.submit(&owner, EventBody::SettingsUpdate { meta: vec![1] }).map(|_| ())), ErrorCode::Forbidden);
    assert_eq!(g.w.svc.messages(&alice.session, &g.id, &g.channel, 0, 10).unwrap().len(), 3, "reads still work");

    // The administrator takes it out and puts it in.
    let events = whole_log(&g.w.svc, &owner, &g.id);
    new.import_begin(&owner.session, &events.iter().map(GuildEvent::encode).collect::<Vec<_>>()).unwrap();
    let pages = export_everything(&g.w.svc, &owner, &g.id);
    // A page that skips a message is refused, and so is one from someone who is not an administrator.
    let late = pages.iter().flat_map(|p| p.items.iter()).filter_map(|i| if let TransferItem::Message(m) = i { Some(m.clone()) } else { None }).nth(2).unwrap();
    assert_eq!(code(new.import_page(&owner.session, &g.id, &TransferPage { items: vec![TransferItem::Message(late)], next: None })), ErrorCode::StateConflict);
    assert_eq!(code(new.import_page(&alice.session, &g.id, &pages[0])), ErrorCode::MissingPermission);
    for page in &pages {
        new.import_page(&owner.session, &g.id, page).unwrap();
    }
    // Doing it again changes nothing.
    for page in &pages {
        new.import_page(&owner.session, &g.id, page).unwrap();
    }

    // What was said is there, in the same places, and the receipts are this server's own.
    let (old_msgs, new_msgs) = (g.w.svc.messages(&alice.session, &g.id, &g.channel, 0, 10).unwrap(), new.messages(&alice.session, &g.id, &g.channel, 0, 10).unwrap());
    assert_eq!(old_msgs.len(), new_msgs.len());
    for (a, b) in old_msgs.iter().zip(&new_msgs) {
        assert_eq!((a.channel_seq, a.message_id, &a.envelope), (b.channel_seq, b.message_id, &b.envelope));
        assert!(b.receipt.verify_signature(&new_key).is_ok() && b.receipt.verify_signature(&g.w.install_pub).is_err());
    }
    let chain: Vec<Receipt> = new_msgs.iter().map(|m| m.receipt.clone()).collect();
    assert!(verify_chain(&[0; 32], 1, &chain, &new_key).is_ok(), "the new server's receipts chain from the start");

    // The new server takes new things, since the guild moved to it.
    new.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 4, 3, 1)).unwrap();
    assert_eq!(new.messages(&alice.session, &g.id, &g.channel, 0, 10).unwrap().len(), 4);
}

#[test]
fn a_server_that_replays_its_log_without_knowing_every_device_still_gets_the_same_guild() {
    // The new server has not met the devices that signed the old events: it takes the log as it stands (the members check it themselves), and a restart replays it again.
    let g = with_guild();
    let alice = g.w.account(true);
    g.join(&alice);
    let (new, _) = another_server(&g);
    let events = whole_log(&g.w.svc, &g.owner_ref(), &g.id);
    // This server's directory knows no one but the importer, as after a restart or on a first import.
    let strangers = Arc::new(DeviceDirectory::new(RealmPolicy::Allowlist([(g.w.issuer, g.w.realm.verifying_key())].into()), Arc::new(|| UtcMicros::from_unix_micros(1_700_000_000_000_000))));
    let svc = GuildService::new(Arc::new(SqliteStore::open_guild_in_memory().unwrap()), Arc::new(LocalBus::new(8)), strangers.clone(), GuildServiceConfig { installation_key: InstallationKey::generate().unwrap() });
    let owner = g.owner_ref();
    strangers.ingest(owner.acct, &owner.binding, &owner.log.events().iter().map(|e| e.encode()).collect::<Vec<_>>(), None).unwrap();
    let head = svc.import_begin(&owner.session, &events.iter().map(GuildEvent::encode).collect::<Vec<_>>()).unwrap();
    assert_eq!(head, g.w.svc.guild_head(&g.id).unwrap());
    svc.forget_cached_states_for_test();
    assert_eq!(svc.guild_head(&g.id).unwrap(), head, "replayed after a restart, with alice's device still unknown");
    drop(new);
}

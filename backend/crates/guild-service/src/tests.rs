use cryptiom_core::MutexExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use cryptiom_account_keys::{AccountBinding, AccountKeyLog, DeviceKind};
use cryptiom_adapter_local_eventing::LocalBus;
use cryptiom_adapter_sqlite::SqliteStore;
use cryptiom_core::{AccountRef, ChannelId, ErrorCode, GuildId, Head, IssuerId, MessageId, ProtocolError, SubjectId, UtcMicros};
use cryptiom_crypto_suite::SuiteId;
use cryptiom_crypto_suite::hpke;
use cryptiom_crypto_suite::sign::SigningKey;
use cryptiom_eventing::Event;
use cryptiom_group_keys::ces::ChannelEpochSecret;
use cryptiom_group_keys::ratchet::SenderChain;
use cryptiom_guild_state::{Channel, ChannelKind, EventBody, GuildEvent, HistoryPolicy, Permissions};
use cryptiom_invites::{Invite, NewInvite};
use cryptiom_messaging::{EncryptedEnvelope, Header, Inner, InnerKind, KeyRef, Receipt, SecurityMode, SignOnlyEnvelope, VisibleKind, verify_chain};
use cryptiom_server_trust::InstallationKey;
use cryptiom_wire::Value;

use super::*;

const DAY: i64 = 86_400_000_000;

struct Acct {
    acct: AccountRef,
    ark: SigningKey,
    log: AccountKeyLog,
    dev: SigningKey,
    session: Session,
    binding: Vec<u8>,
}

struct World {
    realm: SigningKey,
    issuer: IssuerId,
    clock: Arc<AtomicI64>,
    dir: Arc<DeviceDirectory>,
    svc: GuildService<SqliteStore>,
    install_pub: cryptiom_crypto_suite::sign::VerifyingKey,
    store: Arc<SqliteStore>,
    bus: LocalBus,
}

fn now_of(c: &AtomicI64) -> UtcMicros {
    UtcMicros::from_unix_micros(c.load(Ordering::SeqCst))
}

fn world() -> World {
    let realm = SigningKey::generate().unwrap();
    let issuer = IssuerId::random();
    let clock = Arc::new(AtomicI64::new(1_700_000_000_000_000));
    let c2 = clock.clone();
    let dir = Arc::new(DeviceDirectory::new(RealmPolicy::Allowlist([(issuer, realm.verifying_key())].into()), Arc::new(move || now_of(&c2))));
    let store = Arc::new(SqliteStore::open_guild_in_memory().unwrap());
    let bus = LocalBus::new(64);
    let key = InstallationKey::generate().unwrap();
    let install_pub = key.public();
    let svc = GuildService::new(store.clone(), Arc::new(bus.clone()), dir.clone(), GuildServiceConfig { installation_key: key });
    World { realm, issuer, clock, dir, svc, install_pub, store, bus }
}

impl World {
    fn now(&self) -> UtcMicros {
        now_of(&self.clock)
    }

    fn tick(&self, secs: i64) {
        self.clock.fetch_add(secs * 1_000_000, Ordering::SeqCst);
    }

    /// A new account whose log is verified and ingested, unless `ingest` is false.
    fn account(&self, ingest: bool) -> Acct {
        let acct = AccountRef::new(self.issuer, SubjectId::random());
        let ark = SigningKey::generate().unwrap();
        let mut log = AccountKeyLog::create(&ark, self.now());
        let dev = SigningKey::generate().unwrap();
        log.add_device(&ark, acct, &dev.verifying_key(), hpke::generate_keypair().1.to_bytes(), DeviceKind::Person, self.now(), 90 * DAY).unwrap();
        let binding = AccountBinding::issue(&self.realm, acct, log.genesis_hash()).encode();
        let a = Acct { acct, ark, log, session: Session { account: acct, device: dev.verifying_key().device_id() }, dev, binding };
        if ingest {
            self.publish_log(&a);
        }
        a
    }

    fn publish_log(&self, a: &Acct) -> Head {
        let events: Vec<Vec<u8>> = a.log.events().iter().map(|e| e.encode()).collect();
        self.dir.ingest(a.acct, &a.binding, &events, None).unwrap()
    }
}

struct Guild {
    w: World,
    id: GuildId,
    owner: Acct,
    channel: ChannelId,
}

fn with_guild() -> Guild {
    let w = world();
    let owner = w.account(true);
    let id = GuildId::new_v7();
    let create = GuildEvent::new(&owner.dev, owner.acct, None, w.now(), EventBody::GuildCreate { guild_id: id, meta: vec![], min_suite: SuiteId::V1, everyone_permissions: Permissions::DEFAULT_EVERYONE.bits() }).encode();
    w.svc.create_guild(&owner.session, &create).unwrap();
    let channel = ChannelId::new_v7();
    let g = Guild { w, id, owner, channel };
    let ch = Channel { id: channel, meta: vec![], kind: ChannelKind::Text, overwrites: vec![], history: HistoryPolicy::Shareable, slow_mode_secs: 0, parent: None, position: 0, user_limit: 0, nsfw: false, attached_to: None, expire_secs: 0 };
    g.submit(&g.owner_ref(), EventBody::ChannelUpsert { channel: ch }).unwrap();
    g.w.svc.epochs().set_initial(id, channel, 1);
    g
}

impl Guild {
    fn owner_ref(&self) -> Acct {
        Acct { acct: self.owner.acct, ark: SigningKey::from_bytes(&self.owner.ark.to_bytes()), log: self.owner.log.clone(), dev: SigningKey::from_bytes(&self.owner.dev.to_bytes()), session: self.owner.session, binding: self.owner.binding.clone() }
    }

    fn submit(&self, who: &Acct, body: EventBody) -> Result<Head, ProtocolError> {
        let head = self.w.svc.guild_head(&self.id).ok();
        let ev = GuildEvent::new(&who.dev, who.acct, head, self.w.now(), body).encode();
        self.w.svc.submit_guild_event(&who.session, &self.id, &ev)
    }

    /// Owner creates an invite; the joiner admits themselves with the secret (no admin online).
    fn join(&self, joiner: &Acct) {
        let o = self.owner_ref();
        let (inv, secret) = Invite::create(
            &o.dev,
            NewInvite { guild_id: self.id, issuer: o.acct, roles: vec![], max_uses: 0, expires_at: UtcMicros::from_unix_micros(self.w.now().as_unix_micros() + DAY), requires_approval: false, server_installation: cryptiom_core::InstallationId::from_installation_key(b"x"), address: "h:1".into() },
        )
        .unwrap();
        self.submit(&o, EventBody::InviteCreate { invite: Box::new(inv.clone()) }).unwrap();
        self.submit(joiner, EventBody::Admission { invite_id: inv.invite_id, secret: secret.0 }).unwrap();
    }

    fn encrypted(&self, who: &Acct, seq: u64, n: u64, epoch: u64) -> Vec<u8> {
        let ces = ChannelEpochSecret::from_bytes([3; 32]);
        let mut chain = SenderChain::new(&ces, &who.session.device, 0).unwrap();
        let mut key = chain.next_key();
        while key.n < n {
            key = chain.next_key();
        }
        let head = self.w.svc.guild_head(&self.id).unwrap();
        let mut h = Header::new(SecurityMode::Encrypted, self.id, self.channel, MessageId::new_v7(), who.acct, who.session.device, seq, self.w.now(), head, who.log.head(), Head::new(0, [0; 32]));
        h.key = Some(KeyRef { epoch, generation: 0, n });
        let inner = Inner { kind: InnerKind::Message, body: Value::Text(format!("hello {seq}")), attachments: vec![], reply_to: None, thread_id: None };
        EncryptedEnvelope::seal(&who.dev, h, &inner, &key).unwrap().encode()
    }

    fn sign_only(&self, who: &Acct, seq: u64, kind: VisibleKind, target: Option<[u8; 16]>) -> (Vec<u8>, MessageId) {
        let head = self.w.svc.guild_head(&self.id).unwrap();
        let mid = MessageId::new_v7();
        let mut h = Header::new(SecurityMode::SignOnly, self.id, self.channel, mid, who.acct, who.session.device, seq, self.w.now(), head, who.log.head(), Head::new(0, [0; 32]));
        h.kind = Some(kind);
        h.target_id = target;
        let content = if kind == VisibleKind::SignOnlyMessage { b"announcement".to_vec() } else { vec![] };
        (SignOnlyEnvelope::sign(&who.dev, h, "text/plain", content, vec![], None).unwrap().encode(), mid)
    }
}

fn code<T: std::fmt::Debug>(r: Result<T, ProtocolError>) -> ErrorCode {
    r.expect_err("should be rejected").code
}

#[test]
fn full_lifecycle_creation_admission_messaging_and_receipts() {
    let g = with_guild();
    let alice = g.w.account(true);
    let mut events = g.w.bus.subscribe();
    g.join(&alice);

    let m1 = g.encrypted(&alice, 1, 0, 1);
    let r1 = g.w.svc.submit_message(&alice.session, &g.id, &m1).unwrap();
    g.w.tick(1);
    let r2 = g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 2, 1, 1)).unwrap();
    assert_eq!((r1.channel_seq, r2.channel_seq), (1, 2));
    assert!(verify_chain(&[0; 32], 1, &[r1.clone(), r2.clone()], &g.w.install_pub).is_ok(), "receipts are signed by the Installation Key and chained");
    assert!(r1.matches_envelope(&m1));
    assert_eq!(r1.guild_seq, g.w.svc.guild_head(&g.id).unwrap().seq);

    // A retry returns the original receipt without consuming a position.
    let again = g.w.svc.submit_message(&alice.session, &g.id, &m1).unwrap();
    assert_eq!(again, r1);
    assert_eq!(g.w.svc.channel_head(&alice.session, &g.id, &g.channel).unwrap().seq, 2);

    // History is served to members with READ_HISTORY, as stored ciphertext.
    let msgs = g.w.svc.messages(&alice.session, &g.id, &g.channel, 0, 10).unwrap();
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].envelope.as_deref(), Some(&m1[..]));

    // The bus announced each change.
    let mut seen = vec![];
    while let Ok(e) = events.try_recv() {
        seen.push(e);
    }
    assert!(seen.iter().any(|e| matches!(e, Event::MessageAccepted { channel_seq: 2, .. })));
    assert!(seen.iter().any(|e| matches!(e, Event::GuildStateChanged { .. })));
    assert_eq!(g.w.svc.viewers(&g.id, &g.channel).unwrap().len(), 2, "owner and alice");
}

#[test]
fn fail_closed_for_unknown_non_member_and_revoked_devices() {
    let g = with_guild();
    let alice = g.w.account(true);
    g.join(&alice);

    // A device whose account log was never verified has no devices at all.
    let ghost = g.w.account(false);
    assert_eq!(code(g.w.svc.submit_message(&ghost.session, &g.id, &g.encrypted(&ghost, 1, 0, 1))), ErrorCode::Unauthenticated);
    assert_eq!(code(g.w.svc.messages(&ghost.session, &g.id, &g.channel, 0, 10)), ErrorCode::Unauthenticated);
    // A verified account that is not a member cannot post or read.
    let stranger = g.w.account(true);
    assert_eq!(code(g.w.svc.submit_message(&stranger.session, &g.id, &g.encrypted(&stranger, 1, 0, 1))), ErrorCode::NotAMember);
    assert_eq!(code(g.w.svc.messages(&stranger.session, &g.id, &g.channel, 0, 10)), ErrorCode::NotAMember, "a stranger is told they are not a member");
    // A session cannot post as someone else.
    assert_eq!(code(g.w.svc.submit_message(&stranger.session, &g.id, &g.encrypted(&alice, 1, 0, 1))), ErrorCode::Forbidden);

    // Revoking the device in the account log cuts it off on the next request.
    assert!(g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 1, 0, 1)).is_ok());
    let mut alice = alice;
    g.w.tick(10);
    alice.log.revoke_device(&alice.ark, alice.session.device, g.w.now()).unwrap();
    g.w.publish_log(&alice);
    g.w.tick(1);
    assert_eq!(code(g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 2, 1, 1))), ErrorCode::Unauthenticated);

    // A realm-signed suspension is honored the same way.
    let bob = g.w.account(true);
    g.join(&bob);
    assert!(g.w.svc.submit_message(&bob.session, &g.id, &g.encrypted(&bob, 1, 0, 1)).is_ok());
    g.w.dir.set_suspended(bob.acct, true);
    assert_eq!(code(g.w.svc.submit_message(&bob.session, &g.id, &g.encrypted(&bob, 2, 1, 1))), ErrorCode::Unauthenticated);
}

#[test]
fn bans_take_effect_immediately_and_epochs_close_on_removal() {
    let g = with_guild();
    let (alice, bob) = (g.w.account(true), g.w.account(true));
    g.join(&alice);
    g.join(&bob);
    assert!(g.w.svc.submit_message(&bob.session, &g.id, &g.encrypted(&bob, 1, 0, 1)).is_ok());

    // Epoch rotation: the old epoch is accepted for 5 minutes ...
    g.w.svc.epochs().advance(g.id, g.channel, 2, g.w.now(), false);
    assert!(g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 1, 0, 1)).is_ok());
    assert_eq!(code(g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 2, 1, 7))), ErrorCode::StaleEpoch, "an unknown epoch");
    // ... but a removal closes it at once, so nothing encrypted for the old epoch gets through.
    g.w.svc.epochs().advance(g.id, g.channel, 3, g.w.now(), true);
    assert_eq!(code(g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 2, 1, 2))), ErrorCode::StaleEpoch);

    // Banning is enforced the moment it is committed to the log.
    g.submit(&g.owner_ref(), EventBody::Ban { target: bob.acct }).unwrap();
    // Refused either way. The epoch check (RFC step 4) runs before the permission check (step 5), and a
    // removal has just closed the current epoch, so the answer is STALE_EPOCH; reads are Forbidden.
    assert_eq!(code(g.w.svc.submit_message(&bob.session, &g.id, &g.encrypted(&bob, 2, 1, 3))), ErrorCode::StaleEpoch);
    assert_eq!(code(g.w.svc.messages(&bob.session, &g.id, &g.channel, 0, 10)), ErrorCode::Banned, "a banned account is told it is banned");
    assert!(!g.w.svc.viewers(&g.id, &g.channel).unwrap().contains(&bob.acct));
}

#[test]
fn rate_limits_apply_with_a_retry_hint() {
    let g = with_guild();
    let alice = g.w.account(true);
    g.join(&alice);
    let mut denied = None;
    for i in 0..40u64 {
        match g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, i + 1, i, 1)) {
            Ok(_) => {}
            Err(e) => {
                denied = Some((i, e));
                break;
            }
        }
    }
    let (i, e) = denied.expect("the burst limit must trip");
    assert!((10..=12).contains(&i), "burst of 10 (plus guild-event budget separate): tripped at {i}");
    assert_eq!(e.code, ErrorCode::RateLimited);
    assert!(e.retry_after_ms.unwrap() > 0);
    // After waiting, one more goes through.
    g.w.tick(2);
    assert!(g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 99, 40, 1)).is_ok());
}

#[test]
fn sign_only_delete_tombstones_and_the_chain_still_verifies() {
    let g = with_guild();
    let o = g.owner_ref();
    let (m, mid) = g.sign_only(&o, 1, VisibleKind::SignOnlyMessage, None);
    let r1 = g.w.svc.submit_message(&o.session, &g.id, &m).unwrap();
    g.w.tick(61);
    let (del, _) = g.sign_only(&o, 2, VisibleKind::Delete, Some(*mid.as_bytes()));
    let r2 = g.w.svc.submit_message(&o.session, &g.id, &del).unwrap();
    assert_eq!(r2.channel_seq, 2, "the delete is itself an accepted, ordered event");
    let stored = g.w.svc.messages(&o.session, &g.id, &g.channel, 0, 10).unwrap();
    assert_eq!(stored[0].envelope, None, "the ciphertext is tombstoned");
    assert_eq!(stored[0].envelope_hash, r1.envelope_hash);
    let rs: Vec<Receipt> = stored.iter().map(|m| m.receipt.clone()).collect();
    assert!(verify_chain(&[0; 32], 1, &rs, &g.w.install_pub).is_ok());

    // A member cannot delete someone else's message.
    let alice = g.w.account(true);
    g.join(&alice);
    g.submit(&o, EventBody::SettingsUpdate { meta: vec![] }).unwrap();
    let (m2, mid2) = g.sign_only(&o, 3, VisibleKind::SignOnlyMessage, None);
    g.w.tick(61);
    g.w.svc.submit_message(&o.session, &g.id, &m2).unwrap();
    let (bad, _) = g.sign_only(&alice, 1, VisibleKind::Delete, Some(*mid2.as_bytes()));
    assert_eq!(code(g.w.svc.submit_message(&alice.session, &g.id, &bad)), ErrorCode::MissingPermission);
}

#[test]
fn restart_replays_and_reverifies_the_stored_log() {
    let g = with_guild();
    let alice = g.w.account(true);
    g.join(&alice);
    g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 1, 0, 1)).unwrap();
    let head = g.w.svc.guild_head(&g.id).unwrap();

    // A new service instance over the same store rebuilds the guild by re-verifying every event.
    let key = InstallationKey::generate().unwrap();
    let svc2 = GuildService::new(g.w.store.clone(), Arc::new(g.w.bus.clone()), g.w.dir.clone(), GuildServiceConfig { installation_key: key });
    assert_eq!(svc2.guild_head(&g.id).unwrap(), head);
    assert_eq!(svc2.viewers(&g.id, &g.channel).unwrap().len(), 2);
    assert_eq!(svc2.messages(&alice.session, &g.id, &g.channel, 0, 10).unwrap().len(), 1);
    assert_eq!(code(svc2.guild_head(&GuildId::new_v7())), ErrorCode::NotFound);
}

#[test]
fn guild_events_need_the_authors_own_session_and_a_fresh_clock() {
    let g = with_guild();
    let alice = g.w.account(true);
    g.join(&alice);
    // alice cannot submit an event signed by the owner, and a forged event is rejected by the validity rule.
    let o = g.owner_ref();
    let ev = GuildEvent::new(&o.dev, o.acct, g.w.svc.guild_head(&g.id).ok(), g.w.now(), EventBody::SettingsUpdate { meta: b"x".to_vec() }).encode();
    assert_eq!(code(g.w.svc.submit_guild_event(&alice.session, &g.id, &ev)), ErrorCode::Forbidden, "author is not the session");
    assert_eq!(code(g.submit(&alice, EventBody::Ban { target: o.acct })), ErrorCode::MissingPermission, "no permission");
    // A stale event (built on an old head) gets STATE_CONFLICT.
    let stale = GuildEvent::new(&o.dev, o.acct, Some(Head::new(0, [9; 32])), g.w.now(), EventBody::SettingsUpdate { meta: vec![] }).encode();
    assert_eq!(code(g.w.svc.submit_guild_event(&o.session, &g.id, &stale)), ErrorCode::StateConflict);
    // A client clock far from the server's is refused with the server's time attached.
    let skewed = GuildEvent::new(&o.dev, o.acct, g.w.svc.guild_head(&g.id).ok(), UtcMicros::from_unix_micros(g.w.now().as_unix_micros() + 600 * 1_000_000), EventBody::SettingsUpdate { meta: vec![] }).encode();
    let e = g.w.svc.submit_guild_event(&o.session, &g.id, &skewed).unwrap_err();
    assert_eq!(e.code, ErrorCode::ClockSkew);
    assert!(e.server_now.is_some());
}

#[test]
fn the_directory_refuses_untrusted_realms_bad_bindings_and_forks() {
    let w = world();
    let good = w.account(true);
    let events = |a: &Acct| a.log.events().iter().map(|e| e.encode()).collect::<Vec<_>>();

    // A realm that is not on the allowlist.
    let rogue_realm = SigningKey::generate().unwrap();
    let rogue_issuer = IssuerId::random();
    let acct = AccountRef::new(rogue_issuer, SubjectId::random());
    let ark = SigningKey::generate().unwrap();
    let log = AccountKeyLog::create(&ark, w.now());
    let binding = AccountBinding::issue(&rogue_realm, acct, log.genesis_hash()).encode();
    let ev: Vec<Vec<u8>> = log.events().iter().map(|e| e.encode()).collect();
    assert_eq!(w.dir.ingest(acct, &binding, &ev, None), Err(DirectoryError::UntrustedRealm));

    // A binding signed by the wrong key, or for a different log.
    let other = w.account(false);
    let swapped = AccountBinding::issue(&w.realm, good.acct, other.log.genesis_hash()).encode();
    assert_eq!(w.dir.ingest(good.acct, &swapped, &events(&good), None), Err(DirectoryError::BadBinding));
    let forged = AccountBinding::issue(&rogue_realm, good.acct, good.log.genesis_hash()).encode();
    assert!(w.dir.ingest(good.acct, &forged, &events(&good), None).is_err());

    // A log that forks from the pinned head, or is older than it.
    let mut fork = AccountKeyLog::from_events([good.log.events()[0].clone()]).unwrap();
    fork.record_recovery_used(&good.ark, w.now()).unwrap();
    assert_eq!(w.dir.ingest(good.acct, &good.binding, &fork.events().iter().map(|e| e.encode()).collect::<Vec<_>>(), None), Err(DirectoryError::Fork));
    let short = vec![good.log.events()[0].encode()];
    assert_eq!(w.dir.ingest(good.acct, &good.binding, &short, None), Err(DirectoryError::Behind));

    // Open policy: any realm except the ones denied. A realm is its address plus the key it first presented, and
    // that pair is then fixed.
    let realm = SigningKey::generate().unwrap();
    let address = "realm.example:7443";
    let issuer = IssuerId::from_address(address).unwrap();
    let acct = AccountRef::new(issuer, SubjectId::random());
    let ark = SigningKey::generate().unwrap();
    let log = AccountKeyLog::create(&ark, w.now());
    let evs: Vec<Vec<u8>> = log.events().iter().map(|e| e.encode()).collect();
    let binding = AccountBinding::issue(&realm, acct, log.genesis_hash()).encode();
    let clock = || Arc::new(move || UtcMicros::from_unix_micros(0)) as crate::Clock;
    let open = DeviceDirectory::new(RealmPolicy::Open { pinned: Default::default(), denied: Default::default() }, clock());
    assert!(open.ingest(acct, &binding, &evs, Some((address, &realm.verifying_key()))).is_ok(), "a realm nobody listed is accepted");
    let rogue = SigningKey::generate().unwrap();
    let swapped = AccountBinding::issue(&rogue, acct, log.genesis_hash()).encode();
    assert!(open.ingest(acct, &swapped, &evs, Some((address, &rogue.verifying_key()))).is_err(), "a second key for a pinned address is refused");
    let fresh = DeviceDirectory::new(RealmPolicy::Open { pinned: Default::default(), denied: Default::default() }, clock());
    assert!(fresh.introduce_realm("not a realm address", &realm.verifying_key()).is_err(), "an invalid address is refused");
    assert_eq!(fresh.introduce_realm(address, &realm.verifying_key()), Ok(issuer));
    assert!(fresh.introduce_realm(address, &rogue.verifying_key()).is_err(), "someone else claiming the same address with another key is refused");
    assert_eq!(fresh.introduce_realm(address, &realm.verifying_key()), Ok(issuer), "the same pair is welcome again");
    assert_eq!(fresh.realms().len(), 1);
    // A denied realm is refused outright, whatever it presents.
    let denying = DeviceDirectory::new(RealmPolicy::Open { pinned: Default::default(), denied: [issuer].into() }, clock());
    assert_eq!(denying.introduce_realm(address, &realm.verifying_key()), Err(DirectoryError::UntrustedRealm));
    assert_eq!(denying.ingest(acct, &binding, &evs, Some((address, &realm.verifying_key()))), Err(DirectoryError::UntrustedRealm));
    assert!(denying.realm_key(&issuer).is_none());
}

// ---- delivery (RFC 0001 section 19.4) ------------------------------------------------------

use cryptiom_delivery::{DeliveryError, DeliveryWorker, Dispatcher};
use cryptiom_storage::{Outbox, OutboxItem};
use std::sync::Mutex;

#[derive(Default)]
struct Recorder {
    sent: Mutex<Vec<(u64, Vec<AccountRef>)>>,
    fail: Mutex<bool>,
}

impl Dispatcher for Recorder {
    fn deliver(&self, item: &OutboxItem, recipients: &[AccountRef]) -> Result<(), DeliveryError> {
        if *self.fail.lock_or_recover() {
            return Err(DeliveryError::Dispatch("gateway unreachable".into()));
        }
        self.sent.lock_or_recover().push((item.channel_seq, recipients.to_vec()));
        Ok(())
    }
}

#[test]
fn delivery_recomputes_recipients_so_a_later_ban_still_applies() {
    let g = with_guild();
    let (alice, bob) = (g.w.account(true), g.w.account(true));
    g.join(&alice);
    g.join(&bob);
    g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 1, 0, 1)).unwrap();
    // Bob is banned AFTER the message was accepted but BEFORE it was delivered.
    g.submit(&g.owner_ref(), EventBody::Ban { target: bob.acct }).unwrap();

    let rec = Recorder::default();
    let worker = DeliveryWorker { outbox: &*g.w.store, audience: &g.w.svc, dispatcher: &rec, lease_secs: 30 };
    let report = worker.run_once(g.w.now().as_unix_micros(), 100).unwrap();
    assert_eq!(report.delivered, 1);
    assert_eq!(report.recomputed, 1, "the guild moved on after acceptance");
    let sent = rec.sent.lock_or_recover();
    assert!(sent[0].1.contains(&alice.acct) && sent[0].1.contains(&g.owner.acct));
    assert!(!sent[0].1.contains(&bob.acct), "a banned member is never delivered to");
}

#[test]
fn failed_deliveries_are_retried_and_then_dead_lettered_never_dropped() {
    let g = with_guild();
    let alice = g.w.account(true);
    g.join(&alice);
    g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 1, 0, 1)).unwrap();
    let rec = Recorder::default();
    *rec.fail.lock_or_recover() = true;
    let worker = DeliveryWorker { outbox: &*g.w.store, audience: &g.w.svc, dispatcher: &rec, lease_secs: 1 };
    let mut now = g.w.now().as_unix_micros();
    let (mut retried, mut dead) = (0, 0);
    for _ in 0..12 {
        let r = worker.run_once(now, 10).unwrap();
        (retried, dead) = (retried + r.retried, dead + r.dead_lettered);
        now += 2_000_000_000_000; // far enough for any backoff
    }
    assert_eq!((retried, dead), (9, 1), "nine retries, then the tenth failure dead-letters it");
    assert_eq!(g.w.store.dead_letters().unwrap().len(), 1);

    // Recovery: a later message succeeds, and nothing was silently dropped along the way.
    *rec.fail.lock_or_recover() = false;
    g.w.tick(2);
    g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 2, 1, 1)).unwrap();
    let r = worker.run_once(now, 10).unwrap();
    assert_eq!(r.delivered, 1);
    assert_eq!(rec.sent.lock_or_recover().len(), 1);
}

#[test]
fn an_unavailable_audience_fails_closed_instead_of_delivering_to_a_guess() {
    struct Down;
    impl cryptiom_delivery::Audience for Down {
        fn viewers(&self, _: &GuildId, _: &ChannelId) -> Result<Vec<AccountRef>, ProtocolError> {
            Err(ProtocolError::new(ErrorCode::Forbidden))
        }
        fn guild_seq(&self, _: &GuildId) -> Result<u64, ProtocolError> {
            Err(ProtocolError::new(ErrorCode::Forbidden))
        }
    }
    let g = with_guild();
    let alice = g.w.account(true);
    g.join(&alice);
    g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 1, 0, 1)).unwrap();
    let rec = Recorder::default();
    let report = DeliveryWorker { outbox: &*g.w.store, audience: &Down, dispatcher: &rec, lease_secs: 30 }.run_once(g.w.now().as_unix_micros(), 10).unwrap();
    assert_eq!((report.delivered, report.retried), (0, 1));
    assert!(rec.sent.lock_or_recover().is_empty());
}

// ---- channel epochs (RFC 0001 sections 10.3-10.5) -------------------------------------------

use cryptiom_group_keys::epoch::{ChannelEpochRecord, Recipients, ShardTarget};

fn shard_commit(g: &Guild, shard: u32, epoch: u64, tree: u8, ces: Option<[u8; 32]>) {
    g.submit(&g.owner_ref(), EventBody::ShardCommit { channel_id: g.channel, shard_id: shard, shard_epoch: epoch, tree_hash: [tree; 32], ces_commit: ces, root_key: None }).unwrap();
}

fn record(g: &Guild, who: &Acct, epoch: u64, shards: &[(u32, u64, u8)]) -> Vec<u8> {
    let targets = shards.iter().map(|(id, ep, tree)| ShardTarget { shard_id: *id, shard_epoch: *ep, tree_hash: [*tree; 32], recipients: Recipients::Root(hpke::generate_keypair().1) }).collect();
    let ces = ChannelEpochSecret::generate().unwrap();
    ChannelEpochRecord::build(&who.dev, who.acct, &ces, g.channel, epoch, g.w.now(), targets).unwrap().encode()
}

#[test]
fn channel_epoch_records_are_verified_ordered_first_wins_and_survive_a_restart() {
    let g = with_guild();
    let (alice, stranger) = (g.w.account(true), g.w.account(true));
    g.join(&alice);
    shard_commit(&g, 0, 1, 1, None);
    shard_commit(&g, 1, 1, 2, None);

    // A valid record from a member is accepted, advances the epoch, and is announced.
    let mut events = g.w.bus.subscribe();
    let ok = record(&g, &alice, 2, &[(0, 1, 1), (1, 1, 2)]);
    assert_eq!(g.w.svc.submit_channel_epoch(&alice.session, &g.id, &g.channel, &ok).unwrap(), 2);
    assert_eq!(g.w.svc.epochs().view(&g.id, &g.channel).unwrap().current, 2);
    let mut announced = false;
    while let Ok(e) = events.try_recv() {
        announced |= matches!(e, Event::ChannelEpochAdvanced { epoch: 2, .. });
    }
    assert!(announced);
    assert_eq!(g.w.svc.channel_epoch_record(&alice.session, &g.id, &g.channel, 2).unwrap(), ok, "stored verbatim");
    assert!(g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 1, 0, 2)).is_ok(), "messages under the new epoch are accepted");
    g.w.tick(1);
    assert!(g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 2, 1, 1)).is_ok(), "the previous epoch is accepted for the 5-minute grace period");

    // The same epoch again (first wins), an older epoch, and a record built on stale shard state are all conflicts.
    assert_eq!(code(g.w.svc.submit_channel_epoch(&alice.session, &g.id, &g.channel, &record(&g, &alice, 2, &[(0, 1, 1), (1, 1, 2)]))), ErrorCode::StateConflict);
    assert_eq!(code(g.w.svc.submit_channel_epoch(&alice.session, &g.id, &g.channel, &record(&g, &alice, 1, &[(0, 1, 1)]))), ErrorCode::StateConflict);
    assert_eq!(code(g.w.svc.submit_channel_epoch(&alice.session, &g.id, &g.channel, &record(&g, &alice, 3, &[(0, 1, 9)]))), ErrorCode::StateConflict, "tree hash does not match the signed shard_commit");
    assert_eq!(code(g.w.svc.submit_channel_epoch(&alice.session, &g.id, &g.channel, &record(&g, &alice, 3, &[(5, 1, 1)]))), ErrorCode::StateConflict, "unknown shard");
    assert_eq!(code(g.w.svc.submit_channel_epoch(&alice.session, &g.id, &g.channel, &record(&g, &alice, 3, &[]))), ErrorCode::Forbidden, "no shards");

    // Identity checks: someone who cannot view the channel, a record naming another distributor, a forged signature.
    assert_eq!(code(g.w.svc.submit_channel_epoch(&stranger.session, &g.id, &g.channel, &record(&g, &stranger, 3, &[(0, 1, 1)]))), ErrorCode::NotAMember);
    let by_owner = record(&g, &g.owner_ref(), 3, &[(0, 1, 1)]);
    assert_eq!(code(g.w.svc.submit_channel_epoch(&alice.session, &g.id, &g.channel, &by_owner)), ErrorCode::Forbidden, "alice cannot submit a record that names the owner");
    let mut forged = ChannelEpochRecord::decode(&record(&g, &alice, 3, &[(0, 1, 1)])).unwrap().encode();
    let n = forged.len();
    forged[n - 3] ^= 1;
    assert!(g.w.svc.submit_channel_epoch(&alice.session, &g.id, &g.channel, &forged).is_err());
    assert_eq!(code(g.w.svc.submit_channel_epoch(&alice.session, &g.id, &g.channel, b"junk")), ErrorCode::UnsupportedCriticalField);

    // A later epoch is fine, and a restarted server loads the latest stored epoch.
    let ok3 = record(&g, &alice, 3, &[(0, 1, 1), (1, 1, 2)]);
    assert_eq!(g.w.svc.submit_channel_epoch(&alice.session, &g.id, &g.channel, &ok3).unwrap(), 3);
    let svc2 = GuildService::new(g.w.store.clone(), Arc::new(g.w.bus.clone()), g.w.dir.clone(), GuildServiceConfig { installation_key: InstallationKey::generate().unwrap() });
    assert_eq!(svc2.latest_channel_epoch(&alice.session, &g.id, &g.channel).unwrap(), Some(3));
    assert!(svc2.channel_epoch_record(&alice.session, &g.id, &g.channel, 3).is_ok());
    assert_eq!(code(svc2.channel_epoch_record(&alice.session, &g.id, &g.channel, 9)), ErrorCode::NotFound);
}

#[test]
fn after_a_removal_nothing_is_accepted_under_the_old_epoch_until_a_new_one_is_published() {
    let g = with_guild();
    let (alice, bob) = (g.w.account(true), g.w.account(true));
    g.join(&alice);
    g.join(&bob);
    assert!(g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 1, 0, 1)).is_ok());

    // Bob is banned. Alice, a perfectly legitimate member, still cannot send under epoch 1: Bob holds its secret.
    g.submit(&g.owner_ref(), EventBody::Ban { target: bob.acct }).unwrap();
    g.w.tick(1);
    assert_eq!(code(g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 2, 1, 1))), ErrorCode::StaleEpoch, "the removed party must be excluded before anyone sends again");

    // A member commits the removal and the new epoch is published (single-shard: the shard_commit carries ces_commit).
    shard_commit(&g, 0, 2, 3, Some([9; 32]));
    g.w.tick(1);
    assert_eq!(g.w.svc.epochs().view(&g.id, &g.channel).unwrap().current, 2);
    assert!(g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 2, 1, 2)).is_ok(), "the new epoch works");
    g.w.tick(1);
    assert_eq!(code(g.w.svc.submit_message(&alice.session, &g.id, &g.encrypted(&alice, 3, 2, 1))), ErrorCode::StaleEpoch, "and the old epoch stays closed: no grace period after a removal");
}

// ---- voice and stage ----

fn call_channel(g: &Guild, kind: ChannelKind, user_limit: u32) -> ChannelId {
    let id = ChannelId::new_v7();
    let ch = Channel { id, meta: vec![], kind, overwrites: vec![], history: HistoryPolicy::Shareable, slow_mode_secs: 0, parent: None, position: 1, user_limit, nsfw: false, attached_to: None, expire_secs: 0 };
    g.submit(&g.owner_ref(), EventBody::ChannelUpsert { channel: ch }).unwrap();
    id
}

fn call_join(g: &Guild, who: &Acct, ch: ChannelId) -> Vec<u8> {
    cryptiom_voice::CallJoin::sign(&who.dev, g.id, ch, who.acct, g.w.now(), vec![1, 2, 3]).unwrap().encode()
}

#[test]
fn the_server_counts_a_call_from_the_first_person_in_until_the_last_one_out_and_says_who_is_live() {
    let g = with_guild();
    let (alice, bob) = (g.w.account(true), g.w.account(true));
    g.join(&alice);
    g.join(&bob);
    let vc = call_channel(&g, ChannelKind::Voice, 0);
    assert!(g.w.svc.voice().started(&g.id, &vc).is_none(), "no call, no start");
    g.w.svc.voice_join(&alice.session, &g.id, &vc, &call_join(&g, &alice, vc)).unwrap();
    let began = g.w.svc.voice().started(&g.id, &vc).expect("the first person starts the call");
    g.w.svc.voice_join(&bob.session, &g.id, &vc, &call_join(&g, &bob, vc)).unwrap();
    assert_eq!(g.w.svc.voice().started(&g.id, &vc), Some(began), "a second person does not restart it");
    // The first person leaving does not end a call that others are in.
    assert!(g.w.svc.voice_leave(&alice.session, &g.id).unwrap());
    assert_eq!(g.w.svc.voice().started(&g.id, &vc), Some(began));
    let roster = g.w.svc.voice_participants(&bob.session, &g.id, &vc).unwrap();
    assert!(roster.iter().all(|p| p.call_started_micros == began.as_unix_micros() && p.call_started_micros <= p.server_now_micros), "everyone is told the same start, and it is not in the future");
    g.w.svc.voice_update(&bob.session, &g.id, false, false, true, false, false).unwrap();
    assert!(g.w.svc.voice_participants(&bob.session, &g.id, &vc).unwrap().iter().any(|p| p.account == bob.acct && p.live), "live is the person's own word, shown to all");
    assert!(g.w.svc.voice_leave(&bob.session, &g.id).unwrap());
    assert!(g.w.svc.voice().started(&g.id, &vc).is_none(), "an empty call is over: the next one starts afresh");
}

#[test]
fn voice_channels_have_a_text_companion_and_joining_follows_the_permissions() {
    let g = with_guild();
    let (alice, bob) = (g.w.account(true), g.w.account(true));
    g.join(&alice);
    g.join(&bob);
    let vc = call_channel(&g, ChannelKind::Voice, 0);
    let companion = cryptiom_guild_state::companion_id(&vc);
    assert!(g.w.svc.viewable_channels(&g.id, &alice.acct).unwrap().contains(&companion), "the call's chat is a normal channel");

    let mut sub = g.w.bus.subscribe();
    let p = g.w.svc.voice_join(&alice.session, &g.id, &vc, &call_join(&g, &alice, vc)).unwrap();
    assert_eq!(p.len(), 1);
    assert!(p[0].speaker);
    assert!(matches!(sub.try_recv(), Ok(Event::VoiceStateChanged { present: true, .. })));

    // A call-join for another channel or by another device is refused.
    assert_eq!(code(g.w.svc.voice_join(&bob.session, &g.id, &vc, &call_join(&g, &alice, vc))), ErrorCode::Forbidden);
    let text = g.channel;
    assert_eq!(code(g.w.svc.voice_join(&bob.session, &g.id, &text, &call_join(&g, &bob, text))), ErrorCode::Forbidden, "not a call channel");

    g.w.svc.voice_join(&bob.session, &g.id, &vc, &call_join(&g, &bob, vc)).unwrap();
    assert_eq!(g.w.svc.voice_participants(&alice.session, &g.id, &vc).unwrap().len(), 2);
    g.w.svc.voice_update(&bob.session, &g.id, true, false, false, false, false).unwrap();
    assert!(g.w.svc.voice_participants(&alice.session, &g.id, &vc).unwrap().iter().any(|p| p.account == bob.acct && p.muted));
    assert!(g.w.svc.voice_leave(&bob.session, &g.id).unwrap());
    assert!(!g.w.svc.voice_leave(&bob.session, &g.id).unwrap());
}

#[test]
fn user_limit_auto_move_and_removal_clear_presence() {
    let g = with_guild();
    let (alice, bob) = (g.w.account(true), g.w.account(true));
    g.join(&alice);
    g.join(&bob);
    let small = call_channel(&g, ChannelKind::Voice, 1);
    let other = call_channel(&g, ChannelKind::Voice, 0);
    g.w.svc.voice_join(&alice.session, &g.id, &small, &call_join(&g, &alice, small)).unwrap();
    g.w.svc.voice_join(&alice.session, &g.id, &small, &call_join(&g, &alice, small)).unwrap(); // rejoin ok
    assert_eq!(code(g.w.svc.voice_join(&bob.session, &g.id, &small, &call_join(&g, &bob, small))), ErrorCode::Forbidden, "full");

    // One call per guild: joining another leaves the first.
    g.w.svc.voice_join(&alice.session, &g.id, &other, &call_join(&g, &alice, other)).unwrap();
    assert!(g.w.svc.voice_participants(&bob.session, &g.id, &small).unwrap().is_empty());

    g.w.svc.voice_join(&bob.session, &g.id, &other, &call_join(&g, &bob, other)).unwrap();
    g.submit(&g.owner_ref(), EventBody::Ban { target: bob.acct }).unwrap();
    assert_eq!(g.w.svc.voice_participants(&alice.session, &g.id, &other).unwrap().len(), 1, "a ban removes them from the call");

    // Silent participants time out.
    g.w.tick(121);
    assert_eq!(g.w.svc.sweep_voice(), 1);
}

#[test]
fn a_device_that_stops_sending_heartbeats_leaves_the_call_and_one_that_keeps_sending_stays() {
    let g = with_guild();
    let (alice, bob) = (g.w.account(true), g.w.account(true));
    g.join(&alice);
    g.join(&bob);
    let vc = call_channel(&g, ChannelKind::Voice, 0);
    g.w.svc.voice_join(&alice.session, &g.id, &vc, &call_join(&g, &alice, vc)).unwrap();
    g.w.svc.voice_join(&bob.session, &g.id, &vc, &call_join(&g, &bob, vc)).unwrap();
    // Alice keeps sending a heartbeat on time; Bob's app was closed and sends none.
    let beat = cryptiom_constants::backend::guild_service::voice::HEARTBEAT_SECS as i64;
    for _ in 0..3 {
        g.w.tick(beat);
        g.w.svc.voice_heartbeat(&alice.session, &g.id).unwrap();
        assert_eq!(g.w.svc.sweep_voice(), 0, "nobody has been silent for longer than three heartbeats yet");
    }
    g.w.tick(beat);
    g.w.svc.voice_heartbeat(&alice.session, &g.id).unwrap();
    assert_eq!(g.w.svc.sweep_voice(), 1, "four heartbeats without one from Bob: he is dropped");
    let left: Vec<_> = g.w.svc.voice_participants(&alice.session, &g.id, &vc).unwrap().iter().map(|p| p.account).collect();
    assert_eq!(left, vec![alice.acct], "and only Alice is in the list");
    assert_eq!(code(g.w.svc.voice_heartbeat(&bob.session, &g.id)), ErrorCode::NotFound, "a device that was dropped is told it is not in a call");
}

#[test]
fn stage_audience_raise_hands_and_moderators_promote() {
    let g = with_guild();
    let (alice, bob) = (g.w.account(true), g.w.account(true));
    g.join(&alice);
    g.join(&bob);
    let st = call_channel(&g, ChannelKind::Stage, 0);
    let o = g.owner.session;
    g.w.svc.voice_join(&o, &g.id, &st, &call_join(&g, &g.owner, st)).unwrap();
    let p = g.w.svc.voice_join(&alice.session, &g.id, &st, &call_join(&g, &alice, st)).unwrap();
    assert!(!p.iter().find(|p| p.account == alice.acct).unwrap().speaker, "the audience listens");
    assert!(p.iter().find(|p| p.account == g.owner.acct).unwrap().speaker, "moderators speak");

    g.w.svc.stage_raise_hand(&alice.session, &g.id, &st, true).unwrap();
    assert!(g.w.svc.voice_participants(&o, &g.id, &st).unwrap().iter().any(|p| p.account == alice.acct && p.hand_raised));
    assert_eq!(code(g.w.svc.stage_set_speaker(&alice.session, &g.id, &st, &alice.acct, true)), ErrorCode::Forbidden, "can't self-promote");
    g.w.svc.stage_set_speaker(&o, &g.id, &st, &alice.acct, true).unwrap();
    let p = g.w.svc.voice_participants(&o, &g.id, &st).unwrap();
    assert!(p.iter().any(|p| p.account == alice.acct && p.speaker && !p.hand_raised));
    g.w.svc.stage_set_speaker(&alice.session, &g.id, &st, &alice.acct, false).unwrap();
    assert_eq!(code(g.w.svc.stage_set_speaker(&o, &g.id, &st, &bob.acct, true)), ErrorCode::NotFound, "bob is not on the stage");
}

#[test]
fn the_guild_server_grants_relay_tickets_only_to_people_in_the_call() {
    use cryptiom_voice::relay::{Inbound, MediaClient, Relay, RelayConfig};
    let g = with_guild();
    let (alice, bob) = (g.w.account(true), g.w.account(true));
    g.join(&alice);
    g.join(&bob);
    let st = call_channel(&g, ChannelKind::Stage, 0);
    let vc = call_channel(&g, ChannelKind::Voice, 0);
    let (relay_sk, relay_pk) = hpke::generate_keypair();
    // No relay configured: refused with a clear error.
    assert_eq!(code(g.w.svc.voice_media_grant(&alice.session, &g.id, &vc)), ErrorCode::NotFound);
    g.w.svc.enable_media_relay(MediaRelayInfo { address: "relay.example:7000".into(), public_key: relay_pk });
    assert_eq!(code(g.w.svc.voice_media_grant(&alice.session, &g.id, &vc)), ErrorCode::Forbidden, "not in the call yet");

    g.w.svc.voice_join(&alice.session, &g.id, &vc, &call_join(&g, &alice, vc)).unwrap();
    g.w.svc.voice_join(&bob.session, &g.id, &vc, &call_join(&g, &bob, vc)).unwrap();
    let (ga, gb) = (g.w.svc.voice_media_grant(&alice.session, &g.id, &vc).unwrap(), g.w.svc.voice_media_grant(&bob.session, &g.id, &vc).unwrap());
    assert_eq!(ga.relay_address, "relay.example:7000");
    assert_ne!(ga.participant, gb.participant, "each person has their own slot");
    let slots: Vec<u32> = g.w.svc.voice_participants(&alice.session, &g.id, &vc).unwrap().iter().map(|p| p.slot).collect();
    assert!(slots.contains(&ga.participant) && slots.contains(&gb.participant), "the roster tells everyone whose slot is whose");

    // The relay trusts this guild server's installation key and nobody else's.
    let mut relay = Relay::new(RelayConfig::default(), relay_sk, vec![g.w.svc.installation_public_key()]);
    let now = g.w.now();
    let (aa, ba): (std::net::SocketAddr, std::net::SocketAddr) = ("198.51.100.1:1000".parse().unwrap(), "198.51.100.2:2000".parse().unwrap());
    let mut ca = MediaClient::new(ga.participant, &ga.session_key, ga.ticket.clone());
    let mut cb = MediaClient::new(gb.participant, &gb.session_key, gb.ticket.clone());
    assert_eq!(relay.handle(now, aa, &ca.hello()).len(), 1);
    assert_eq!(relay.handle(now, ba, &cb.hello()).len(), 1);
    let out = relay.handle(now, aa, &ca.media(b"sframe bytes").unwrap());
    assert_eq!(out.len(), 1);
    assert_eq!(cb.open(&out[0].bytes).unwrap(), Inbound::Media { from: ga.participant, payload: b"sframe bytes".to_vec() });

    // A stage audience member may listen but not transmit.
    g.w.svc.voice_join(&g.owner.session, &g.id, &st, &call_join(&g, &g.owner, st)).unwrap();
    let guest = g.w.account(true);
    g.join(&guest);
    g.w.svc.voice_join(&guest.session, &g.id, &st, &call_join(&g, &guest, st)).unwrap();
    let (go, gg) = (g.w.svc.voice_media_grant(&g.owner.session, &g.id, &st).unwrap(), g.w.svc.voice_media_grant(&guest.session, &g.id, &st).unwrap());
    let (oa, xa): (std::net::SocketAddr, std::net::SocketAddr) = ("198.51.100.3:3000".parse().unwrap(), "198.51.100.4:4000".parse().unwrap());
    let mut co = MediaClient::new(go.participant, &go.session_key, go.ticket.clone());
    let mut cg = MediaClient::new(gg.participant, &gg.session_key, gg.ticket.clone());
    relay.handle(now, oa, &co.hello());
    relay.handle(now, xa, &cg.hello());
    assert!(relay.handle(now, xa, &cg.media(b"unmute me").unwrap()).is_empty(), "the audience cannot transmit");
    assert_eq!(relay.handle(now, oa, &co.media(b"welcome").unwrap()).len(), 1, "but hears the speaker");

    // A ticket from a server the relay does not trust is useless.
    let mut stranger = Relay::new(RelayConfig::default(), hpke::generate_keypair().0, vec![SigningKey::generate().unwrap().verifying_key()]);
    assert!(stranger.handle(now, aa, &ca.hello()).is_empty());
}

#[test]
fn sealed_call_keys_reach_only_devices_in_the_call_and_vanish_when_a_device_leaves() {
    let g = with_guild();
    let (alice, bob, carol) = (g.w.account(true), g.w.account(true), g.w.account(true));
    for p in [&alice, &bob, &carol] {
        g.join(p);
    }
    let vc = call_channel(&g, ChannelKind::Voice, 0);
    // Not in the call yet: cannot post or read.
    assert_eq!(code(g.w.svc.voice_post_keys(&alice.session, &g.id, &vc, vec![(bob.session.device, vec![1])])), ErrorCode::Forbidden);
    assert_eq!(code(g.w.svc.voice_keys(&alice.session, &g.id, &vc, 0)), ErrorCode::Forbidden);

    g.w.svc.voice_join(&alice.session, &g.id, &vc, &call_join(&g, &alice, vc)).unwrap();
    g.w.svc.voice_join(&bob.session, &g.id, &vc, &call_join(&g, &bob, vc)).unwrap();

    // Carol is in the guild and can see the channel but is not in the call: a key addressed to her goes nowhere.
    g.w.svc.voice_post_keys(&alice.session, &g.id, &vc, vec![(bob.session.device, b"for bob".to_vec()), (carol.session.device, b"for carol".to_vec())]).unwrap();
    let got = g.w.svc.voice_keys(&bob.session, &g.id, &vc, 0).unwrap();
    assert_eq!(got.iter().map(|(_, b)| b.as_slice()).collect::<Vec<_>>(), vec![b"for bob".as_slice()]);
    assert_eq!(code(g.w.svc.voice_keys(&carol.session, &g.id, &vc, 0)), ErrorCode::Forbidden, "carol cannot read the mailbox either");
    assert!(g.w.svc.voice_keys(&alice.session, &g.id, &vc, 0).unwrap().is_empty(), "nobody else's mail is visible to alice");
    assert!(g.w.svc.voice_keys(&bob.session, &g.id, &vc, got[0].0).unwrap().is_empty(), "the cursor skips what was read");

    // Bad sizes are refused.
    assert_eq!(code(g.w.svc.voice_post_keys(&alice.session, &g.id, &vc, vec![(bob.session.device, vec![])])), ErrorCode::Forbidden);
    assert_eq!(code(g.w.svc.voice_post_keys(&alice.session, &g.id, &vc, vec![(bob.session.device, vec![0; 2000])])), ErrorCode::Forbidden);

    // Leaving clears what was waiting; coming back starts empty.
    assert!(g.w.svc.voice_leave(&bob.session, &g.id).unwrap());
    g.w.svc.voice_join(&bob.session, &g.id, &vc, &call_join(&g, &bob, vc)).unwrap();
    assert!(g.w.svc.voice_keys(&bob.session, &g.id, &vc, 0).unwrap().is_empty(), "keys sent to an earlier visit are gone");
}

#[test]
fn moderators_mute_deafen_and_move_and_the_relay_is_what_holds_them_to_it() {
    use cryptiom_voice::relay::{Inbound, MediaClient, Relay, RelayConfig};
    let g = with_guild();
    let (alice, bob, carol) = (g.w.account(true), g.w.account(true), g.w.account(true));
    for p in [&alice, &bob, &carol] {
        g.join(p);
    }
    let vc = call_channel(&g, ChannelKind::Voice, 0);
    let other = call_channel(&g, ChannelKind::Voice, 0);
    // Alice is a moderator; carol has a role that outranks her but gives nothing; bob is ordinary.
    let mods = cryptiom_guild_state::Role { id: [31; 16], meta: vec![], permissions: Permissions::DEFAULT_EVERYONE | Permissions::MUTE_MEMBERS | Permissions::DEAFEN_MEMBERS | Permissions::MOVE_MEMBERS, position: 5, flags: 0 };
    let loud = cryptiom_guild_state::Role { id: [32; 16], meta: vec![], permissions: Permissions::DEFAULT_EVERYONE | Permissions::PRIORITY_SPEAKER, position: 9, flags: 0 };
    g.submit(&g.owner_ref(), EventBody::RoleUpsert { role: mods.clone() }).unwrap();
    g.submit(&g.owner_ref(), EventBody::RoleUpsert { role: loud.clone() }).unwrap();
    g.submit(&g.owner_ref(), EventBody::RoleAssign { target: alice.acct, role_id: mods.id }).unwrap();
    g.submit(&g.owner_ref(), EventBody::RoleAssign { target: carol.acct, role_id: loud.id }).unwrap();

    let (relay_sk, relay_pk) = hpke::generate_keypair();
    g.w.svc.enable_media_relay(MediaRelayInfo { address: "relay.example:7000".into(), public_key: relay_pk });
    let mut relay = Relay::new(RelayConfig::default(), relay_sk, vec![g.w.svc.installation_public_key()]);
    for p in [&alice, &bob, &carol] {
        g.w.svc.voice_join(&p.session, &g.id, &vc, &call_join(&g, p, vc)).unwrap();
    }
    // Priority speaking is a tool that is asked for, not the default: carol may, and has not asked yet.
    let roster = g.w.svc.voice_participants(&alice.session, &g.id, &vc).unwrap();
    assert!(!roster.iter().find(|p| p.account == carol.acct).unwrap().priority, "holding the permission is not asking for it");
    g.w.svc.voice_update(&carol.session, &g.id, false, false, false, true, false).unwrap();
    let roster = g.w.svc.voice_participants(&alice.session, &g.id, &vc).unwrap();
    assert!(roster.iter().find(|p| p.account == carol.acct).unwrap().priority, "the server marks who holds priority speaker and asked for it");
    assert!(!roster.iter().find(|p| p.account == bob.acct).unwrap().priority);

    // Without the permission nothing happens; with it, only to people who rank lower; never the owner.
    use crate::VoiceAction as A;
    assert_eq!(code(g.w.svc.voice_moderate(&bob.session, &g.id, &vc, &alice.acct, A::Mute(true))), ErrorCode::Forbidden, "no permission");
    assert_eq!(code(g.w.svc.voice_moderate(&alice.session, &g.id, &vc, &carol.acct, A::Mute(true))), ErrorCode::Forbidden, "carol outranks alice");
    assert_eq!(code(g.w.svc.voice_moderate(&alice.session, &g.id, &vc, &g.owner.acct, A::Mute(true))), ErrorCode::Forbidden, "never the owner");

    // Mute: bob's ticket no longer lets him transmit, whatever his own client does.
    let now = g.w.now();
    let addrs: Vec<std::net::SocketAddr> = (1..=3).map(|n| format!("198.51.100.{n}:{}", 1000 * n).parse().unwrap()).collect();
    let before = g.w.svc.voice_media_grant(&bob.session, &g.id, &vc).unwrap();
    let mut cb = MediaClient::new(before.participant, &before.session_key, before.ticket.clone());
    let ga = g.w.svc.voice_media_grant(&alice.session, &g.id, &vc).unwrap();
    let mut ca = MediaClient::new(ga.participant, &ga.session_key, ga.ticket.clone());
    relay.handle(now, addrs[0], &ca.hello());
    relay.handle(now, addrs[1], &cb.hello());
    assert_eq!(relay.handle(now, addrs[1], &cb.media(b"hi").unwrap()).len(), 1, "bob is heard before");
    g.w.svc.voice_moderate(&alice.session, &g.id, &vc, &bob.acct, A::Mute(true)).unwrap();
    assert!(g.w.svc.voice_participants(&alice.session, &g.id, &vc).unwrap().iter().find(|p| p.account == bob.acct).unwrap().server_muted);
    let renewed = g.w.svc.voice_media_grant(&bob.session, &g.id, &vc).unwrap();
    let mut cb2 = MediaClient::new(renewed.participant, &renewed.session_key, renewed.ticket.clone());
    relay.handle(now, addrs[1], &cb2.hello());
    assert!(relay.handle(now, addrs[1], &cb2.media(b"still talking").unwrap()).is_empty(), "the relay drops what a muted member sends");
    g.w.svc.voice_moderate(&alice.session, &g.id, &vc, &bob.acct, A::Mute(false)).unwrap();
    assert!(!g.w.svc.voice_participants(&alice.session, &g.id, &vc).unwrap().iter().find(|p| p.account == bob.acct).unwrap().server_muted);

    // Deafen: the relay forwards nothing to him.
    g.w.svc.voice_moderate(&alice.session, &g.id, &vc, &bob.acct, A::Deafen(true)).unwrap();
    let deaf = g.w.svc.voice_media_grant(&bob.session, &g.id, &vc).unwrap();
    let mut cd = MediaClient::new(deaf.participant, &deaf.session_key, deaf.ticket.clone());
    relay.handle(now, addrs[1], &cd.hello());
    let gc = g.w.svc.voice_media_grant(&carol.session, &g.id, &vc).unwrap();
    let mut cc = MediaClient::new(gc.participant, &gc.session_key, gc.ticket.clone());
    relay.handle(now, addrs[2], &cc.hello());
    let out = relay.handle(now, addrs[0], &ca.media(b"anyone there?").unwrap());
    assert_eq!(out.len(), 1, "carol hears alice");
    assert_eq!(out[0].to, addrs[2], "and nothing is forwarded to the deafened member");
    assert!(matches!(cc.open(&out[0].bytes), Ok(Inbound::Media { .. })));
    let _ = &mut cd;

    // Move: he is taken out of this call and told where he was sent (once).
    assert_eq!(code(g.w.svc.voice_moderate(&alice.session, &g.id, &vc, &bob.acct, A::Move(vc))), ErrorCode::Forbidden, "not to where he already is");
    g.w.svc.voice_moderate(&alice.session, &g.id, &vc, &bob.acct, A::Move(other)).unwrap();
    assert!(!g.w.svc.voice_participants(&alice.session, &g.id, &vc).unwrap().iter().any(|p| p.account == bob.acct));
    assert_eq!(g.w.svc.voice_moved(&bob.session, &g.id).unwrap(), Some(other));
    assert_eq!(g.w.svc.voice_moved(&bob.session, &g.id).unwrap(), None, "asking clears it");
    assert_eq!(code(g.w.svc.voice_moderate(&alice.session, &g.id, &vc, &bob.acct, A::Mute(true))), ErrorCode::NotFound, "no longer here");
}

#[test]
fn a_camera_goes_on_only_where_the_channel_allows_video_and_is_shown_as_the_persons_own_word() {
    let g = with_guild();
    let (alice, bob) = (g.w.account(true), g.w.account(true));
    g.join(&alice);
    g.join(&bob);
    let open = call_channel(&g, ChannelKind::Voice, 0);
    // A second channel where everyone is refused cameras.
    let no_cameras = ChannelId::new_v7();
    let ch = Channel { id: no_cameras, meta: vec![], kind: ChannelKind::Voice, overwrites: vec![cryptiom_guild_state::Overwrite { target: cryptiom_guild_state::OverwriteTarget::Everyone, allow: Permissions::empty(), deny: Permissions::VIDEO }], history: HistoryPolicy::Shareable, slow_mode_secs: 0, parent: None, position: 2, user_limit: 0, nsfw: false, attached_to: None, expire_secs: 0 };
    g.submit(&g.owner_ref(), EventBody::ChannelUpsert { channel: ch }).unwrap();

    g.w.svc.voice_join(&alice.session, &g.id, &open, &call_join(&g, &alice, open)).unwrap();
    g.w.svc.voice_update(&alice.session, &g.id, false, false, false, false, true).unwrap();
    assert!(g.w.svc.voice_participants(&alice.session, &g.id, &open).unwrap().iter().any(|p| p.camera && !p.live), "allowed here, and that is a camera, not the LIVE mark");

    g.w.svc.voice_join(&bob.session, &g.id, &no_cameras, &call_join(&g, &bob, no_cameras)).unwrap();
    assert_eq!(code(g.w.svc.voice_update(&bob.session, &g.id, false, false, false, false, true)), ErrorCode::Forbidden, "refused where video is denied");
    assert!(g.w.svc.voice_participants(&bob.session, &g.id, &no_cameras).unwrap().iter().all(|p| !p.camera), "and not shown as on");
    // Going live is its own thing: it needs no camera, and a channel that does not allow cameras does not stop it.
    g.w.svc.voice_update(&bob.session, &g.id, false, false, true, false, false).unwrap();
    assert!(g.w.svc.voice_participants(&bob.session, &g.id, &no_cameras).unwrap().iter().any(|p| p.live && !p.camera));
    g.w.svc.voice_update(&bob.session, &g.id, true, false, false, false, false).unwrap();
}

mod moving_tests;
mod expiry_tests;

//! Direct messages between identity servers.

use cryptiom_dm::{DmEnvelope, RelayFrame};
use cryptiom_server_trust::InstallationKey;
use cryptiom_storage::DmPolicy;

use super::dm::{Federation, Federator, PeerDirectory, RelayResult, SendStatus};
use super::*;

/// Two or more realms wired together in memory.
#[derive(Default)]
struct Net {
    realms: Mutex<HashMap<IssuerId, Arc<IdentityService<SqliteStore>>>>,
    keys: Mutex<HashMap<IssuerId, VerifyingKey>>,
    down: Mutex<std::collections::HashSet<IssuerId>>,
    frames: Mutex<Vec<(IssuerId, Vec<u8>)>>,
}

struct Link(Arc<Net>);

impl PeerDirectory for Link {
    fn installation_key(&self, realm: &IssuerId) -> Option<VerifyingKey> {
        self.0.keys.lock_or_recover().get(realm).copied()
    }
}

impl Federator for Link {
    fn knows(&self, realm: &IssuerId) -> bool {
        self.0.realms.lock_or_recover().contains_key(realm)
    }

    fn relay(&self, realm: &IssuerId, frame: &[u8]) -> RelayResult {
        self.0.frames.lock_or_recover().push((*realm, frame.to_vec()));
        if self.0.down.lock_or_recover().contains(realm) {
            return RelayResult::Retry("connection refused".into());
        }
        let svc = self.0.realms.lock_or_recover().get(realm).cloned().unwrap();
        match svc.dm_receive_relay(frame) {
            Ok(()) => RelayResult::Delivered,
            Err(e) if matches!(e.code, ErrorCode::RateLimited) => RelayResult::Retry(e.to_string()),
            Err(e) => RelayResult::Rejected(e.to_string()),
        }
    }
}

/// Joins `fixtures` into one network; every realm is configured to relay.
fn network(fixtures: &[&Fixture]) -> Arc<Net> {
    let net = Arc::new(Net::default());
    for f in fixtures {
        let key = InstallationKey::generate().unwrap();
        net.keys.lock_or_recover().insert(f.svc.issuer(), key.public());
        net.realms.lock_or_recover().insert(f.svc.issuer(), f.svc.clone());
        f.svc.enable_federation(Federation { installation_key: key, peers: Arc::new(Link(net.clone())), out: Arc::new(Link(net.clone())) });
    }
    net
}

fn user(f: &Fixture, handle: &str) -> (Client, Token) {
    let c = register(f, handle, Some(b"welcome"), None).unwrap();
    let t = c.login(f).unwrap().1.access;
    (c, t)
}

fn env(f: &Fixture, from: &Client, to: &AccountRef, text: &str) -> Vec<u8> {
    DmEnvelope::sign(&from.dev, from.account, *to, f.now(), text.as_bytes().to_vec()).unwrap().encode()
}

fn texts(items: &[cryptiom_storage::DmItem]) -> Vec<String> {
    items.iter().map(|i| String::from_utf8(DmEnvelope::decode(&i.envelope).unwrap().payload).unwrap()).collect()
}

fn tick_all(fs: &[&Fixture], secs: i64) {
    for f in fs {
        f.tick(secs);
    }
}

#[test]
fn strangers_become_requests_and_accepting_moves_them_into_the_inbox() {
    let f = invite_only();
    f.svc.create_realm_invite(b"two", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 5).unwrap();
    let (alice, at) = user(&f, "alice");
    let bob = register(&f, "bob", Some(b"two"), None).unwrap();
    let bt = bob.login(&f).unwrap().1.access;

    let hello = env(&f, &alice, &bob.account, "hello bob");
    assert_eq!(f.svc.dm_send(&at, &hello).unwrap(), SendStatus::Delivered);
    assert_eq!(f.svc.dm_send(&at, &hello).unwrap(), SendStatus::Delivered, "a retry is idempotent");
    assert!(f.svc.dm_inbox(&bt, 0, 50).unwrap().is_empty(), "a stranger is not in the inbox");
    let req = f.svc.dm_requests(&bt, 0, 50).unwrap();
    assert_eq!(texts(&req), ["hello bob"]);
    // What the recipient's client gets verifies against the sender's device key.
    DmEnvelope::decode(&req[0].envelope).unwrap().verify(&alice.dev.verifying_key()).unwrap();

    assert_eq!(f.svc.dm_accept(&bt, &alice.account).unwrap(), 1);
    assert_eq!(texts(&f.svc.dm_inbox(&bt, 0, 50).unwrap()), ["hello bob"]);
    f.svc.dm_send(&at, &env(&f, &alice, &bob.account, "second")).unwrap();
    assert_eq!(texts(&f.svc.dm_inbox(&bt, 1, 50).unwrap()), ["second"], "accepted contacts go straight to the inbox");
    assert_eq!(f.svc.dm_purge(&bt, 2).unwrap(), 2);
    assert!(f.svc.dm_inbox(&bt, 0, 50).unwrap().is_empty());
}

#[test]
fn policies_blocks_and_limits() {
    let f = invite_only();
    f.svc.create_realm_invite(b"more", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 10).unwrap();
    let (alice, at) = user(&f, "alice");
    let bob = register(&f, "bob", Some(b"more"), None).unwrap();
    let bt = bob.login(&f).unwrap().1.access;

    // Closed: silently refused, and the sender cannot tell.
    f.svc.dm_set_policy(&bt, DmPolicy::Closed).unwrap();
    assert_eq!(f.svc.dm_send(&at, &env(&f, &alice, &bob.account, "knock")).unwrap(), SendStatus::Delivered);
    assert!(f.svc.dm_requests(&bt, 0, 9).unwrap().is_empty() && f.svc.dm_inbox(&bt, 0, 9).unwrap().is_empty());
    // Open: straight to the inbox.
    f.svc.dm_set_policy(&bt, DmPolicy::Open).unwrap();
    f.svc.dm_send(&at, &env(&f, &alice, &bob.account, "open door")).unwrap();
    assert_eq!(texts(&f.svc.dm_inbox(&bt, 0, 9).unwrap()), ["open door"]);
    // Blocked: pending requests discarded, and a sender who tries is told they are blocked.
    f.svc.dm_set_policy(&bt, DmPolicy::Requests).unwrap();
    f.svc.dm_block(&bt, &alice.account).unwrap();
    assert_eq!(f.svc.dm_blocked(&bt).unwrap(), vec![alice.account]);
    let refused = f.svc.dm_send(&at, &env(&f, &alice, &bob.account, "still there?")).unwrap_err();
    assert_eq!(refused.code, ErrorCode::Forbidden);
    assert!(refused.message.unwrap_or_default().contains("blocked you"), "the sender is told why");
    assert_eq!(texts(&f.svc.dm_inbox(&bt, 0, 9).unwrap()), ["open door"], "nothing new arrived");
    f.svc.dm_unblock(&bt, &alice.account).unwrap();
    f.svc.dm_send(&at, &env(&f, &alice, &bob.account, "back")).unwrap();
    assert_eq!(texts(&f.svc.dm_requests(&bt, 0, 9).unwrap()), ["back"], "unblocking makes them a stranger again");

    // A stranger cannot fill the request box: 5 per sender.
    for i in 0..4 {
        f.svc.dm_send(&at, &env(&f, &alice, &bob.account, &format!("m{i}"))).unwrap();
    }
    assert_eq!(code(f.svc.dm_send(&at, &env(&f, &alice, &bob.account, "one too many"))), ErrorCode::RateLimited);

    // Note to self reaches your own inbox (how your other devices see what you sent).
    f.svc.dm_send(&at, &env(&f, &alice, &alice.account, "note")).unwrap();
    assert_eq!(texts(&f.svc.dm_inbox(&at, 0, 9).unwrap()), ["note"]);
}

#[test]
fn only_the_signed_in_device_can_send_as_itself() {
    let f = invite_only();
    f.svc.create_realm_invite(b"x", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 5).unwrap();
    let (alice, at) = user(&f, "alice");
    let bob = register(&f, "bob", Some(b"x"), None).unwrap();
    let sign_as = |sender: AccountRef, key: &SigningKey, at_time: UtcMicros| DmEnvelope::sign(key, sender, bob.account, at_time, b"hi".to_vec()).unwrap().encode();

    assert_eq!(code(f.svc.dm_send(&at, &sign_as(bob.account, &alice.dev, f.now()))), ErrorCode::Forbidden, "another sender");
    assert_eq!(code(f.svc.dm_send(&at, &sign_as(alice.account, &SigningKey::generate().unwrap(), f.now()))), ErrorCode::Forbidden, "another device");
    assert_eq!(code(f.svc.dm_send(&at, &sign_as(alice.account, &alice.dev, UtcMicros::from_unix_micros(f.now().as_unix_micros() - 10 * 60 * 1_000_000)))), ErrorCode::ClockSkew, "stale");
    let mut forged = DmEnvelope::decode(&sign_as(alice.account, &alice.dev, f.now())).unwrap();
    forged.payload = b"edited".to_vec();
    assert_eq!(code(f.svc.dm_send(&at, &forged.encode())), ErrorCode::InvalidSignature, "payload swapped after signing");
    assert_eq!(code(f.svc.dm_send(&Token([0; 32]), &sign_as(alice.account, &alice.dev, f.now()))), ErrorCode::InvalidSession);
    assert_eq!(code(f.svc.dm_send(&at, &sign_as(alice.account, &alice.dev, f.now()).iter().map(|b| b ^ 1).collect::<Vec<_>>())), ErrorCode::Forbidden, "garbage");
    // Not federated, and not a local account.
    let stranger = AccountRef::new(IssuerId::random(), SubjectId::random());
    assert_eq!(code(f.svc.dm_send(&at, &env(&f, &alice, &stranger, "x"))), ErrorCode::Forbidden);
    let ghost = AccountRef::new(f.svc.issuer(), SubjectId::random());
    assert_eq!(code(f.svc.dm_send(&at, &env(&f, &alice, &ghost, "x"))), ErrorCode::NotFound);
}

#[test]
fn a_message_crosses_from_one_identity_server_to_another() {
    let (fa, fb) = (invite_only(), invite_only());
    let net = network(&[&fa, &fb]);
    let (alice, at) = user(&fa, "alice");
    let (bob, bt) = user(&fb, "bob");

    let hello = env(&fa, &alice, &bob.account, "hi from another server");
    assert_eq!(fa.svc.dm_send(&at, &hello).unwrap(), SendStatus::Queued);
    assert_eq!(fa.svc.pump_outbound().delivered, 0, "already relayed when it was sent");
    {
        let frames = net.frames.lock_or_recover();
        assert_eq!(frames.len(), 1, "exactly one relay");
        assert_eq!(frames[0].0, fb.svc.issuer());
    }
    // It lives in Bob's realm only.
    assert_eq!(texts(&fb.svc.dm_requests(&bt, 0, 9).unwrap()), ["hi from another server"]);
    assert!(fa.svc.dm_requests(&at, 0, 9).unwrap().is_empty());
    let got = fb.svc.dm_requests(&bt, 0, 9).unwrap();
    assert_eq!(got[0].sender, alice.account);
    // Bob's client checks the sender's device against Alice's key log fetched from her realm.
    let (_, events, _) = fa.svc.account_log(&alice.account).unwrap();
    let log = AccountKeyLog::from_events(events.iter().map(|e| LogEvent::decode(e).unwrap())).unwrap();
    let signed = DmEnvelope::decode(&got[0].envelope).unwrap();
    signed.verify(&log.active_device(&signed.sender_device, fb.now()).unwrap().verifying_key().unwrap()).unwrap();

    // And back the other way.
    fb.svc.dm_accept(&bt, &alice.account).unwrap();
    assert_eq!(fb.svc.dm_send(&bt, &env_for(&fb, &bob, &alice.account, "hello alice")).unwrap(), SendStatus::Queued);
    assert_eq!(texts(&fa.svc.dm_requests(&at, 0, 9).unwrap()), ["hello alice"]);

    // Unknown realms are refused at once; the sender is told.
    let nowhere = AccountRef::new(IssuerId::random(), SubjectId::random());
    assert_eq!(code(fa.svc.dm_send(&at, &env(&fa, &alice, &nowhere, "x"))), ErrorCode::NotFound);
    assert_eq!(fa.svc.dm_dead_letters().unwrap(), 0);
}

fn env_for(f: &Fixture, from: &Client, to: &AccountRef, text: &str) -> Vec<u8> {
    env(f, from, to, text)
}

#[test]
fn an_unreachable_server_is_retried_with_backoff_and_nothing_is_lost() {
    let (fa, fb) = (invite_only(), invite_only());
    let net = network(&[&fa, &fb]);
    let (alice, at) = user(&fa, "alice");
    let (bob, bt) = user(&fb, "bob");
    net.down.lock_or_recover().insert(fb.svc.issuer());

    assert_eq!(fa.svc.dm_send(&at, &env(&fa, &alice, &bob.account, "are you there")).unwrap(), SendStatus::Queued, "accepted and durable");
    assert!(fb.svc.dm_requests(&bt, 0, 9).unwrap().is_empty());
    assert_eq!(fa.svc.pump_outbound(), Default::default(), "backing off: nothing is due yet");
    tick_all(&[&fa, &fb], 31);
    assert_eq!(fa.svc.pump_outbound().retried, 1);
    tick_all(&[&fa, &fb], 61);
    net.down.lock_or_recover().clear();
    assert_eq!(fa.svc.pump_outbound().delivered, 1);
    assert_eq!(texts(&fb.svc.dm_requests(&bt, 0, 9).unwrap()), ["are you there"]);
    assert_eq!(fa.svc.pump_outbound(), Default::default(), "delivered once, removed from the queue");
    assert_eq!(fa.svc.dm_dead_letters().unwrap(), 0);
}

#[test]
fn a_refused_message_is_parked_not_dropped() {
    let (fa, fb) = (invite_only(), invite_only());
    network(&[&fa, &fb]);
    let (alice, at) = user(&fa, "alice");
    let ghost = AccountRef::new(fb.svc.issuer(), SubjectId::random());
    assert_eq!(fa.svc.dm_send(&at, &env(&fa, &alice, &ghost, "to nobody")).unwrap(), SendStatus::Queued);
    assert_eq!(fa.svc.dm_dead_letters().unwrap(), 1, "the other realm said no such recipient; an operator can see it");
}

#[test]
fn a_realm_can_vouch_only_for_its_own_accounts_and_only_when_fresh() {
    let (fa, fb, fc) = (invite_only(), invite_only(), invite_only());
    let net = network(&[&fa, &fb, &fc]);
    let (alice, _) = user(&fa, "alice");
    let (carol, _) = user(&fc, "carol");
    let (bob, bt) = user(&fb, "bob");
    // Realm A's real installation key, as B knows it.
    let a_key = net.keys.lock_or_recover()[&fa.svc.issuer()];
    let _ = a_key;

    // A malicious realm D (a peer B trusts) signs a frame claiming Carol (realm C) wrote to Bob.
    let evil = InstallationKey::generate().unwrap();
    let evil_realm = IssuerId::random();
    net.keys.lock_or_recover().insert(evil_realm, evil.public());
    let carol_env = DmEnvelope::sign(&carol.dev, carol.account, bob.account, fb.now(), b"fake".to_vec()).unwrap().encode();
    let frame = RelayFrame::sign(evil.signing_key(), evil_realm, fb.now(), carol_env.clone()).unwrap().encode();
    assert_eq!(code(fb.svc.dm_receive_relay(&frame)), ErrorCode::Forbidden, "origin does not own the sender's realm");

    // A frame claiming to be from realm A but signed by someone else.
    let forged = RelayFrame::sign(evil.signing_key(), fa.svc.issuer(), fb.now(), DmEnvelope::sign(&alice.dev, alice.account, bob.account, fb.now(), b"x".to_vec()).unwrap().encode()).unwrap().encode();
    assert_eq!(code(fb.svc.dm_receive_relay(&forged)), ErrorCode::InvalidSignature);
    // An unknown realm; garbage; a frame addressed to a different realm.
    let unknown = RelayFrame::sign(evil.signing_key(), IssuerId::random(), fb.now(), carol_env).unwrap().encode();
    assert_eq!(code(fb.svc.dm_receive_relay(&unknown)), ErrorCode::Forbidden);
    assert_eq!(code(fb.svc.dm_receive_relay(b"junk")), ErrorCode::Forbidden);
    assert_eq!(code(fb.svc.dm_receive_relay(&RelayFrame::sign(InstallationKey::generate().unwrap().signing_key(), fb.svc.issuer(), fb.now(), vec![]).unwrap().encode())), ErrorCode::Forbidden, "a realm does not relay to itself");
    assert!(fb.svc.dm_requests(&bt, 0, 9).unwrap().is_empty(), "nothing got through");

    // A genuine frame replayed much later is stale. (Re-signed frames carry the new time.)
    let (_, at) = user_login(&fa, &alice);
    fa.svc.dm_send(&at, &env(&fa, &alice, &bob.account, "real")).unwrap();
    let genuine = net.frames.lock_or_recover().last().unwrap().1.clone();
    tick_all(&[&fa, &fb, &fc], 11 * 60);
    assert_eq!(code(fb.svc.dm_receive_relay(&genuine)), ErrorCode::InvalidSignature, "stale frame");
    // Within the freshness window a replay is absorbed by idempotency, not stored twice.
    let (_, at) = user_login(&fa, &alice);
    fa.svc.dm_send(&at, &env(&fa, &alice, &bob.account, "once")).unwrap();
    let again = net.frames.lock_or_recover().last().unwrap().1.clone();
    fb.svc.dm_receive_relay(&again).unwrap();
    assert_eq!(texts(&fb.svc.dm_requests(&bt, 0, 9).unwrap()), ["real", "once"]);
}

fn user_login(f: &Fixture, c: &Client) -> (SessionInfo, Token) {
    let (info, t) = c.login(f).unwrap();
    (info, t.access)
}

#[test]
fn old_mail_expires() {
    let f = invite_only();
    f.svc.create_realm_invite(b"y", UtcMicros::from_unix_micros(f.now().as_unix_micros() + DAY), 5).unwrap();
    let (alice, at) = user(&f, "alice");
    let bob = register(&f, "bob", Some(b"y"), None).unwrap();
    f.svc.dm_send(&at, &env(&f, &alice, &bob.account, "old")).unwrap();
    f.tick(31 * 86_400);
    let (_, at) = user_login(&f, &alice);
    f.svc.dm_send(&at, &env(&f, &alice, &bob.account, "new")).unwrap();
    assert_eq!(f.svc.dm_sweep().unwrap(), 1);
    let bt = bob.login(&f).unwrap().1.access;
    assert_eq!(texts(&f.svc.dm_requests(&bt, 0, 9).unwrap()), ["new"]);
}

#[test]
fn group_dms_are_one_signed_copy_per_member_across_servers() {
    let (fa, fb) = (invite_only(), invite_only());
    network(&[&fa, &fb]);
    let (alice, at) = user(&fa, "alice");
    let (bob, bt) = user(&fb, "bob");
    fa.svc.create_realm_invite(b"c", UtcMicros::from_unix_micros(fa.now().as_unix_micros() + DAY), 5).unwrap();
    let carol = register(&fa, "carol", Some(b"c"), None).unwrap();
    let ct = carol.login(&fa).unwrap().1.access;

    let group = [9u8; 16];
    let copy = |to: &AccountRef, text: &str| DmEnvelope::sign_group(&alice.dev, alice.account, *to, fa.now(), text.as_bytes().to_vec(), group).unwrap().encode();
    // One copy per member: Bob on another server, Carol on Alice's own.
    assert_eq!(fa.svc.dm_send(&at, &copy(&bob.account, "hi both")).unwrap(), SendStatus::Queued);
    assert_eq!(fa.svc.dm_send(&at, &copy(&carol.account, "hi both")).unwrap(), SendStatus::Delivered);
    for (svc, token) in [(&fb.svc, &bt), (&fa.svc, &ct)] {
        let got = svc.dm_requests(token, 0, 9).unwrap();
        let e = DmEnvelope::decode(&got[0].envelope).unwrap();
        assert_eq!((e.group, String::from_utf8(e.payload.clone()).unwrap()), (Some(group), "hi both".to_string()));
        e.verify(&alice.dev.verifying_key()).unwrap();
    }
    // Each member's server holds only that member's copy.
    assert!(fa.svc.dm_requests(&bt, 0, 9).is_err());
}

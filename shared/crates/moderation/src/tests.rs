use cryptiom_account_keys::{AccountKeyLog, DeviceKind};
use cryptiom_core::{AccountRef, ChannelId, GuildId, Head, IssuerId, MessageId, SubjectId, UtcMicros};
use cryptiom_crypto_suite::hpke;
use cryptiom_crypto_suite::sign::SigningKey;
use cryptiom_group_keys::ces::ChannelEpochSecret;
use cryptiom_group_keys::ratchet::SenderChain;
use cryptiom_messaging::{EncryptedEnvelope, Header, Inner, InnerKind, KeyRef, Receipt, SecurityMode};
use cryptiom_wire::Value;

use super::*;

const DAY: i64 = 86_400_000_000;
fn t(d: i64) -> UtcMicros {
    UtcMicros::from_unix_micros(d * DAY)
}

struct World {
    ark: SigningKey,
    log: AccountKeyLog,
    device: SigningKey,
    account: AccountRef,
    cert: DeviceCert,
    server: SigningKey,
    item: ReportedItem,
    channel: ChannelId,
}

fn world() -> World {
    let ark = SigningKey::generate().unwrap();
    let account = AccountRef::new(IssuerId::random(), SubjectId::random());
    let mut log = AccountKeyLog::create(&ark, t(0));
    let device = SigningKey::generate().unwrap();
    let cert = log.add_device(&ark, account, &device.verifying_key(), hpke::generate_keypair().1.to_bytes(), DeviceKind::Person, t(0), 90 * DAY).unwrap();

    let ces = ChannelEpochSecret::generate().unwrap();
    let mut tx = SenderChain::new(&ces, &device.verifying_key().device_id(), 0).unwrap();
    let key = tx.next_key();
    let channel = ChannelId::new_v7();
    let mut header = Header::new(SecurityMode::Encrypted, GuildId::new_v7(), channel, MessageId::new_v7(), account, device.verifying_key().device_id(), 1, t(10), Head::new(0, [0; 32]), log.head(), Head::new(0, [0; 32]));
    header.key = Some(KeyRef { epoch: 1, generation: 0, n: key.n });
    let inner = Inner { kind: InnerKind::Message, body: Value::Text("something abusive".into()), attachments: vec![], reply_to: None, thread_id: None };
    let envelope = EncryptedEnvelope::seal(&device, header, &inner, &key).unwrap().encode();
    let server = SigningKey::generate().unwrap();
    let receipt = Receipt::issue(&server, MessageId::new_v7(), channel, 7, &envelope, t(10), t(10), 3, &[0; 32]);
    let item = ReportedItem { envelope, receipt, msg_key: *key.as_bytes(), sender_cert: cert.clone(), sender_log_head: log.head(), attachments: vec![], inner_key: None };
    World { ark, log, device, account, cert, server, item, channel }
}

fn verify(w: &World, item: &ReportedItem) -> ItemVerification {
    verify_item(item, &VerifyContext { installation_key: &w.server.verifying_key(), sender_log: &w.log })
}

fn failed(v: &ItemVerification) -> Vec<&'static str> {
    v.checks.iter().filter(|c| !c.ok).map(|c| c.name).collect()
}

#[test]
fn a_genuine_report_passes_every_check_and_names_the_sender() {
    let w = world();
    let v = verify(&w, &w.item);
    assert!(v.passed(), "{:?}", v.checks);
    assert_eq!(v.content.as_ref().unwrap().body, Value::Text("something abusive".into()));
    let s = v.statement.unwrap();
    assert!(s.contains(&w.cert.device_id.to_string()) && s.contains("position 7"), "{s}");
}

#[test]
fn the_reporter_cannot_fabricate_content() {
    let w = world();
    // The reporter swaps in text they made up, encrypted under the revealed key, but they cannot
    // produce the sender's signature, so the content fails verification.
    let reporter_key = SigningKey::generate().unwrap();
    let mut h = EncryptedEnvelope::decode(&w.item.envelope).unwrap().header;
    h.sender_device = reporter_key.verifying_key().device_id();
    let key = MessageKey::from_bytes(h.key.unwrap().n, w.item.msg_key);
    let inner = Inner { kind: InnerKind::Message, body: Value::Text("fabricated".into()), attachments: vec![], reply_to: None, thread_id: None };
    let fake = EncryptedEnvelope::seal(&reporter_key, h, &inner, &key).unwrap().encode();
    let item = ReportedItem { envelope: fake, ..w.item.clone() };
    let v = verify(&w, &item);
    assert!(!v.passed());
    assert!(v.content.is_none() && v.statement.is_none());
    assert!(failed(&v).contains(&"envelope-matches-receipt"), "the server never issued a receipt for it: {:?}", failed(&v));
}

#[test]
fn each_check_fails_independently() {
    let w = world();
    let other_server = SigningKey::generate().unwrap();
    let bad_receipt = ReportedItem { receipt: Receipt::issue(&other_server, MessageId::new_v7(), w.channel, 7, &w.item.envelope, t(10), t(10), 3, &[0; 32]), ..w.item.clone() };
    assert!(failed(&verify(&w, &bad_receipt)).contains(&"receipt-signature"));

    let wrong_key = ReportedItem { msg_key: [1; 32], ..w.item.clone() };
    assert!(failed(&verify(&w, &wrong_key)).contains(&"decrypts"));

    let mut other = w.item.clone();
    other.envelope[20] ^= 1;
    let f = failed(&verify(&w, &other));
    assert!(f.contains(&"envelope-matches-receipt"));

    // A certificate from some other account's log does not chain.
    let other_ark = SigningKey::generate().unwrap();
    let mut other_log = AccountKeyLog::create(&other_ark, t(0));
    let d2 = SigningKey::generate().unwrap();
    let cert2 = other_log.add_device(&other_ark, w.account, &d2.verifying_key(), [0; 32], DeviceKind::Person, t(0), 90 * DAY).unwrap();
    let foreign = ReportedItem { sender_cert: cert2, ..w.item.clone() };
    let f = failed(&verify(&w, &foreign));
    assert!(f.contains(&"certificate-chain") && f.contains(&"inner-signature"), "{f:?}");
}

#[test]
fn certificate_validity_is_judged_at_the_time_of_acceptance() {
    let mut w = world();
    // Revoked after the message was accepted: still verifies (it was valid when sent).
    w.log.revoke_device(&w.ark, w.cert.device_id, t(20)).unwrap();
    assert!(verify(&w, &w.item).passed());
    // Revoked before acceptance: fails.
    let mut early = world();
    early.log.revoke_device(&early.ark, early.cert.device_id, t(5)).unwrap();
    assert!(failed(&verify(&early, &early.item)).contains(&"certificate-chain"));
    // Expired at acceptance: fails.
    let mut late = world();
    late.item.receipt = Receipt::issue(&late.server, MessageId::new_v7(), late.channel, 7, &late.item.envelope, t(200), t(200), 3, &[0; 32]);
    assert!(failed(&verify(&late, &late.item)).contains(&"certificate-chain"));
}

#[test]
fn a_forked_account_log_is_flagged() {
    let w = world();
    let mut fork = AccountKeyLog::from_events([w.log.events()[0].clone()]).unwrap();
    fork.record_recovery_used(&w.ark, t(1)).unwrap();
    let v = verify_item(&w.item, &VerifyContext { installation_key: &w.server.verifying_key(), sender_log: &fork });
    assert!(failed(&v).contains(&"account-log-consistent"));
}

#[test]
fn report_bundle_seals_to_the_chosen_destination_only() {
    let w = world();
    let reporter_key = SigningKey::generate().unwrap();
    let reporter = AccountRef::new(IssuerId::random(), SubjectId::random());
    let report = Report::new(&reporter_key, reporter, vec![w.item.clone()], vec![w.item.clone()], "harassment", Some("see message")).unwrap();
    let (mod_sk, mod_pk) = hpke::generate_keypair();
    let sealed = report.seal(&mod_pk, Destination::GuildModerators).unwrap();
    let opened = Report::open(&sealed, &mod_sk, Destination::GuildModerators).unwrap();
    assert_eq!(opened, report);
    assert!(opened.verify_reporter(&reporter_key.verifying_key()).is_ok());
    assert!(opened.verify_reporter(&SigningKey::generate().unwrap().verifying_key()).is_err());
    assert!(verify(&w, &opened.reported[0]).passed());
    // The wrong key, or the other destination's context, cannot open it.
    assert!(Report::open(&sealed, &hpke::generate_keypair().0, Destination::GuildModerators).is_err());
    assert!(Report::open(&sealed, &mod_sk, Destination::InstallationOperator).is_err());
    // The ordinary server sees only ciphertext.
    assert!(!sealed.ciphertext.windows(10).any(|x| x == b"harassment"));
    assert_eq!(Report::new(&reporter_key, reporter, vec![], vec![], "x", None).err(), Some(ModerationError::Empty));
    assert_eq!(Report::new(&reporter_key, reporter, vec![w.item.clone()], vec![w.item.clone(); 51], "x", None).err(), Some(ModerationError::TooMuchContext));
}

#[test]
fn a_revealed_message_key_exposes_only_that_message() {
    let w = world();
    // msg_key[n] is derived by a one-way hash ratchet: it does not reveal the chain key or sibling keys.
    let ces = ChannelEpochSecret::generate().unwrap();
    let dev = w.device.verifying_key().device_id();
    let mut tx = SenderChain::new(&ces, &dev, 0).unwrap();
    let k0 = tx.next_key();
    let k1 = tx.next_key();
    assert_ne!(k0.as_bytes(), k1.as_bytes());
    let envelope = EncryptedEnvelope::decode(&w.item.envelope).unwrap();
    // The revealed key opens only the message it was derived for.
    let wrong = MessageKey::from_bytes(0, *k1.as_bytes());
    assert!(envelope.open(&wrong, &w.device.verifying_key()).is_err());
}

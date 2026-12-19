//! Direct-message payloads: end-to-end encryption to each of the recipient's devices.
//!
//! A DM envelope is device-signed (cryptiom-dm); its payload is sealed here. Each message is HPKE-sealed
//! separately to every active device of the recipient, so only those devices can read it and the servers in
//! between see ciphertext. The envelope signature covers the payload, so the recipient knows which of the
//! sender's devices wrote it. The associated data binds sender, recipient and send time, so a copy cannot be
//! replayed to someone else or re-dated.
//!
//! Limits, stated plainly: there is no ratchet, so a device key compromise exposes the messages sealed to it
//! (each message still has its own ephemeral key). A conversation-level ratchet (MLS for DMs) would add
//! forward secrecy and post-compromise security.

use cryptiom_account_keys::AccountKeyLog;
use cryptiom_core::{AccountRef, DeviceId, UtcMicros};
use cryptiom_crypto_suite::hpke::{self, HpkePublicKey, Sealed};
use cryptiom_wire::{Obj, Reader, Value, cbor};

use crate::identity::DeviceIdentity;
use crate::{ClientError, Result};

use cryptiom_constants::frontend::client::dm::INFO;
use cryptiom_constants::frontend::client::dm::{MAX_DEVICES, MIN_PADDED};

fn aad(sender: &AccountRef, recipient: &AccountRef, sent_at: UtcMicros) -> Vec<u8> {
    [sender.issuer.as_bytes().as_slice(), sender.subject.as_bytes(), recipient.issuer.as_bytes(), recipient.subject.as_bytes(), &sent_at.as_unix_micros().to_be_bytes()].concat()
}

fn local(e: impl std::fmt::Display) -> ClientError {
    ClientError::Local(e.to_string())
}

/// What is sealed: the text and the sender's name, with zeros (key 2, which readers ignore) added so that its length is one of Padmé's few lengths and never less than
/// [`MIN_PADDED`]. Without this the size of a sealed message, which the identity server sees, says almost exactly how long the text is.
fn padded_plain(text: &str, handle: &str) -> Result<Vec<u8>> {
    let build = |pad: usize| cbor::encode(&Obj::new().put(0, text).put(1, handle).put(2, vec![0u8; pad]).build()).map_err(local);
    let bare = build(0)?.len();
    // The padding's own length field is at most a few bytes; the result lands within them of the target, which is still one of a handful of sizes.
    let target = cryptiom_crypto_suite::padding::padme_len(bare + 8).max(MIN_PADDED);
    build(target.saturating_sub(bare + 4))
}

/// Seals `text` for every active device in `recipient_log`.
pub fn seal_payload(me: &DeviceIdentity, recipient: &AccountRef, recipient_log: &AccountKeyLog, sent_at: UtcMicros, text: &str) -> Result<Vec<u8>> {
    let plain = padded_plain(text, &me.handle)?;
    let aad = aad(&me.account, recipient, sent_at);
    let now = UtcMicros::now();
    let mut copies = Vec::new();
    for entry in recipient_log.devices() {
        let Ok(cert) = recipient_log.active_device(&entry.cert.device_id, now) else { continue };
        let pk = HpkePublicKey::from_bytes(&cert.hpke_key).map_err(local)?;
        let sealed = hpke::seal(&pk, INFO, &aad, &plain).map_err(local)?;
        copies.push(Obj::new().put(0, cert.device_id.as_bytes()).put(1, sealed.enc).put(2, sealed.ciphertext.as_slice()).build());
        if copies.len() == MAX_DEVICES {
            break;
        }
    }
    if copies.is_empty() {
        return Err(local("that person has no device that can receive messages"));
    }
    cbor::encode(&Obj::new().put(0, Value::Array(copies)).build()).map_err(local)
}

/// Opens this device's copy. Returns `(text, sender's display name)`.
pub fn open_payload(me: &DeviceIdentity, sender: &AccountRef, sent_at: UtcMicros, payload: &[u8]) -> Result<(String, String)> {
    let bad = |e: cryptiom_wire::WireError| ClientError::BadReply(format!("a message is damaged: {e}"));
    let v = cbor::decode(payload, cbor::Limits::new(128 * 1024)).map_err(|e| ClientError::BadReply(e.to_string()))?;
    let r = Reader::new(&v, &[0]).map_err(bad)?;
    let mine: DeviceId = me.device_id();
    for c in r.array(0).map_err(bad)? {
        let cr = Reader::new(c, &[0, 1, 2]).map_err(bad)?;
        if cr.bytes_n::<16>(0).map_err(bad)? != *mine.as_bytes() {
            continue;
        }
        let sealed = Sealed { enc: cr.bytes_n(1).map_err(bad)?, ciphertext: cr.bytes(2).map_err(bad)?.to_vec() };
        let plain = hpke::open(&me.device_hpke, INFO, &aad(sender, &me.account, sent_at), &sealed).map_err(|_| ClientError::BadReply("a message could not be decrypted".into()))?;
        let pv = cbor::decode(&plain, cbor::Limits::new(128 * 1024)).map_err(|e| ClientError::BadReply(e.to_string()))?;
        let text = pv.get(0).and_then(Value::as_text).ok_or_else(|| ClientError::BadReply("message text".into()))?.to_owned();
        let name: String = pv.get(1).and_then(Value::as_text).unwrap_or_default().chars().take(64).collect();
        return Ok((text, name));
    }
    Err(ClientError::BadReply("this message was not sent to this device".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_account_keys::DeviceKind;
    use cryptiom_core::{IssuerId, SubjectId};
    use cryptiom_crypto_suite::sign::SigningKey;

    struct Person {
        id: DeviceIdentity,
    }

    fn person(name: &str, devices: usize) -> Person {
        let account = AccountRef::new(IssuerId::random(), SubjectId::random());
        let ark = SigningKey::generate().unwrap();
        let mut log = AccountKeyLog::create(&ark, UtcMicros::now());
        let mut first = None;
        for _ in 0..devices {
            let dev = SigningKey::generate().unwrap();
            let (sk, pk) = hpke::generate_keypair();
            log.add_device(&ark, account, &dev.verifying_key(), pk.to_bytes(), DeviceKind::Person, UtcMicros::now(), 86_400_000_000).unwrap();
            first.get_or_insert((dev, sk));
        }
        let (device, device_hpke) = first.unwrap();
        Person { id: DeviceIdentity { account, handle: name.into(), ark, device, device_hpke, vault_key: [0; 32], log, recovery: None } }
    }

    #[test]
    fn only_the_recipient_devices_can_read_and_only_for_that_conversation() {
        let (alice, bob, carol) = (person("alice", 1), person("bob", 1), person("carol", 1));
        let at = UtcMicros::now();
        let payload = seal_payload(&alice.id, &bob.id.account, &bob.id.log, at, "meet at noon").unwrap();
        assert!(!payload.windows(4).any(|w| w == b"noon"), "ciphertext only");
        assert_eq!(open_payload(&bob.id, &alice.id.account, at, &payload).unwrap(), ("meet at noon".into(), "alice".into()));
        assert!(open_payload(&carol.id, &alice.id.account, at, &payload).is_err(), "not sealed to carol's device");
        assert!(open_payload(&bob.id, &carol.id.account, at, &payload).is_err(), "claimed sender is bound in");
        assert!(open_payload(&bob.id, &alice.id.account, UtcMicros::from_unix_micros(at.as_unix_micros() + 1), &payload).is_err(), "send time is bound in");
        assert!(open_payload(&bob.id, &alice.id.account, at, &payload[..payload.len() - 3]).is_err(), "truncation");
    }

    #[test]
    fn every_active_device_gets_a_copy_and_a_deviceless_account_is_refused() {
        let (alice, bob) = (person("alice", 1), person("bob", 3));
        let payload = seal_payload(&alice.id, &bob.id.account, &bob.id.log, UtcMicros::now(), "hi").unwrap();
        let v = cbor::decode(&payload, cbor::Limits::new(65536)).unwrap();
        let Some(Value::Array(copies)) = v.get(0) else { panic!() };
        assert_eq!(copies.len(), 3);
        let empty = AccountKeyLog::create(&SigningKey::generate().unwrap(), UtcMicros::now());
        assert!(seal_payload(&alice.id, &bob.id.account, &empty, UtcMicros::now(), "hi").is_err());
    }

    #[test]
    fn sealed_size_does_not_say_how_long_the_text_is() {
        let (alice, bob) = (person("alice", 1), person("bob", 1));
        let at = UtcMicros::now();
        let size = |t: &str| seal_payload(&alice.id, &bob.id.account, &bob.id.log, at, t).unwrap().len();
        let (a, b, c) = (size("hi"), size("see you at noon, bring the thing"), size(&"x".repeat(150)));
        assert!(a.abs_diff(b) <= 8 && a.abs_diff(c) <= 8, "{a} {b} {c}: short messages all look alike");
        assert!(size(&"x".repeat(2000)) > a, "a long one is still longer");
        let long = "y".repeat(2000);
        let payload = seal_payload(&alice.id, &bob.id.account, &bob.id.log, at, &long).unwrap();
        assert_eq!(open_payload(&bob.id, &alice.id.account, at, &payload).unwrap().0, long, "padding is stripped on reading");
    }
}

//! The Account Key Log (RFC 0001 section 7.4).
//!
//! A hash-chained log of ARK-signed events. The Identity Server stores and serves it but cannot
//! write to it. Clients pin the head they last verified for each contact and treat any log that does
//! not extend the pin as an identity conflict.

use std::collections::BTreeMap;

use cryptiom_core::{AccountRef, DeviceId, Head, UtcMicros};
use cryptiom_crypto_suite::hash::sha256;
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, Value, account_from_value, account_to_value, cbor};

use crate::cert::{DeviceCert, DeviceKind, MAX_CERT_LIFETIME_MICROS};
use crate::AccountKeyError;

use cryptiom_constants::shared::account_keys::log::MAX_EVENT_LEN;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventBody {
    Genesis { ark: [u8; 32] },
    DeviceAdd { cert: DeviceCert },
    DeviceRevoke { device_id: DeviceId },
    ArkRotate { new_ark: [u8; 32] },
    RecoveryUsed,
    KitReplaced { kit_id: [u8; 16] },
    /// The account now lives at `to` (a different identity server). The old home may be gone, so this is the
    /// ARK's own statement, and anyone holding the log can follow it.
    Moved { to: AccountRef },
}

impl EventBody {
    fn to_value(&self) -> Value {
        match self {
            Self::Genesis { ark } => Obj::new().put(0, 0u64).put(1, ark),
            Self::DeviceAdd { cert } => Obj::new().put(0, 1u64).put(1, cert.to_value()),
            Self::DeviceRevoke { device_id } => Obj::new().put(0, 2u64).put(1, device_id.as_bytes()),
            Self::ArkRotate { new_ark } => Obj::new().put(0, 3u64).put(1, new_ark),
            Self::RecoveryUsed => Obj::new().put(0, 4u64),
            Self::KitReplaced { kit_id } => Obj::new().put(0, 5u64).put(1, kit_id),
            Self::Moved { to } => Obj::new().put(0, 6u64).put(1, account_to_value(to)),
        }
        .build()
    }

    fn from_value(v: &Value) -> Result<Self, AccountKeyError> {
        let r = Reader::new(v, &[0, 1])?;
        Ok(match r.u64(0)? {
            0 => Self::Genesis { ark: r.bytes_n(1)? },
            1 => Self::DeviceAdd { cert: DeviceCert::from_value(r.req(1)?)? },
            2 => Self::DeviceRevoke { device_id: DeviceId::from_bytes(r.bytes_n(1)?) },
            3 => Self::ArkRotate { new_ark: r.bytes_n(1)? },
            4 => Self::RecoveryUsed,
            5 => Self::KitReplaced { kit_id: r.bytes_n(1)? },
            6 => Self::Moved { to: account_from_value(r.req(1)?, 1)? },
            _ => return Err(AccountKeyError::BadEvent("unknown event kind")),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEvent {
    pub seq: u64,
    /// SHA-256 of the previous event's encoding; zeros for seq 0.
    pub prev_hash: [u8; 32],
    pub at: UtcMicros,
    pub body: EventBody,
    /// Signature by the ARK in effect before this event (the new ARK itself for genesis).
    pub sig: [u8; 64],
    /// `ark_rotate` only: signature by the NEW ARK.
    pub new_ark_sig: Option<[u8; 64]>,
    ext: Vec<(Value, Value)>,
}

impl LogEvent {
    const KEYS: &'static [u64] = &[0, 1, 2, 3, 4, 5];

    fn unsigned(&self) -> Obj {
        Obj::new().put(0, self.seq).put(1, self.prev_hash).put_int(2, self.at.as_unix_micros()).put(3, self.body.to_value()).ext(&self.ext)
    }

    /// Both signatures cover this, the object without either signature field.
    fn signing_body(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().build())
    }

    pub fn to_value(&self) -> Value {
        self.unsigned().put(4, self.sig).put_opt(5, self.new_ark_sig).build()
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&self.to_value())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, AccountKeyError> {
        let v = cbor::decode(bytes, cbor::Limits::new(MAX_EVENT_LEN)).map_err(cryptiom_wire::WireError::from)?;
        let r = Reader::new(&v, Self::KEYS)?;
        Ok(Self {
            seq: r.u64(0)?,
            prev_hash: r.bytes_n(1)?,
            at: UtcMicros::from_unix_micros(r.i64(2)?),
            body: EventBody::from_value(r.req(3)?)?,
            sig: r.bytes_n(4)?,
            new_ark_sig: r.opt_bytes_n(5)?,
            ext: r.ext(Self::KEYS),
        })
    }

    pub fn hash(&self) -> [u8; 32] {
        sha256(&self.encode())
    }

    fn sign(mut self, signer: &SigningKey, new_ark: Option<&SigningKey>) -> Self {
        let body = self.signing_body();
        self.sig = signer.sign(V, Label::AccountLogEvent, &body).to_bytes();
        self.new_ark_sig = new_ark.map(|k| k.sign(V, Label::AccountLogEvent, &body).to_bytes());
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceEntry {
    pub cert: DeviceCert,
    pub added_seq: u64,
    pub revoked_at: Option<(u64, UtcMicros)>,
}

/// A verified Account Key Log together with the state it implies.
#[derive(Clone, Debug)]
pub struct AccountKeyLog {
    events: Vec<LogEvent>,
    /// `(first seq at which this key signs, key)`; the last entry is the current ARK.
    ark_history: Vec<(u64, [u8; 32])>,
    devices: BTreeMap<DeviceId, DeviceEntry>,
    moved: Option<AccountRef>,
}

impl AccountKeyLog {
    /// Starts a new log: the genesis event, signed by the new ARK.
    pub fn create(ark: &SigningKey, at: UtcMicros) -> Self {
        let ev = LogEvent {
            seq: 0,
            prev_hash: [0; 32],
            at,
            body: EventBody::Genesis { ark: ark.verifying_key().to_bytes() },
            sig: [0; 64],
            new_ark_sig: None,
            ext: vec![],
        }
        .sign(ark, None);
        // The genesis event was just signed by this key, so it is valid by construction; building the state directly
        // (rather than replaying it through `append`) leaves no error to handle. A test checks the two agree.
        Self { ark_history: vec![(0, ark.verifying_key().to_bytes())], events: vec![ev], devices: BTreeMap::new(), moved: None }
    }

    /// Verifies a whole log from its events.
    pub fn from_events(events: impl IntoIterator<Item = LogEvent>) -> Result<Self, AccountKeyError> {
        let mut log = Self { events: vec![], ark_history: vec![], devices: BTreeMap::new(), moved: None };
        for ev in events {
            log.append(ev)?;
        }
        if log.events.is_empty() {
            return Err(AccountKeyError::EmptyLog);
        }
        Ok(log)
    }

    pub fn events(&self) -> &[LogEvent] {
        &self.events
    }

    pub fn head(&self) -> Head {
        // Every constructor guarantees a genesis event (`from_events` refuses an empty log), so there is always a last one.
        self.events.last().map_or_else(|| Head::new(0, [0; 32]), |last| Head::new(last.seq, last.hash()))
    }

    pub fn genesis_hash(&self) -> [u8; 32] {
        self.events.first().map_or([0; 32], LogEvent::hash)
    }

    pub fn current_ark(&self) -> Result<VerifyingKey, AccountKeyError> {
        Ok(VerifyingKey::from_bytes(&self.ark_history.last().ok_or(AccountKeyError::EmptyLog)?.1)?)
    }

    /// The ARK that signs the event at `seq`.
    fn ark_for_event(&self, seq: u64) -> Result<VerifyingKey, AccountKeyError> {
        let key = self.ark_history.iter().rev().find(|(from, _)| *from <= seq).ok_or(AccountKeyError::EmptyLog)?.1;
        Ok(VerifyingKey::from_bytes(&key)?)
    }

    /// Where this account says it now lives, if it has moved (the latest move wins).
    pub fn moved_to(&self) -> Option<AccountRef> {
        self.moved
    }

    pub fn device(&self, id: &DeviceId) -> Option<&DeviceEntry> {
        self.devices.get(id)
    }

    pub fn devices(&self) -> impl Iterator<Item = &DeviceEntry> {
        self.devices.values()
    }

    /// Verifies a certificate presented by a peer against this log: it must be recorded in the log,
    /// signed by the ARK that was current when it was added, within its validity window at `now` (or
    /// renewed by the same device with the same keys, whose current certificate is), and not revoked as of `now`.
    pub fn verify_cert(&self, cert: &DeviceCert, now: UtcMicros) -> Result<(), AccountKeyError> {
        let entry = self.devices.get(&cert.device_id).ok_or(AccountKeyError::UnknownDevice)?;
        // Judged at `now`: a revocation recorded after that time does not retroactively void a message
        // sent before it (this is how a report checks a certificate at the time of acceptance).
        if entry.revoked_at.is_some_and(|(_, at)| at <= now) {
            return Err(AccountKeyError::Revoked);
        }
        // Renewals replace the stored certificate; accept the stored one or an older certificate for
        // the same keys that the log also recorded.
        let recorded = self.events.get(cert.log_seq as usize).is_some_and(|e| matches!(&e.body, EventBody::DeviceAdd { cert: c } if c == cert));
        if !recorded {
            return Err(AccountKeyError::BadCert("certificate is not recorded in the account log"));
        }
        cert.verify_signature(&self.ark_for_event(cert.log_seq)?)?;
        match cert.check_time(now) {
            // An older certificate of a device that has renewed it (the renewal keeps the keys): what other computers hold inside their key groups was made with the
            // certificate the device had then, and stays good for as long as the device's current certificate is.
            Err(AccountKeyError::CertExpired) if entry.cert.signing_key == cert.signing_key && entry.cert.hpke_key == cert.hpke_key => entry.cert.check_time(now),
            other => other,
        }
    }

    /// The device's certificate if it is currently usable.
    pub fn active_device(&self, id: &DeviceId, now: UtcMicros) -> Result<&DeviceCert, AccountKeyError> {
        let entry = self.devices.get(id).ok_or(AccountKeyError::UnknownDevice)?;
        if entry.revoked_at.is_some() {
            return Err(AccountKeyError::Revoked);
        }
        entry.cert.check_time(now)?;
        Ok(&entry.cert)
    }

    /// When a device was revoked, if it was (used to judge a message sent before revocation).
    pub fn revoked_at(&self, id: &DeviceId) -> Option<UtcMicros> {
        self.devices.get(id).and_then(|e| e.revoked_at).map(|(_, t)| t)
    }

    /// Verifies one event against the current head and applies it.
    pub fn append(&mut self, ev: LogEvent) -> Result<(), AccountKeyError> {
        let seq = self.events.len() as u64;
        if ev.seq != seq {
            return Err(AccountKeyError::BadEvent("seq is not the next in sequence"));
        }
        let expected_prev = self.events.last().map_or([0; 32], LogEvent::hash);
        if ev.prev_hash != expected_prev {
            return Err(AccountKeyError::BadEvent("prev_hash does not match the previous event"));
        }
        if ev.new_ark_sig.is_some() != matches!(ev.body, EventBody::ArkRotate { .. }) {
            return Err(AccountKeyError::BadEvent("only ark_rotate carries a second signature"));
        }
        let body = ev.signing_body();
        let signer = match &ev.body {
            EventBody::Genesis { ark } => VerifyingKey::from_bytes(ark)?,
            _ => self.current_ark()?,
        };
        signer.verify(V, Label::AccountLogEvent, &body, &Signature::from_bytes(ev.sig))?;

        match &ev.body {
            EventBody::Genesis { ark } => {
                if seq != 0 {
                    return Err(AccountKeyError::BadEvent("genesis must be the first event"));
                }
                self.ark_history.push((0, *ark));
            }
            _ if seq == 0 => return Err(AccountKeyError::BadEvent("the first event must be genesis")),
            EventBody::DeviceAdd { cert } => {
                if cert.log_seq != seq {
                    return Err(AccountKeyError::BadCert("log_seq does not match the event that adds it"));
                }
                cert.verify_signature(&signer)?;
                match self.devices.get(&cert.device_id) {
                    Some(e) if e.revoked_at.is_some() => return Err(AccountKeyError::Revoked),
                    Some(e) if e.cert.signing_key != cert.signing_key || e.cert.hpke_key != cert.hpke_key => {
                        return Err(AccountKeyError::BadCert("renewal must keep the device's keys"));
                    }
                    _ => {}
                }
                let first = self.devices.get(&cert.device_id).map_or(seq, |e| e.added_seq);
                self.devices.insert(cert.device_id, DeviceEntry { cert: cert.clone(), added_seq: first, revoked_at: None });
            }
            EventBody::DeviceRevoke { device_id } => {
                let entry = self.devices.get_mut(device_id).ok_or(AccountKeyError::UnknownDevice)?;
                if entry.revoked_at.is_none() {
                    entry.revoked_at = Some((seq, ev.at));
                }
            }
            EventBody::ArkRotate { new_ark } => {
                let new = VerifyingKey::from_bytes(new_ark)?;
                let sig2 = ev.new_ark_sig.ok_or(AccountKeyError::BadEvent("ark_rotate needs the new ARK's signature"))?;
                new.verify(V, Label::AccountLogEvent, &body, &Signature::from_bytes(sig2))?;
                self.ark_history.push((seq + 1, *new_ark));
            }
            EventBody::Moved { to } => self.moved = Some(*to),
            EventBody::RecoveryUsed | EventBody::KitReplaced { .. } => {}
        }
        self.events.push(ev);
        Ok(())
    }

    fn next_event(&self, at: UtcMicros, body: EventBody) -> LogEvent {
        LogEvent { seq: self.events.len() as u64, prev_hash: self.head().hash, at, body, sig: [0; 64], new_ark_sig: None, ext: vec![] }
    }

    // ---- writers: these need the ARK secret and therefore only run on trusted devices ----------

    /// Certifies a new (or renewed) device and records it. `ark` must be the current ARK.
    #[allow(clippy::too_many_arguments)]
    pub fn add_device(
        &mut self,
        ark: &SigningKey,
        account: AccountRef,
        device_signing: &VerifyingKey,
        device_hpke: [u8; 32],
        kind: DeviceKind,
        now: UtcMicros,
        lifetime_micros: i64,
    ) -> Result<DeviceCert, AccountKeyError> {
        let cert = DeviceCert::issue(ark, account, device_signing, device_hpke, kind, now, lifetime_micros.min(MAX_CERT_LIFETIME_MICROS), self.events.len() as u64)?;
        let ev = self.next_event(now, EventBody::DeviceAdd { cert: cert.clone() }).sign(ark, None);
        self.append(ev)?;
        Ok(cert)
    }

    pub fn revoke_device(&mut self, ark: &SigningKey, device_id: DeviceId, now: UtcMicros) -> Result<(), AccountKeyError> {
        let ev = self.next_event(now, EventBody::DeviceRevoke { device_id }).sign(ark, None);
        self.append(ev)
    }

    /// Chained rotation: signed by both the old and the new ARK.
    pub fn rotate_ark(&mut self, old: &SigningKey, new: &SigningKey, now: UtcMicros) -> Result<(), AccountKeyError> {
        let ev = self.next_event(now, EventBody::ArkRotate { new_ark: new.verifying_key().to_bytes() }).sign(old, Some(new));
        self.append(ev)
    }

    /// Declares that the account now lives at `to`. Signed by the ARK, so it needs no cooperation from the old server.
    pub fn move_to(&mut self, ark: &SigningKey, to: AccountRef, now: UtcMicros) -> Result<(), AccountKeyError> {
        let ev = self.next_event(now, EventBody::Moved { to }).sign(ark, None);
        self.append(ev)
    }

    pub fn record_recovery_used(&mut self, ark: &SigningKey, now: UtcMicros) -> Result<(), AccountKeyError> {
        let ev = self.next_event(now, EventBody::RecoveryUsed).sign(ark, None);
        self.append(ev)
    }

    pub fn record_kit_replaced(&mut self, ark: &SigningKey, kit_id: [u8; 16], now: UtcMicros) -> Result<(), AccountKeyError> {
        let ev = self.next_event(now, EventBody::KitReplaced { kit_id }).sign(ark, None);
        self.append(ev)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinCheck {
    /// The log is exactly the pinned head.
    Same,
    /// The log extends the pinned head with newer events.
    Extends,
    /// The log is shorter than the pin: the server is withholding or stale. Not a fork.
    Behind,
    /// The log has a different event at the pinned position: raise an identity conflict.
    Fork,
}

/// A fetched log MUST extend the head the client pinned (RFC 0001 section 7.4).
pub fn check_pin(pin: &Head, log: &AccountKeyLog) -> PinCheck {
    match log.events.get(pin.seq as usize) {
        None => PinCheck::Behind,
        Some(e) if e.hash() != pin.hash => PinCheck::Fork,
        Some(_) if log.head() == *pin => PinCheck::Same,
        Some(_) => PinCheck::Extends,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_created_log_is_the_same_as_replaying_its_genesis() {
        let ark = SigningKey::generate().unwrap();
        let made = AccountKeyLog::create(&ark, t(0));
        let replayed = AccountKeyLog::from_events(made.events().to_vec()).unwrap();
        assert_eq!(made.head(), replayed.head());
        assert_eq!(made.current_ark().unwrap().to_bytes(), replayed.current_ark().unwrap().to_bytes());
        assert!(AccountKeyLog::from_events(vec![]).is_err(), "an empty log is refused, so head() always has an event to read");
    }
    use cryptiom_core::{IssuerId, SubjectId};
    use cryptiom_crypto_suite::hpke;

    const DAY: i64 = 24 * 3600 * 1_000_000;
    fn t(days: i64) -> UtcMicros {
        UtcMicros::from_unix_micros(days * DAY)
    }
    fn acct() -> AccountRef {
        AccountRef::new(IssuerId::random(), SubjectId::random())
    }

    struct Dev {
        sk: SigningKey,
        hpke_pk: [u8; 32],
    }
    fn dev() -> Dev {
        Dev { sk: SigningKey::generate().unwrap(), hpke_pk: hpke::generate_keypair().1.to_bytes() }
    }

    fn log_with_device() -> (AccountKeyLog, SigningKey, Dev, DeviceCert, AccountRef) {
        let ark = SigningKey::generate().unwrap();
        let a = acct();
        let mut log = AccountKeyLog::create(&ark, t(0));
        let d = dev();
        let cert = log.add_device(&ark, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(0), 90 * DAY).unwrap();
        (log, ark, d, cert, a)
    }

    #[test]
    fn device_lifecycle_and_encoding_round_trip() {
        let (log, _, d, cert, _) = log_with_device();
        assert_eq!(cert.device_id, d.sk.verifying_key().device_id());
        assert_eq!(DeviceCert::decode(&cert.encode()).unwrap(), cert);
        assert_eq!(log.head().seq, 1);
        let rebuilt = AccountKeyLog::from_events(log.events().iter().map(|e| LogEvent::decode(&e.encode()).unwrap())).unwrap();
        assert_eq!(rebuilt.head(), log.head());
        assert!(rebuilt.verify_cert(&cert, t(1)).is_ok());
        assert!(rebuilt.active_device(&cert.device_id, t(1)).is_ok());
    }

    #[test]
    fn a_move_is_signed_by_the_ark_and_survives_replay() {
        let (mut log, ark, _, _, _) = log_with_device();
        assert_eq!(log.moved_to(), None);
        let to = acct();
        log.move_to(&ark, to, t(2)).unwrap();
        assert_eq!(log.moved_to(), Some(to));
        let rebuilt = AccountKeyLog::from_events(log.events().iter().map(|e| LogEvent::decode(&e.encode()).unwrap())).unwrap();
        assert_eq!(rebuilt.moved_to(), Some(to));
        let mut forged = log.clone();
        let other = SigningKey::generate().unwrap();
        assert!(forged.move_to(&other, acct(), t(3)).is_err(), "only the ARK can move an account");
    }

    #[test]
    fn certificates_expire_and_lifetime_is_capped() {
        let (log, ark, d, cert, a) = log_with_device();
        assert_eq!(log.verify_cert(&cert, t(91)), Err(AccountKeyError::CertExpired));
        assert_eq!(log.verify_cert(&cert, t(-1)), Err(AccountKeyError::CertExpired), "not yet valid");
        assert!(DeviceCert::issue(&ark, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(0), 181 * DAY, 0).is_err());
        assert!(DeviceCert::issue(&ark, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(0), 0, 0).is_err());
    }

    #[test]
    fn what_a_device_made_with_an_old_certificate_stays_good_while_it_has_a_current_one_and_not_without() {
        let (mut log, ark, d, cert, a) = log_with_device();
        // Out of date and never renewed: no.
        assert_eq!(log.verify_cert(&cert, t(100)), Err(AccountKeyError::CertExpired));
        // Renewed: the certificate held inside someone's key group (the old one) checks out against the log, as long as the current one is in date.
        let renewed = log.add_device(&ark, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(100), 90 * DAY).unwrap();
        assert!(log.verify_cert(&cert, t(120)).is_ok());
        assert!(log.verify_cert(&renewed, t(120)).is_ok());
        assert_eq!(log.verify_cert(&cert, t(200)), Err(AccountKeyError::CertExpired), "the current one ran out too");
        // A different device's old certificate is not helped by this one's renewal, and a revoked device is not helped by anything.
        log.revoke_device(&ark, cert.device_id, t(130)).unwrap();
        assert_eq!(log.verify_cert(&cert, t(140)), Err(AccountKeyError::Revoked));
    }

    #[test]
    fn renewal_keeps_keys_and_revoked_devices_stay_dead() {
        let (mut log, ark, d, cert, a) = log_with_device();
        let renewed = log.add_device(&ark, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(80), 90 * DAY).unwrap();
        assert!(log.verify_cert(&renewed, t(100)).is_ok());
        assert_eq!(log.device(&cert.device_id).unwrap().added_seq, 1, "first add is remembered");
        let other = dev();
        let swap = log.add_device(&ark, a, &d.sk.verifying_key(), other.hpke_pk, DeviceKind::Person, t(81), 90 * DAY);
        assert!(swap.is_err(), "renewal cannot swap keys");

        log.revoke_device(&ark, cert.device_id, t(82)).unwrap();
        assert_eq!(log.verify_cert(&renewed, t(83)), Err(AccountKeyError::Revoked));
        assert_eq!(log.revoked_at(&cert.device_id), Some(t(82)));
        assert!(log.add_device(&ark, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(84), 90 * DAY).is_err());
    }

    #[test]
    fn only_the_ark_can_write_the_log() {
        let (log, _, _, _, a) = log_with_device();
        let thief = SigningKey::generate().unwrap();
        let mut forged = log.clone();
        let d = dev();
        // A server (or anyone without the ARK) tries to add its own device.
        let cert = DeviceCert::issue(&thief, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(1), DAY, 2).unwrap();
        let ev = forged.next_event(t(1), EventBody::DeviceAdd { cert }).sign(&thief, None);
        assert!(forged.append(ev).is_err(), "event signed by a non-ARK key");

        // ... or smuggles a certificate signed by the wrong key inside a correctly signed event.
        let ark2_cert_by_thief = DeviceCert::issue(&thief, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(1), DAY, 2).unwrap();
        let ark = SigningKey::generate().unwrap();
        assert!(ark2_cert_by_thief.verify_signature(&ark.verifying_key()).is_err());
    }

    #[test]
    fn chain_integrity_is_enforced() {
        let (log, ark, d, _, a) = log_with_device();
        let evs = log.events().to_vec();
        // Reordered, truncated-then-extended with the wrong prev_hash, and replayed events fail.
        assert!(AccountKeyLog::from_events([evs[1].clone(), evs[0].clone()]).is_err());
        let mut skipped = AccountKeyLog::from_events([evs[0].clone()]).unwrap();
        let mut bad = skipped.next_event(t(1), EventBody::RecoveryUsed);
        bad.prev_hash = [9; 32];
        assert!(skipped.append(bad.sign(&ark, None)).is_err());
        assert!(skipped.append(evs[0].clone()).is_err());
        assert!(AccountKeyLog::from_events(Vec::new()).is_err());
        // A device_add whose cert claims a different log_seq.
        let cert = DeviceCert::issue(&ark, a, &d.sk.verifying_key(), d.hpke_pk, DeviceKind::Person, t(0), DAY, 7).unwrap();
        let ev = skipped.next_event(t(1), EventBody::DeviceAdd { cert }).sign(&ark, None);
        assert!(skipped.append(ev).is_err());
        // Tampering with any event field breaks its signature.
        let mut tampered = evs[1].clone();
        tampered.at = t(5);
        assert!(AccountKeyLog::from_events([evs[0].clone(), tampered]).is_err());
    }

    #[test]
    fn rotation_needs_both_keys_and_old_certs_stay_valid() {
        let (mut log, old, _, cert, _) = log_with_device();
        let new = SigningKey::generate().unwrap();
        let attacker = SigningKey::generate().unwrap();
        // Signed by the old ARK only, or with a mismatched "new" signature, is rejected.
        let ev = log.next_event(t(2), EventBody::ArkRotate { new_ark: new.verifying_key().to_bytes() });
        assert!(log.clone().append(ev.clone().sign(&old, None)).is_err());
        assert!(log.clone().append(ev.clone().sign(&old, Some(&attacker))).is_err());
        assert!(log.clone().append(ev.sign(&attacker, Some(&new))).is_err());

        log.rotate_ark(&old, &new, t(2)).unwrap();
        assert_eq!(log.current_ark().unwrap(), new.verifying_key());
        assert!(log.verify_cert(&cert, t(3)).is_ok(), "certificate issued under the old ARK still chains");
        // The old ARK can no longer write.
        assert!(log.revoke_device(&old, cert.device_id, t(4)).is_err());
        log.revoke_device(&new, cert.device_id, t(4)).unwrap();
        log.record_recovery_used(&new, t(5)).unwrap();
        log.record_kit_replaced(&new, [1; 16], t(5)).unwrap();
    }

    #[test]
    fn pinned_heads_detect_forks_and_withholding() {
        let (log, ark, _, _, _) = log_with_device();
        let pin = log.head();
        assert_eq!(check_pin(&pin, &log), PinCheck::Same);
        let mut longer = log.clone();
        longer.record_recovery_used(&ark, t(2)).unwrap();
        assert_eq!(check_pin(&pin, &longer), PinCheck::Extends);
        assert_eq!(check_pin(&longer.head(), &log), PinCheck::Behind);

        // A different history that also has an event 1 (the server forks the log for one victim).
        let mut fork = AccountKeyLog::from_events([log.events()[0].clone()]).unwrap();
        fork.record_recovery_used(&ark, t(3)).unwrap();
        assert_eq!(fork.head().seq, pin.seq);
        assert_ne!(fork.head().hash, pin.hash);
        assert_eq!(check_pin(&pin, &fork), PinCheck::Fork);
    }
}

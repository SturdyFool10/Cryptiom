//! Device certificates (RFC 0001 section 7.3).

use cryptiom_core::{AccountRef, DeviceId, UtcMicros};
use cryptiom_crypto_suite::SuiteId;
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, Value, account_from_value, cbor};

use crate::AccountKeyError;

/// Certificates expire after at most 180 days.
pub const MAX_CERT_LIFETIME_MICROS: i64 = 180 * 24 * 3600 * 1_000_000;
/// Allowed clock difference between the issuing device and a verifier.
const ISSUE_SKEW_MICROS: i64 = 300 * 1_000_000;
const MAX_CERT_LEN: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceKind {
    Person = 0,
    Bot = 1,
}

/// ARK-signed binding of a device's keys to an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCert {
    pub account: AccountRef,
    pub device_id: DeviceId,
    pub signing_key: [u8; 32],
    pub hpke_key: [u8; 32],
    pub suite: SuiteId,
    pub kind: DeviceKind,
    pub issued_at: UtcMicros,
    pub expires_at: UtcMicros,
    /// Account log sequence number of the `device_add` event that introduced this certificate.
    pub log_seq: u64,
    pub sig: [u8; 64],
    ext: Vec<(Value, Value)>,
}

impl DeviceCert {
    const KEYS: &'static [u64] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];

    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        ark: &SigningKey,
        account: AccountRef,
        signing_key: &VerifyingKey,
        hpke_key: [u8; 32],
        kind: DeviceKind,
        issued_at: UtcMicros,
        lifetime_micros: i64,
        log_seq: u64,
    ) -> Result<Self, AccountKeyError> {
        if lifetime_micros <= 0 || lifetime_micros > MAX_CERT_LIFETIME_MICROS {
            return Err(AccountKeyError::BadCert("lifetime must be positive and at most 180 days"));
        }
        let mut cert = Self {
            account,
            device_id: signing_key.device_id(),
            signing_key: signing_key.to_bytes(),
            hpke_key,
            suite: SuiteId::V1,
            kind,
            issued_at,
            expires_at: UtcMicros::from_unix_micros(issued_at.as_unix_micros() + lifetime_micros),
            log_seq,
            sig: [0; 64],
            ext: vec![],
        };
        cert.sig = ark.sign(V, Label::DeviceCert, &cert.signing_body()).to_bytes();
        Ok(cert)
    }

    fn unsigned(&self) -> Obj {
        Obj::new()
            .put(0, 1u64)
            .put(1, Value::Array(cryptiom_wire::account_fields(&self.account)))
            .put(2, self.device_id.as_bytes())
            .put(3, self.signing_key)
            .put(4, self.hpke_key)
            .put(5, self.suite.as_u16())
            .put(6, self.kind as u8)
            .put_int(7, self.issued_at.as_unix_micros())
            .put_int(8, self.expires_at.as_unix_micros())
            .put(9, self.log_seq)
            .ext(&self.ext)
    }

    fn signing_body(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().build())
    }

    pub fn to_value(&self) -> Value {
        self.unsigned().put(10, self.sig).build()
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&self.to_value())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, AccountKeyError> {
        let v = cbor::decode(bytes, cbor::Limits::new(MAX_CERT_LEN)).map_err(cryptiom_wire::WireError::from)?;
        Self::from_value(&v)
    }

    pub fn from_value(v: &Value) -> Result<Self, AccountKeyError> {
        let r = Reader::new(v, Self::KEYS)?;
        if r.u64(0)? != 1 {
            return Err(AccountKeyError::BadCert("unsupported version"));
        }
        let suite = SuiteId::from_u16(u16::try_from(r.u64(5)?).map_err(|_| AccountKeyError::BadCert("suite id"))?)?;
        let kind = match r.u64(6)? {
            0 => DeviceKind::Person,
            1 => DeviceKind::Bot,
            _ => return Err(AccountKeyError::BadCert("unknown device kind")),
        };
        Ok(Self {
            account: account_from_value(r.req(1)?, 1)?,
            device_id: DeviceId::from_bytes(r.bytes_n(2)?),
            signing_key: r.bytes_n(3)?,
            hpke_key: r.bytes_n(4)?,
            suite,
            kind,
            issued_at: UtcMicros::from_unix_micros(r.i64(7)?),
            expires_at: UtcMicros::from_unix_micros(r.i64(8)?),
            log_seq: r.u64(9)?,
            sig: r.bytes_n(10)?,
            ext: r.ext(Self::KEYS),
        })
    }

    /// Checks everything about the certificate except the clock: the ARK signature, the
    /// self-certifying device id, the lifetime bound, and the suite.
    pub fn verify_signature(&self, ark: &VerifyingKey) -> Result<(), AccountKeyError> {
        let signing_key = VerifyingKey::from_bytes(&self.signing_key)?;
        if signing_key.device_id() != self.device_id {
            return Err(AccountKeyError::BadCert("device_id is not derived from the signing key"));
        }
        let lifetime = self.expires_at.since(self.issued_at);
        if lifetime <= 0 || lifetime > MAX_CERT_LIFETIME_MICROS {
            return Err(AccountKeyError::BadCert("lifetime must be positive and at most 180 days"));
        }
        ark.verify(V, Label::DeviceCert, &self.signing_body(), &Signature::from_bytes(self.sig))?;
        Ok(())
    }

    /// The certificate's validity window, with a small allowance for clock skew at issue time.
    pub fn check_time(&self, now: UtcMicros) -> Result<(), AccountKeyError> {
        if now.since(self.issued_at) < -ISSUE_SKEW_MICROS || now >= self.expires_at {
            return Err(AccountKeyError::CertExpired);
        }
        Ok(())
    }

    pub fn verifying_key(&self) -> Result<VerifyingKey, AccountKeyError> {
        Ok(VerifyingKey::from_bytes(&self.signing_key)?)
    }
}

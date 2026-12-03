//! Report bundles and their verification.
//!
//! RFC 0001 section 17. Moderators see encrypted content only when a user chooses to report it. A
//! report reveals the reported messages' keys and nothing else, and the moderator can verify that the
//! reported device really sent that exact content. No conversation key is ever escrowed.

use cryptiom_account_keys::{AccountKeyLog, DeviceCert, PinCheck, check_pin};
use cryptiom_attachments::AttachmentRef;
use cryptiom_core::{AccountRef, DeviceId, Head};
use cryptiom_crypto_suite::hash::sha256;
use cryptiom_crypto_suite::hpke::{self, HpkePublicKey, HpkeSecretKey, Sealed};
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_crypto_suite::CryptoError;
use cryptiom_group_keys::ratchet::MessageKey;
use cryptiom_messaging::{EncryptedEnvelope, Inner, MessagingError, Receipt};
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, Value, WireError, account_from_value, account_to_value, cbor, head_from_value, head_to_value};
use thiserror::Error;

pub use cryptiom_constants::shared::moderation::MAX_CONTEXT_MESSAGES;
use cryptiom_constants::shared::moderation::MAX_REPORT_LEN;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ModerationError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error(transparent)]
    Messaging(#[from] MessagingError),
    #[error("report has no reported message")]
    Empty,
    #[error("more than 50 context messages")]
    TooMuchContext,
    #[error("report signature is invalid")]
    BadSignature,
}

/// Who may read the report (section 17.1). The reporter chooses, and the client says who that is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination {
    /// Guild moderators: holders of `MODERATE_REPORTS`, who share a per-guild moderation key.
    GuildModerators = 0,
    /// The installation operator, with a separate per-installation moderation key.
    InstallationOperator = 1,
}

fn hpke_info(d: Destination) -> Vec<u8> {
    let mut v = b"RFC0001 report".to_vec();
    v.push(d as u8);
    v
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportedItem {
    /// The original envelope bytes, exactly as stored.
    pub envelope: Vec<u8>,
    pub receipt: Receipt,
    /// `msg_key[n]` for this message only: it exposes nothing else (section 10.5).
    pub msg_key: [u8; 32],
    pub sender_cert: DeviceCert,
    pub sender_log_head: Head,
    /// Attachment ciphertexts the reporter chose to include.
    pub attachments: Vec<Vec<u8>>,
    /// For a message sealed for chosen people only: the one-off key of that inner seal, so the moderator can open it too.
    /// It exposes this message and nothing else.
    pub inner_key: Option<[u8; 32]>,
}

impl ReportedItem {
    fn to_value(&self) -> Value {
        Obj::new()
            .put(0, self.envelope.as_slice())
            .put(1, self.receipt.to_value())
            .put(2, self.msg_key)
            .put(3, self.sender_cert.to_value())
            .put(4, head_to_value(&self.sender_log_head))
            .put_opt(5, (!self.attachments.is_empty()).then(|| Value::Array(self.attachments.iter().map(|a| Value::Bytes(a.clone())).collect())))
            .put_opt(6, self.inner_key.map(|k| k.to_vec()))
            .build()
    }

    fn from_value(v: &Value) -> Result<Self, ModerationError> {
        let r = Reader::new(v, &[0, 1, 2, 3, 4, 5, 6])?;
        Ok(Self {
            envelope: r.bytes(0)?.to_vec(),
            receipt: Receipt::from_value(r.req(1)?)?,
            msg_key: r.bytes_n(2)?,
            sender_cert: DeviceCert::from_value(r.req(3)?).map_err(|_| WireError::Field { key: 3, expected: "a device certificate" })?,
            sender_log_head: head_from_value(r.req(4)?, 4)?,
            attachments: r
                .opt_array(5)?
                .map(|a| a.iter().map(|x| x.as_bytes().map(<[u8]>::to_vec).ok_or(WireError::Field { key: 5, expected: "byte strings" })).collect::<Result<Vec<_>, _>>())
                .transpose()?
                .unwrap_or_default(),
            inner_key: r.opt_bytes_n::<32>(6)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub reported: Vec<ReportedItem>,
    pub context: Vec<ReportedItem>,
    pub reason: String,
    pub note: Option<String>,
    pub reporter: AccountRef,
    pub reporter_device: DeviceId,
    pub sig: [u8; 64],
    ext: Vec<(Value, Value)>,
}

impl Report {
    pub fn new(
        reporter_key: &SigningKey,
        reporter: AccountRef,
        reported: Vec<ReportedItem>,
        context: Vec<ReportedItem>,
        reason: &str,
        note: Option<&str>,
    ) -> Result<Self, ModerationError> {
        if reported.is_empty() {
            return Err(ModerationError::Empty);
        }
        if context.len() > MAX_CONTEXT_MESSAGES {
            return Err(ModerationError::TooMuchContext);
        }
        let mut r = Self { reported, context, reason: reason.to_owned(), note: note.map(str::to_owned), reporter, reporter_device: reporter_key.verifying_key().device_id(), sig: [0; 64], ext: vec![] };
        r.sig = reporter_key.sign(V, Label::Report, &r.signing_body()).to_bytes();
        Ok(r)
    }

    fn unsigned(&self) -> Obj {
        let items = |v: &[ReportedItem]| Value::Array(v.iter().map(ReportedItem::to_value).collect());
        Obj::new()
            .put(0, items(&self.reported))
            .put_opt(1, (!self.context.is_empty()).then(|| items(&self.context)))
            .put(2, self.reason.as_str())
            .put_opt(3, self.note.as_deref())
            .put(4, account_to_value(&self.reporter))
            .put(6, self.reporter_device.as_bytes())
            .ext(&self.ext)
    }

    fn signing_body(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().build())
    }

    /// The signed bytes of this report, for sealing.
    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().put(5, self.sig).build())
    }

    /// Reads a report from its bytes (the signature is checked separately, with [`verify_reporter`](Self::verify_reporter)).
    pub fn decode(bytes: &[u8]) -> Result<Self, ModerationError> {
        let v = cbor::decode(bytes, cbor::Limits::new(MAX_REPORT_LEN)).map_err(WireError::from)?;
        let r = Reader::new(&v, &[0, 1, 2, 3, 4, 5, 6])?;
        let items = |a: &[Value]| a.iter().map(ReportedItem::from_value).collect::<Result<Vec<_>, _>>();
        Ok(Self {
            reported: items(r.array(0)?)?,
            context: r.opt_array(1)?.map(items).transpose()?.unwrap_or_default(),
            reason: r.text(2)?.to_owned(),
            note: r.opt_text(3)?.map(str::to_owned),
            reporter: account_from_value(r.req(4)?, 4)?,
            reporter_device: DeviceId::from_bytes(r.bytes_n(6)?),
            sig: r.bytes_n(5)?,
            ext: r.ext(&[0, 1, 2, 3, 4, 5, 6]),
        })
    }

    /// Seals the bundle to a moderation key, for `POST /v1/reports`. The ordinary delivery service
    /// never holds a moderation private key.
    pub fn seal(&self, to: &HpkePublicKey, destination: Destination) -> Result<Sealed, ModerationError> {
        Ok(hpke::seal(to, &hpke_info(destination), b"", &self.encode())?)
    }

    pub fn open(sealed: &Sealed, key: &HpkeSecretKey, destination: Destination) -> Result<Self, ModerationError> {
        Self::decode(&hpke::open(key, &hpke_info(destination), b"", sealed)?)
    }

    /// The reporter's identity is visible to whoever receives the report, which deters false reports.
    pub fn verify_reporter(&self, reporter_device_key: &VerifyingKey) -> Result<(), ModerationError> {
        if reporter_device_key.device_id() != self.reporter_device {
            return Err(ModerationError::BadSignature);
        }
        reporter_device_key
            .verify(V, Label::Report, &self.signing_body(), &Signature::from_bytes(self.sig))
            .map_err(|_| ModerationError::BadSignature)
    }
}

// ---- verification (section 17.3) ----------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub detail: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ItemVerification {
    pub checks: Vec<Check>,
    /// The decrypted content, present only if decryption and the inner signature both passed.
    pub content: Option<Inner>,
    pub statement: Option<String>,
}

impl ItemVerification {
    pub fn passed(&self) -> bool {
        self.checks.iter().all(|c| c.ok)
    }
}

pub struct VerifyContext<'a> {
    /// The Installation Key of the server that issued the receipt.
    pub installation_key: &'a VerifyingKey,
    /// The sender account's Account Key Log, fetched and verified by the moderator.
    pub sender_log: &'a AccountKeyLog,
}

/// Runs every check of section 17.3 and reports each result separately, so a moderator sees exactly
/// what was and was not established.
pub fn verify_item(item: &ReportedItem, ctx: &VerifyContext<'_>) -> ItemVerification {
    let mut checks = vec![];
    let mut add = |name, res: Result<(), String>| checks.push(Check { name, ok: res.is_ok(), detail: res.err() });

    add("receipt-signature", item.receipt.verify_signature(ctx.installation_key).map_err(|e| e.to_string()));
    add(
        "envelope-matches-receipt",
        if item.receipt.matches_envelope(&item.envelope) { Ok(()) } else { Err("the envelope does not hash to the receipt's envelope_hash".into()) },
    );

    let envelope = EncryptedEnvelope::decode(&item.envelope);
    let mut content = None;
    match &envelope {
        Err(e) => {
            add("decrypts", Err(e.to_string()));
            add("inner-signature", Err("not reached".into()));
        }
        Ok(env) => {
            let key = MessageKey::from_bytes(env.header.key.map_or(0, |k| k.n), item.msg_key);
            match item.sender_cert.verifying_key() {
                Err(e) => {
                    add("decrypts", Err(e.to_string()));
                    add("inner-signature", Err("not reached".into()));
                }
                Ok(sender_key) => match env.open(&key, &sender_key) {
                    Ok(inner) => {
                        add("decrypts", Ok(()));
                        add("inner-signature", Ok(()));
                        content = Some(inner);
                    }
                    Err(MessagingError::BadSignature) | Err(MessagingError::SignerMismatch) => {
                        add("decrypts", Ok(()));
                        add("inner-signature", Err("the content is not signed by the certified device".into()));
                    }
                    Err(e) => {
                        add("decrypts", Err(e.to_string()));
                        add("inner-signature", Err("not reached".into()));
                    }
                },
            }
            add(
                "sender-matches-certificate",
                if env.header.sender == item.sender_cert.account && env.header.sender_device == item.sender_cert.device_id {
                    Ok(())
                } else {
                    Err("the header's sender is not the certificate's account and device".into())
                },
            );
        }
    }
    add("certificate-chain", ctx.sender_log.verify_cert(&item.sender_cert, item.receipt.server_accepted_at).map_err(|e| e.to_string()));
    add(
        "account-log-consistent",
        match check_pin(&item.sender_log_head, ctx.sender_log) {
            PinCheck::Same | PinCheck::Extends => Ok(()),
            PinCheck::Behind => Err("the supplied log is older than the head the sender gossiped".into()),
            PinCheck::Fork => Err("the supplied log forks from the head the sender gossiped".into()),
        },
    );
    if !item.attachments.is_empty() {
        let refs: Vec<AttachmentRef> = content.iter().flat_map(|c| c.attachments.iter()).filter_map(|v| AttachmentRef::from_value(v).ok()).collect();
        let all = item.attachments.iter().all(|a| refs.iter().any(|r| r.id == sha256(a)));
        add("attachments", if all { Ok(()) } else { Err("an attachment does not match any id in the message".into()) });
    }

    let passed = checks.iter().all(|c| c.ok);
    let statement = (passed && envelope.is_ok()).then(|| {
        format!("Device {} of account {}:{} sent this content, and the server accepted it at position {}.", item.sender_cert.device_id, item.sender_cert.account.issuer, item.sender_cert.account.subject, item.receipt.channel_seq)
    });
    ItemVerification { checks, content: if passed { content } else { None }, statement }
}

#[cfg(test)]
mod tests;

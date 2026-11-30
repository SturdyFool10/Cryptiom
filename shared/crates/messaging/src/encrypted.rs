//! Encrypted messages (RFC 0001 section 11.2).
//!
//! The device signature is inside the ciphertext: the server holds no portable proof of who wrote
//! what, while recipients and reporters do. AEAD authentication proves only that the sender holds
//! the epoch secret, so the signature is always checked.

use cryptiom_crypto_suite::aead;
use cryptiom_crypto_suite::hash::sha256;
use cryptiom_crypto_suite::padding;
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_group_keys::ratchet::MessageKey;
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, Value, WireError, cbor};

use crate::error::MessagingError;
use crate::header::{Header, SecurityMode};
use crate::{MAX_ENCRYPTED_ENVELOPE, MAX_ENCRYPTED_PLAINTEXT, MIN_PADDED_PLAINTEXT};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InnerKind {
    Message = 0,
    Edit = 1,
    Reaction = 2,
    ReactionRemove = 3,
    Poll = 4,
    System = 5,
    /// A vote on a poll: the poll's message id and the chosen option numbers. A person's latest vote replaces their earlier one.
    Vote = 6,
}

/// The decrypted, signed content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inner {
    pub kind: InnerKind,
    /// Kind-specific body: text, edit target and new body, emoji, and so on.
    pub body: Value,
    /// Attachment references (see the `attachments` crate); opaque here.
    pub attachments: Vec<Value>,
    pub reply_to: Option<[u8; 16]>,
    pub thread_id: Option<[u8; 16]>,
}

impl Inner {
    fn unsigned(&self) -> Obj {
        Obj::new()
            .put(0, self.kind as u8)
            .put(1, self.body.clone())
            .put_opt(2, (!self.attachments.is_empty()).then(|| Value::Array(self.attachments.clone())))
            .put_opt(3, self.reply_to)
            .put_opt(4, self.thread_id)
    }

    /// `dCBOR(Header) || SHA-256(dCBOR(Inner without key 5))`
    fn signing_body(&self, header_bytes: &[u8]) -> Vec<u8> {
        let inner_hash = sha256(&cbor::to_bytes(&self.unsigned().build()));
        [header_bytes, &inner_hash].concat()
    }

    fn from_value(v: &Value) -> Result<(Self, [u8; 64]), MessagingError> {
        let r = Reader::new(v, &[0, 1, 2, 3, 4, 5])?;
        let kind = match r.u64(0)? {
            0 => InnerKind::Message,
            1 => InnerKind::Edit,
            2 => InnerKind::Reaction,
            3 => InnerKind::ReactionRemove,
            4 => InnerKind::Poll,
            5 => InnerKind::System,
            6 => InnerKind::Vote,
            _ => return Err(MessagingError::Malformed("unknown inner kind")),
        };
        let inner = Self {
            kind,
            body: r.req(1)?.clone(),
            attachments: r.opt_array(2)?.map(<[Value]>::to_vec).unwrap_or_default(),
            reply_to: r.opt_bytes_n(3)?,
            thread_id: r.opt_bytes_n(4)?,
        };
        Ok((inner, r.bytes_n(5)?))
    }
}

/// `{0: Header, 1: AEAD(aead_key, nonce, AD = dCBOR(Header), Pad(dCBOR(Inner)))}`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedEnvelope {
    pub header: Header,
    pub ciphertext: Vec<u8>,
}

impl EncryptedEnvelope {
    /// Signs `inner` with the sender's device key, pads it, and encrypts it under `message_key`.
    pub fn seal(device_key: &SigningKey, header: Header, inner: &Inner, message_key: &MessageKey) -> Result<Self, MessagingError> {
        if header.mode != SecurityMode::Encrypted {
            return Err(MessagingError::Malformed("header is not in encrypted mode"));
        }
        header.validate_shape()?;
        if device_key.verifying_key().device_id() != header.sender_device {
            return Err(MessagingError::SignerMismatch);
        }
        let key_ref = header.key.ok_or(MessagingError::Malformed("an encrypted header must carry a key reference"))?;
        if message_key.n != key_ref.n {
            return Err(MessagingError::Malformed("message key does not match the header's n"));
        }
        let header_bytes = header.encode();
        let sig = device_key.sign(V, Label::MsgEncrypted, &inner.signing_body(&header_bytes));
        let signed = inner.unsigned().put(5, sig.to_bytes()).build();
        let plain = cbor::to_bytes(&signed);
        if plain.len() > MAX_ENCRYPTED_PLAINTEXT {
            return Err(MessagingError::Malformed("plaintext exceeds 16 KiB"));
        }
        let (key, nonce) = message_key.aead(&header.message_id)?;
        let ciphertext = aead::seal(&key, &nonce, &header_bytes, &padding::pad(&plain, MIN_PADDED_PLAINTEXT))?;
        Ok(Self { header, ciphertext })
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&Obj::new().put(0, self.header.to_value()).put(1, self.ciphertext.as_slice()).build())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, MessagingError> {
        let v = cbor::decode(bytes, cbor::Limits::new(MAX_ENCRYPTED_ENVELOPE)).map_err(WireError::from)?;
        let r = Reader::new(&v, &[0, 1])?;
        let header = Header::from_value(r.req(0)?)?;
        if header.mode != SecurityMode::Encrypted {
            return Err(MessagingError::Malformed("not an encrypted envelope"));
        }
        header.validate_shape()?;
        Ok(Self { header, ciphertext: r.bytes(1)?.to_vec() })
    }

    /// Decrypts and fully verifies. `sender_key` is the verifying key of the device named in the
    /// header, taken from a certificate the caller has already chained to the sender's ARK.
    pub fn open(&self, message_key: &MessageKey, sender_key: &VerifyingKey) -> Result<Inner, MessagingError> {
        if sender_key.device_id() != self.header.sender_device {
            return Err(MessagingError::SignerMismatch);
        }
        let header_bytes = self.header.encode();
        let (key, nonce) = message_key.aead(&self.header.message_id)?;
        let padded = aead::open(&key, &nonce, &header_bytes, &self.ciphertext)?;
        let plain = padding::unpad(&padded)?;
        let v = cbor::decode(plain, cbor::Limits::new(MAX_ENCRYPTED_PLAINTEXT)).map_err(WireError::from)?;
        let (inner, sig) = Inner::from_value(&v)?;
        sender_key
            .verify(V, Label::MsgEncrypted, &inner.signing_body(&header_bytes), &Signature::from_bytes(sig))
            .map_err(|_| MessagingError::BadSignature)?;
        Ok(inner)
    }
}

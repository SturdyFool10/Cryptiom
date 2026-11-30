//! Sign-only messages (RFC 0001 section 11.3): plaintext, signed by the sending device.

use cryptiom_crypto_suite::sign::{SigningKey, VerifyingKey, sign_map, verify_map};
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, Value, WireError, cbor};

use crate::error::MessagingError;
use crate::header::{Header, SecurityMode};
use crate::{MAX_SIGN_ONLY_ATTACHMENTS, MAX_SIGN_ONLY_CONTENT};

const MAX_ENVELOPE: usize = MAX_SIGN_ONLY_CONTENT + 8 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignOnlyEnvelope {
    pub header: Header,
    /// e.g. `text/markdown`
    pub content_type: String,
    pub content: Vec<u8>,
    /// SHA-256 digests of plaintext attachments.
    pub attachment_digests: Vec<[u8; 32]>,
    pub reply_to: Option<[u8; 16]>,
    value: Value,
}

impl SignOnlyEnvelope {
    pub fn sign(
        device_key: &SigningKey,
        header: Header,
        content_type: &str,
        content: Vec<u8>,
        attachment_digests: Vec<[u8; 32]>,
        reply_to: Option<[u8; 16]>,
    ) -> Result<Self, MessagingError> {
        if header.mode != SecurityMode::SignOnly {
            return Err(MessagingError::Malformed("header is not in sign-only mode"));
        }
        header.validate_shape()?;
        if device_key.verifying_key().device_id() != header.sender_device {
            return Err(MessagingError::SignerMismatch);
        }
        if content.len() > MAX_SIGN_ONLY_CONTENT || attachment_digests.len() > MAX_SIGN_ONLY_ATTACHMENTS {
            return Err(MessagingError::Malformed("content or attachment limit exceeded"));
        }
        let entries = Obj::new()
            .put(0, header.to_value())
            .put(1, content_type)
            .put(2, content.as_slice())
            .put(3, Value::Array(attachment_digests.iter().map(|d| Value::Bytes(d.to_vec())).collect()))
            .put_opt(4, reply_to)
            .entries();
        let value = Value::Map(sign_map(device_key, V, Label::MsgSignOnly, entries, 5)?);
        Ok(Self { header, content_type: content_type.to_owned(), content, attachment_digests, reply_to, value })
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&self.value)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, MessagingError> {
        let value = cbor::decode(bytes, cbor::Limits::new(MAX_ENVELOPE)).map_err(WireError::from)?;
        let r = Reader::new(&value, &[0, 1, 2, 3, 4, 5])?;
        let header = Header::from_value(r.req(0)?)?;
        if header.mode != SecurityMode::SignOnly {
            return Err(MessagingError::Malformed("not a sign-only envelope"));
        }
        header.validate_shape()?;
        let digests = r
            .array(3)?
            .iter()
            .map(|d| d.as_bytes().and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or(WireError::Field { key: 3, expected: "32-byte digests" }))
            .collect::<Result<Vec<_>, _>>()?;
        if r.bytes(2)?.len() > MAX_SIGN_ONLY_CONTENT || digests.len() > MAX_SIGN_ONLY_ATTACHMENTS {
            return Err(MessagingError::Malformed("content or attachment limit exceeded"));
        }
        Ok(Self {
            header,
            content_type: r.text(1)?.to_owned(),
            content: r.bytes(2)?.to_vec(),
            attachment_digests: digests,
            reply_to: r.opt_bytes_n(4)?,
            value: value.clone(),
        })
    }

    /// Checks the signature and that the signer is the device the header names.
    pub fn verify(&self, sender_key: &VerifyingKey) -> Result<(), MessagingError> {
        if sender_key.device_id() != self.header.sender_device {
            return Err(MessagingError::SignerMismatch);
        }
        verify_map(sender_key, V, Label::MsgSignOnly, &self.value, 5).map_err(|_| MessagingError::BadSignature)
    }
}

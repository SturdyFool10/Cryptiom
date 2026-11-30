//! Messages sealed so that particular people cannot read them.
//!
//! A channel's messages are normally encrypted under keys every member of its key group holds. When you have ignored or blocked
//! someone, your own messages in the channels you share with them are instead sealed under a fresh random key that is wrapped
//! (HPKE, to each device's certified key) for everyone *except* them, inside the usual channel encryption. They still receive
//! the message but cannot open it, and see "you do not have the encryption key to see this message". Everyone else is
//! unaffected, and other people's messages stay readable to them: only the person who ignored or blocked pays the extra cost, and
//! only for their own messages. If many people block the same person they lose most of the conversation, which is the
//! point of the feature.
//!
//! The sealed part holds the text, display name, reply target and attachment references (an attachment reference carries the
//! file's key, so leaving it out is what keeps the file from them too).

use cryptiom_core::{ChannelId, DeviceId, GuildId};
use cryptiom_crypto_suite::aead::{self, AeadKey, NONCE_LEN};
use cryptiom_crypto_suite::hpke::{self, HpkePublicKey, HpkeSecretKey, Sealed};
use cryptiom_crypto_suite::random;
use cryptiom_wire::{Obj, Reader, Value, cbor};

use crate::{ClientError, Result};

/// Most devices one restricted message is wrapped for; beyond that the message cannot be sent restricted.
pub const MAX_RECIPIENT_DEVICES: usize = 2000;

fn local(m: impl Into<String>) -> ClientError {
    ClientError::Local(m.into())
}

fn aad(guild: &GuildId, channel: &ChannelId) -> Vec<u8> {
    [b"cryptiom restricted message v1".as_slice(), guild.as_bytes(), channel.as_bytes()].concat()
}

fn info(guild: &GuildId, channel: &ChannelId, device: &DeviceId) -> Vec<u8> {
    [b"cryptiom restricted key v1".as_slice(), guild.as_bytes(), channel.as_bytes(), device.as_bytes()].concat()
}

/// Seals `secret` (a CBOR value) so only the listed devices can open it.
pub fn seal(guild: &GuildId, channel: &ChannelId, recipients: &[(DeviceId, HpkePublicKey)], secret: &Value) -> Result<Vec<u8>> {
    seal_keyed(guild, channel, recipients, secret).map(|(blob, _)| blob)
}

/// Like [`seal`], also returning the one-off key the secret was sealed under (for a reporter to disclose later).
pub fn seal_keyed(guild: &GuildId, channel: &ChannelId, recipients: &[(DeviceId, HpkePublicKey)], secret: &Value) -> Result<(Vec<u8>, [u8; 32])> {
    if recipients.len() > MAX_RECIPIENT_DEVICES {
        return Err(local(format!("this channel has {} devices to seal to, more than the {MAX_RECIPIENT_DEVICES} a restricted message supports", recipients.len())));
    }
    let raw: [u8; 32] = random::array().map_err(|e| local(format!("making a message key: {e}")))?;
    let key = AeadKey::from_bytes(raw);
    let nonce: [u8; NONCE_LEN] = random::array().map_err(|e| local(e.to_string()))?;
    let ciphertext = aead::seal(&key, &nonce, &aad(guild, channel), &cbor::to_bytes(secret)).map_err(|e| local(format!("sealing the message: {e}")))?;
    // The wrapped copies of the message key, one per device.
    let mut wraps = Vec::with_capacity(recipients.len());
    for (device, public) in recipients {
        let sealed = hpke::seal(public, &info(guild, channel, device), b"", raw.as_slice()).map_err(|e| local(format!("wrapping the message key: {e}")))?;
        wraps.push(Value::Array(vec![Value::Bytes(device.as_bytes().to_vec()), Value::Bytes(sealed.enc.to_vec()), Value::Bytes(sealed.ciphertext)]));
    }
    Ok((cbor::to_bytes(&Obj::new().put(0, nonce.as_slice()).put(1, ciphertext.as_slice()).put(2, Value::Array(wraps)).build()), raw))
}

/// Opens a sealed part with this device's key. `None` when there is no wrapped key for this device (it was left out) or
/// anything does not verify.
pub fn open(blob: &[u8], guild: &GuildId, channel: &ChannelId, me: &DeviceId, my_key: &HpkeSecretKey) -> Option<Value> {
    open_keyed(blob, guild, channel, me, my_key).map(|(v, _)| v)
}

/// Opens a sealed part with the one-off key itself, as a moderator does with a key a reporter disclosed.
pub fn open_with_key(blob: &[u8], guild: &GuildId, channel: &ChannelId, key: [u8; 32]) -> Option<Value> {
    let v = cbor::decode(blob, cbor::Limits::new(512 * 1024)).ok()?;
    let r = Reader::new(&v, &[0, 1, 2]).ok()?;
    let (nonce, ciphertext): ([u8; NONCE_LEN], &[u8]) = (r.bytes_n(0).ok()?, r.bytes(1).ok()?);
    let plain = aead::open(&AeadKey::from_bytes(key), &nonce, &aad(guild, channel), ciphertext).ok()?;
    cbor::decode(&plain, cbor::Limits::new(256 * 1024)).ok()
}

/// Like [`open`], also returning the one-off key (so this device can disclose the message if it chooses to report it).
pub fn open_keyed(blob: &[u8], guild: &GuildId, channel: &ChannelId, me: &DeviceId, my_key: &HpkeSecretKey) -> Option<(Value, [u8; 32])> {
    let v = cbor::decode(blob, cbor::Limits::new(512 * 1024)).ok()?;
    let r = Reader::new(&v, &[0, 1, 2]).ok()?;
    let (nonce, ciphertext): ([u8; NONCE_LEN], &[u8]) = (r.bytes_n(0).ok()?, r.bytes(1).ok()?);
    let wrap = r.array(2).ok()?.iter().find_map(|w| {
        let Value::Array(parts) = w else { return None };
        let device = <[u8; 16]>::try_from(parts.first()?.as_bytes()?).ok()?;
        (device == *me.as_bytes()).then(|| Sealed { enc: parts.get(1).and_then(Value::as_bytes).and_then(|b| <[u8; 32]>::try_from(b).ok()).unwrap_or([0; 32]), ciphertext: parts.get(2).and_then(Value::as_bytes).map(<[u8]>::to_vec).unwrap_or_default() })
    })?;
    let key_bytes = hpke::open(my_key, &info(guild, channel, me), b"", &wrap).ok()?;
    let raw = <[u8; 32]>::try_from(key_bytes.as_slice()).ok()?;
    let plain = aead::open(&AeadKey::from_bytes(raw), &nonce, &aad(guild, channel), ciphertext).ok()?;
    Some((cbor::decode(&plain, cbor::Limits::new(256 * 1024)).ok()?, raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_listed_devices_can_open_a_sealed_message() {
        let (guild, channel) = (GuildId::new_v7(), ChannelId::new_v7());
        let (a, b, c) = (DeviceId::from_bytes([1; 16]), DeviceId::from_bytes([2; 16]), DeviceId::from_bytes([3; 16]));
        let ((ska, pka), (skb, pkb), (skc, _pkc)) = (hpke::generate_keypair(), hpke::generate_keypair(), hpke::generate_keypair());
        let secret = Obj::new().put(0, "hello, 世界 🎉").put(1, "alice").build();
        // `c` is left out.
        let blob = seal(&guild, &channel, &[(a, pka), (b, pkb)], &secret).unwrap();
        assert_eq!(open(&blob, &guild, &channel, &a, &ska), Some(secret.clone()));
        assert_eq!(open(&blob, &guild, &channel, &b, &skb), Some(secret.clone()));
        assert_eq!(open(&blob, &guild, &channel, &c, &skc), None, "left out");
        assert_eq!(open(&blob, &guild, &channel, &a, &skb), None, "the wrong key");
        // It is bound to the channel it was sent in.
        assert_eq!(open(&blob, &guild, &ChannelId::new_v7(), &a, &ska), None);
        // Damage anywhere makes it unreadable, not wrong.
        let mut damaged = blob.clone();
        if let Some(byte) = damaged.get_mut(40) {
            *byte ^= 0xff;
        }
        assert_eq!(open(&damaged, &guild, &channel, &a, &ska), None);
    }
}

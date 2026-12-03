//! The encrypted account vault (RFC 0001 section 13.3).
//!
//! An encrypted key-value store on the Identity Server holding settings, contacts, the block list,
//! read state, and the list of guilds a user has joined. Only the user's devices can read it. The
//! server sees entry count, size bucket, and write timing; entry ids are random so they do not reveal type.

use std::collections::HashMap;

use cryptiom_crypto_suite::aead::{self, AeadKey, NONCE_LEN};
use cryptiom_crypto_suite::padding;
use cryptiom_crypto_suite::sign::{Signature, SigningKey, VerifyingKey};
use cryptiom_crypto_suite::{CryptoError, random};
use cryptiom_wire::{Label, Obj, PROTOCOL_VERSION as V, Reader, Value, WireError, cbor};
use thiserror::Error;

pub use cryptiom_constants::shared::account_vault::DEFAULT_QUOTA_BYTES;
use cryptiom_constants::shared::account_vault::BUCKET;
use cryptiom_constants::shared::account_vault::MAX_CONTENT;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VaultError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("entry signature is invalid")]
    BadSignature,
    #[error("version conflict: the vault is at version {current}")]
    VersionConflict { current: u64 },
    #[error("vault quota exceeded")]
    QuotaExceeded,
}

/// `{0: entry_id, 1: version, 2: AEAD(vault_key, AD = entry_id || version, Pad1KiB(dCBOR(content))), 3: sig}`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultEntry {
    pub entry_id: [u8; 16],
    pub version: u64,
    /// `nonce || ciphertext`
    pub ciphertext: Vec<u8>,
    pub sig: [u8; 64],
    ext: Vec<(Value, Value)>,
}

fn aad(entry_id: &[u8; 16], version: u64) -> Vec<u8> {
    [&entry_id[..], &version.to_be_bytes()].concat()
}

impl VaultEntry {
    pub fn new_id() -> Result<[u8; 16], CryptoError> {
        random::array()
    }

    /// Encrypts `content` for the vault and signs the entry with a device key, so the account's other
    /// devices can tell it came from one of them.
    pub fn seal(vault_key: &[u8; 32], device_key: &SigningKey, entry_id: [u8; 16], version: u64, content: &Value) -> Result<Self, VaultError> {
        let plain = cbor::encode(content).map_err(WireError::from)?;
        if plain.len() > MAX_CONTENT {
            return Err(VaultError::QuotaExceeded);
        }
        let nonce: [u8; NONCE_LEN] = random::array()?;
        let mut ciphertext = nonce.to_vec();
        ciphertext.extend(aead::seal(&AeadKey::from_bytes(*vault_key), &nonce, &aad(&entry_id, version), &padding::pad_to_multiple(&plain, BUCKET))?);
        let mut e = Self { entry_id, version, ciphertext, sig: [0; 64], ext: vec![] };
        e.sig = device_key.sign(V, Label::VaultEntry, &e.signing_body()).to_bytes();
        Ok(e)
    }

    fn unsigned(&self) -> Obj {
        Obj::new().put(0, self.entry_id).put(1, self.version).put(2, self.ciphertext.as_slice()).ext(&self.ext)
    }

    fn signing_body(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().build())
    }

    pub fn encode(&self) -> Vec<u8> {
        cbor::to_bytes(&self.unsigned().put(3, self.sig).build())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, VaultError> {
        let v = cbor::decode(bytes, cbor::Limits::new(MAX_CONTENT * 2)).map_err(WireError::from)?;
        let r = Reader::new(&v, &[0, 1, 2, 3])?;
        Ok(Self { entry_id: r.bytes_n(0)?, version: r.u64(1)?, ciphertext: r.bytes(2)?.to_vec(), sig: r.bytes_n(3)?, ext: r.ext(&[0, 1, 2, 3]) })
    }

    pub fn verify_signature(&self, device_key: &VerifyingKey) -> Result<(), VaultError> {
        device_key.verify(V, Label::VaultEntry, &self.signing_body(), &Signature::from_bytes(self.sig)).map_err(|_| VaultError::BadSignature)
    }

    pub fn open(&self, vault_key: &[u8; 32]) -> Result<Value, VaultError> {
        let Some((nonce, ct)) = self.ciphertext.split_first_chunk::<NONCE_LEN>() else {
            return Err(CryptoError::AeadFailure.into());
        };
        let padded = aead::open(&AeadKey::from_bytes(*vault_key), nonce, &aad(&self.entry_id, self.version), ct)?;
        let plain = padding::unpad(&padded)?;
        Ok(cbor::decode(plain, cbor::Limits::new(MAX_CONTENT)).map_err(WireError::from)?)
    }
}

/// The storage contract: compare-and-swap on `version` makes concurrent device writes safe.
pub trait VaultStore {
    /// `expected` is the version the writer last saw (`None` for a new entry).
    fn put(&mut self, entry: VaultEntry, expected: Option<u64>) -> Result<(), VaultError>;
    fn get(&self, entry_id: &[u8; 16]) -> Option<&VaultEntry>;
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn used_bytes(&self) -> usize;
}

/// In-memory implementation of the contract, used by tests and as the reference for adapters.
pub struct MemoryVault {
    entries: HashMap<[u8; 16], VaultEntry>,
    quota: usize,
}

impl MemoryVault {
    pub fn new(quota: usize) -> Self {
        Self { entries: HashMap::new(), quota }
    }
}

impl VaultStore for MemoryVault {
    fn put(&mut self, entry: VaultEntry, expected: Option<u64>) -> Result<(), VaultError> {
        let current = self.entries.get(&entry.entry_id).map(|e| e.version);
        if current != expected {
            return Err(VaultError::VersionConflict { current: current.unwrap_or(0) });
        }
        if entry.version != current.map_or(1, |c| c + 1) {
            return Err(VaultError::VersionConflict { current: current.unwrap_or(0) });
        }
        let old = self.entries.get(&entry.entry_id).map_or(0, |e| e.ciphertext.len());
        if self.used_bytes() - old + entry.ciphertext.len() > self.quota {
            return Err(VaultError::QuotaExceeded);
        }
        self.entries.insert(entry.entry_id, entry);
        Ok(())
    }

    fn get(&self, entry_id: &[u8; 16]) -> Option<&VaultEntry> {
        self.entries.get(entry_id)
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn used_bytes(&self) -> usize {
        self.entries.values().map(|e| e.ciphertext.len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn content(s: &str) -> Value {
        Value::Map(vec![(Value::Uint(0), Value::Text(s.into()))])
    }

    #[test]
    fn seal_open_round_trip_with_padding_buckets() {
        let (vk, dev) = ([4u8; 32], SigningKey::generate().unwrap());
        let id = VaultEntry::new_id().unwrap();
        let small = VaultEntry::seal(&vk, &dev, id, 1, &content("a")).unwrap();
        let big = VaultEntry::seal(&vk, &dev, id, 1, &content(&"b".repeat(900))).unwrap();
        assert_eq!(small.ciphertext.len(), big.ciphertext.len(), "both fit one 1 KiB bucket");
        let back = VaultEntry::decode(&small.encode()).unwrap();
        assert_eq!(back.open(&vk).unwrap(), content("a"));
        assert!(back.verify_signature(&dev.verifying_key()).is_ok());
        assert!(back.verify_signature(&SigningKey::generate().unwrap().verifying_key()).is_err());
    }

    #[test]
    fn entries_are_bound_to_their_id_and_version() {
        let (vk, dev) = ([4u8; 32], SigningKey::generate().unwrap());
        let e = VaultEntry::seal(&vk, &dev, [1; 16], 3, &content("x")).unwrap();
        assert!(e.open(&[5u8; 32]).is_err(), "wrong vault key");
        assert!(VaultEntry { version: 4, ..e.clone() }.open(&vk).is_err(), "a server cannot roll an entry to another version");
        assert!(VaultEntry { entry_id: [2; 16], ..e.clone() }.open(&vk).is_err(), "or move it to another id");
        assert!(VaultEntry { version: 4, ..e }.verify_signature(&dev.verifying_key()).is_err());
    }

    #[test]
    fn compare_and_swap_between_devices() {
        let (vk, dev) = ([4u8; 32], SigningKey::generate().unwrap());
        let mut vault = MemoryVault::new(DEFAULT_QUOTA_BYTES);
        let id = [1; 16];
        vault.put(VaultEntry::seal(&vk, &dev, id, 1, &content("v1")).unwrap(), None).unwrap();
        vault.put(VaultEntry::seal(&vk, &dev, id, 2, &content("v2")).unwrap(), Some(1)).unwrap();
        // A second device that last saw version 1 loses the race and must merge.
        let stale = VaultEntry::seal(&vk, &dev, id, 2, &content("other")).unwrap();
        assert_eq!(vault.put(stale, Some(1)), Err(VaultError::VersionConflict { current: 2 }));
        assert_eq!(vault.put(VaultEntry::seal(&vk, &dev, id, 1, &content("dup")).unwrap(), None), Err(VaultError::VersionConflict { current: 2 }), "cannot recreate");
        assert_eq!(vault.put(VaultEntry::seal(&vk, &dev, id, 9, &content("skip")).unwrap(), Some(2)), Err(VaultError::VersionConflict { current: 2 }), "versions step by one");
        assert_eq!(vault.get(&id).unwrap().open(&vk).unwrap(), content("v2"));
    }

    #[test]
    fn quota_is_enforced() {
        let (vk, dev) = ([4u8; 32], SigningKey::generate().unwrap());
        let mut vault = MemoryVault::new(2200);
        vault.put(VaultEntry::seal(&vk, &dev, [1; 16], 1, &content("a")).unwrap(), None).unwrap();
        vault.put(VaultEntry::seal(&vk, &dev, [2; 16], 1, &content("b")).unwrap(), None).unwrap();
        assert_eq!(vault.put(VaultEntry::seal(&vk, &dev, [3; 16], 1, &content("c")).unwrap(), None), Err(VaultError::QuotaExceeded));
        assert_eq!(vault.len(), 2);
        // Replacing an entry only counts the difference.
        vault.put(VaultEntry::seal(&vk, &dev, [1; 16], 2, &content("a2")).unwrap(), Some(1)).unwrap();
    }
}

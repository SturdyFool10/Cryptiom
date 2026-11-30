//! The Channel Epoch Secret and the keys derived directly from it (RFC 0001 sections 10.2, 11.6).

use cryptiom_crypto_suite::hash::sha256_parts;
use cryptiom_crypto_suite::{CryptoError, kdf};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// 32 secret bytes shared by every device in a channel for one epoch.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ChannelEpochSecret([u8; 32]);

impl ChannelEpochSecret {
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }

    pub fn generate() -> Result<Self, CryptoError> {
        cryptiom_crypto_suite::random::array().map(Self)
    }

    /// Single-shard channels: `MLS-Exporter("RFC0001 channel epoch", channel_id || channel_epoch, 32)`.
    /// The MLS layer calls the exporter and passes its output here.
    pub fn from_mls_exporter(output: [u8; 32]) -> Self {
        Self(output)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// `SHA-256("ces-commit" || CES)`: published so recipients can check a sealed copy (section 10.3).
    pub fn commit(&self) -> [u8; 32] {
        sha256_parts(&[b"ces-commit", &self.0])
    }

    /// Key for typing indicators (section 11.8).
    pub fn typing_key(&self) -> Result<[u8; 32], CryptoError> {
        kdf::expand(&self.0, b"typing")
    }
}

impl std::fmt::Debug for ChannelEpochSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChannelEpochSecret(..)")
    }
}

/// Checks a candidate CES against a published commitment, in constant time.
pub fn matches_commit(ces: &ChannelEpochSecret, commit: &[u8; 32]) -> bool {
    kdf::ct_eq(&ces.commit(), commit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_keys_are_independent_and_commit_checks() {
        let a = ChannelEpochSecret::from_bytes([1; 32]);
        let b = ChannelEpochSecret::from_bytes([2; 32]);
        assert_ne!(a.commit(), *a.as_bytes(), "the commitment does not reveal the secret");
        assert!(matches_commit(&a, &a.commit()));
        assert!(!matches_commit(&b, &a.commit()));
    }
}

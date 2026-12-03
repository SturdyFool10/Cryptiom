//! Constants of `cryptiom-crypto-suite` (shared/crates/crypto-suite), by the module they were in.

pub mod aead {
    pub const KEY_LEN: usize = 32;
    pub const NONCE_LEN: usize = 12;
    pub const TAG_LEN: usize = 16;
}
pub mod hpke {
    pub const PUBLIC_KEY_LEN: usize = 32;
    pub const SECRET_KEY_LEN: usize = 32;
    pub const ENC_LEN: usize = 32;
}
pub mod passphrase {
    pub const MIN_SALT_LEN: usize = 16;
}
pub mod password {
    pub const SALT_DOMAIN: &[u8] = b"cryptiom password salt v1\0";
    pub const RECORD_VERSION: u8 = 1;
    pub const RECORD_LEN: usize = 1 + 12 + 16 + 32;
    pub const SEAL_DOMAIN: &[u8] = b"cryptiom password seal v1\0";
}
pub mod sign {
    pub const PUBLIC_KEY_LEN: usize = 32;
    pub const SECRET_KEY_LEN: usize = 32;
    pub const SIGNATURE_LEN: usize = 64;
}

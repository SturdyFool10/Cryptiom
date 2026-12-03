//! Constants of `cryptiom-auth-passkey` (backend/crates/auth-passkey), by the module they were in.

pub const UP: u8 = 0x01;
pub const UV: u8 = 0x04;
pub const BE: u8 = 0x08;
pub const AT: u8 = 0x40;
pub mod cbor {
    pub const MAX_DEPTH: u32 = 6;
    pub const MAX_ITEMS: usize = 64;
}

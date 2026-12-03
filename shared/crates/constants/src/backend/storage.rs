//! Constants of `cryptiom-storage` (backend/crates/storage), by the module they were in.

pub mod backup_crypt {
    pub const MAGIC: &[u8; 16] = b"CRYPTIOM-BACKUP1";
    pub const INFO: &[u8] = b"RFC0001 backup";
    pub const CHUNK: usize = 64 * 1024;
}
pub mod outbox {
    /// After this many failed deliveries an item is dead-lettered (RFC 0001 section 19.2).
    pub const MAX_DELIVERY_ATTEMPTS: u32 = 10;
}

//! Constants of `cryptiom-attachments` (shared/crates/attachments), by the module they were in.

pub const CHUNK_SIZE: usize = 64 * 1024;
pub const PREFIX_LEN: usize = 8;
/// The largest file (before encryption) of any kind: 1 GB.
pub const MAX_FILE_BYTES: u64 = 1_000_000_000;
/// The most a stored upload (the ciphertext) can be: a 1 GB file, padded (Padmé adds at most about 3.5% at this size) and with a 16 byte tag on
/// each 64 KiB chunk.
pub const MAX_STORED_BYTES: usize = 1_100_000_000;
/// The limit for [`encrypt`] and [`decrypt`], which hold the whole file in memory; big files use [`Sealer`] and [`decrypt_to`].
pub const DEFAULT_MAX_FILE_BYTES: usize = 25 * 1024 * 1024;

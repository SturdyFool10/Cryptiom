//! Constants of `cryptiom-auth-recovery` (shared/crates/auth-recovery), by the module they were in.

pub const CODES_PER_KIT: usize = 10;
pub const CODE_BYTES: usize = 16;
pub const CODE_CHARS: usize = 26;
pub const HKDF_SALT: &[u8] = b"RFC0001 recovery";
/// Crockford base32 (no I, L, O, U).
pub const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

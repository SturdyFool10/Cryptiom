//! Constants of `cryptiom-invites` (shared/crates/invites), by the module they were in.

pub const MAX_INVITE_LEN: usize = 1024;
pub const SCHEME: &str = "cryptiom";
/// The port a server listens on when its address names none, so a short invite link can leave it out.
pub const DEFAULT_PORT: u16 = 7443;
/// An invite code is this many random bits (twenty characters of five bits each). The hash of its proof is in the guild log, where every member can
/// see it, so this has to be far more than anyone can try; 2^100 is.
pub const CODE_BITS: usize = 100;

//! Proof of work for open and approval registration (RFC 0001 section 8.5).
//!
//! Argon2id over a nonce, salted with the server's challenge; the output must start with `bits` zero
//! bits. Memory-hard so a GPU farm gains little over a desktop.

use crate::passphrase::{Argon2Params, derive_key};

/// Whether `nonce` satisfies the challenge.
pub fn pow_ok(challenge: &[u8; 16], nonce: &[u8], bits: u32, params: Argon2Params) -> bool {
    let Ok(out) = derive_key(nonce, challenge, params) else { return false };
    leading_zero_bits(&*out) >= bits
}

/// Finds a nonce by counting up. Takes about `2^bits` hashes on average. `None` only if every 64-bit nonce fails, which
/// would take longer than the universe has existed.
pub fn solve_pow(challenge: &[u8; 16], bits: u32, params: Argon2Params) -> Option<Vec<u8>> {
    (0u64..).map(|n| n.to_be_bytes().to_vec()).find(|n| pow_ok(challenge, n, bits, params))
}

fn leading_zero_bits(b: &[u8]) -> u32 {
    let mut n = 0;
    for byte in b {
        if *byte == 0 {
            n += 8;
        } else {
            return n + byte.leading_zeros();
        }
    }
    n
}

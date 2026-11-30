//! Safety numbers (RFC 0001 section 7.7).

use cryptiom_crypto_suite::kdf;

/// 60 digits in 12 groups of 5, derived from both accounts' genesis event hashes. Symmetric in its
/// arguments, and unchanged by chained ARK rotations because the genesis hash never changes.
pub fn safety_number(genesis_a: &[u8; 32], genesis_b: &[u8; 32]) -> Result<String, cryptiom_crypto_suite::CryptoError> {
    let (lo, hi) = if genesis_a <= genesis_b { (genesis_a, genesis_b) } else { (genesis_b, genesis_a) };
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(lo);
    ikm[32..].copy_from_slice(hi);
    let okm: [u8; 60] = kdf::derive(b"RFC0001", &ikm, b"safety number")?;
    // 5 digits per group from 5 bytes (40 bits mod 100000: bias below 2^-23).
    let groups: Vec<String> = okm
        .chunks(5)
        .map(|c| {
            let n = c.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64);
            format!("{:05}", n % 100_000)
        })
        .collect();
    Ok(groups.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape_symmetry_and_sensitivity() {
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let n = safety_number(&a, &b).unwrap();
        assert_eq!(n.len(), 12 * 5 + 11);
        assert!(n.split(' ').all(|g| g.len() == 5 && g.bytes().all(|d| d.is_ascii_digit())));
        assert_eq!(n, safety_number(&b, &a).unwrap());
        assert_ne!(n, safety_number(&a, &c).unwrap());
        assert_eq!(n, safety_number(&a, &b).unwrap(), "deterministic");
    }
}

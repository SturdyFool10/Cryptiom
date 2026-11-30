//! Padmé padding (RFC 0001 sections 11.2, 15.1; Nikitin et al., "Reducing metadata leakage from
//! encrypted files and communication with PURBs").
//!
//! Padmé rounds a length up so that at most `O(log log L)` bits of it leak, at under 12% overhead.
//! The padding is `0x80` followed by zeros, so it is unambiguous to strip.

use crate::CryptoError;

/// The Padmé length for `len` bytes (without any minimum).
pub fn padme_len(len: usize) -> usize {
    if len < 2 {
        return len;
    }
    let len = len as u64;
    let e = 63 - len.leading_zeros() as u64; // floor(log2 len)
    let s = (63 - e.leading_zeros() as u64) + 1; // floor(log2 e) + 1
    let last_bits = e - s;
    let mask = (1u64 << last_bits) - 1;
    ((len + mask) & !mask) as usize
}

/// Pads `data` to `max(min_len, padme(data.len() + 1))` bytes.
pub fn pad(data: &[u8], min_len: usize) -> Vec<u8> {
    let target = padme_len(data.len() + 1).max(min_len);
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(data);
    out.push(0x80);
    out.resize(target, 0);
    out
}

/// Reverses [`pad`].
pub fn unpad(padded: &[u8]) -> Result<&[u8], CryptoError> {
    let end = padded.iter().rposition(|&b| b != 0).ok_or(CryptoError::InvalidPadding)?;
    match (padded.get(end), padded.get(..end)) {
        (Some(0x80), Some(body)) => Ok(body),
        _ => Err(CryptoError::InvalidPadding),
    }
}

/// Fixed-bucket padding to a multiple of `bucket` bytes (the vault uses 1 KiB buckets, section 13.3).
pub fn pad_to_multiple(data: &[u8], bucket: usize) -> Vec<u8> {
    // A bucket of zero would mean no padding at all; treat it as one byte so the marker still fits.
    let bucket = bucket.max(1);
    let target = data.len().saturating_add(1).div_ceil(bucket).saturating_mul(bucket);
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(data);
    out.push(0x80);
    out.resize(target, 0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padme_reference_values() {
        // Worked by hand from the algorithm, e.g. 33: E=5, S=3, 2 low bits cleared, (33+3)&!3 = 36.
        for (l, want) in [(0, 0), (1, 1), (2, 2), (9, 10), (10, 10), (33, 36), (17, 18), (100, 104), (1000, 1024), (4096, 4096), (5000, 5120)] {
            assert_eq!(padme_len(l), want, "padme({l})");
        }
    }

    #[test]
    fn padme_never_shrinks_and_stays_under_twelve_percent() {
        for l in 2..200_000usize {
            let p = padme_len(l);
            assert!(p >= l);
            assert!(p as f64 <= l as f64 * 1.125, "{l} -> {p}");
        }
    }

    #[test]
    fn padme_is_monotone() {
        let mut prev = 0;
        for l in 0..50_000 {
            let p = padme_len(l);
            assert!(p >= prev);
            prev = p;
        }
    }

    #[test]
    fn pad_unpad_round_trip_including_zero_bytes_and_empty() {
        for data in [&b""[..], b"a", b"\x00", b"ends in zero\x00\x00", &[0x80u8; 17][..], &[7u8; 1000][..]] {
            for min in [0, 256] {
                let p = pad(data, min);
                assert!(p.len() >= min && p.len() > data.len());
                assert_eq!(unpad(&p).unwrap(), data);
            }
        }
    }

    #[test]
    fn short_messages_are_indistinguishable_at_the_minimum() {
        assert_eq!(pad(b"hi", 256).len(), pad(&[1u8; 200], 256).len());
    }

    #[test]
    fn unpad_rejects_bad_padding() {
        assert_eq!(unpad(b""), Err(CryptoError::InvalidPadding));
        assert_eq!(unpad(&[0, 0, 0]), Err(CryptoError::InvalidPadding));
        assert_eq!(unpad(b"abc"), Err(CryptoError::InvalidPadding));
    }

    #[test]
    fn bucket_padding() {
        let p = pad_to_multiple(b"x", 1024);
        assert_eq!(p.len(), 1024);
        assert_eq!(unpad(&p).unwrap(), b"x");
        assert_eq!(pad_to_multiple(&[1u8; 1023], 1024).len(), 1024);
        assert_eq!(pad_to_multiple(&[1u8; 1024], 1024).len(), 2048);
    }
}

//! Hexadecimal text for ids and keys, with no way to fail by panicking on odd input (non-ASCII, odd length, wrong
//! size): bad text is `None`.

/// Lowercase hex of `bytes`.
pub fn encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn nibble(c: u8) -> Option<u8> {
    char::from(c).to_digit(16).and_then(|d| u8::try_from(d).ok())
}

/// The bytes `text` spells (upper or lower case), or `None` if it has an odd length or a character that is not hex.
pub fn decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes().chunks_exact(2).map(|pair| match pair {
        [hi, lo] => Some(nibble(*hi)? << 4 | nibble(*lo)?),
        _ => None,
    }).collect()
}

/// Exactly `N` bytes from `text`, or `None` if it is not `2 * N` hex characters.
pub fn decode_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    decode(text)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_refuses_bad_text() {
        assert_eq!(encode(&[0, 15, 255]), "000fff");
        assert_eq!(decode("000FfF"), Some(vec![0, 15, 255]));
        assert_eq!(decode_array::<2>("0a0b"), Some([10, 11]));
        for bad in ["0", "zz", "0g", "é1", "0a0", " 0a"] {
            assert_eq!(decode(bad), None, "{bad:?}");
        }
        assert_eq!(decode_array::<2>("0a"), None, "wrong size");
        assert_eq!(decode(""), Some(vec![]));
    }
}

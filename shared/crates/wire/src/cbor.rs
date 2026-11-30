//! Core Deterministic CBOR (RFC 8949 section 4.2.1), restricted to what signed objects need.
//!
//! The value model deliberately has no floats, tags, `undefined`, or other simple values, which
//! RFC 0001 section 5.1 excludes from signed objects. The encoder is canonical by construction.
//! The decoder rejects anything that is not exactly what the encoder would have produced:
//! non-shortest integers/lengths, indefinite lengths, unsorted or duplicate map keys, trailing
//! bytes, invalid UTF-8, excess nesting, and oversize input.

use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// Major type 0.
    Uint(u64),
    /// Major type 1: the value is `-1 - n`.
    Nint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// Entries in any order; the encoder sorts them. Keys are unique.
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

impl Value {
    pub fn int(n: i64) -> Self {
        if n >= 0 { Value::Uint(n as u64) } else { Value::Nint(!(n as u64)) }
    }

    /// `Some` when this is an integer that fits in `i64`.
    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Value::Uint(n) => i64::try_from(n).ok(),
            Value::Nint(n) => i64::try_from(n).ok().map(|n| -1 - n),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        if let Value::Uint(n) = *self { Some(n) } else { None }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        if let Value::Bytes(b) = self { Some(b) } else { None }
    }

    pub fn as_text(&self) -> Option<&str> {
        if let Value::Text(s) = self { Some(s) } else { None }
    }

    /// Looks up an unsigned-integer map key, the only key form protocol objects use.
    pub fn get(&self, key: u64) -> Option<&Value> {
        let Value::Map(entries) = self else { return None };
        entries.iter().find(|(k, _)| *k == Value::Uint(key)).map(|(_, v)| v)
    }
}

/// Critical keys are 0-999, optional keys are 1000 and above (RFC 0001 section 5.1).
pub const FIRST_OPTIONAL_KEY: u64 = 1000;

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum CborError {
    #[error("input ends inside a data item")]
    Truncated,
    #[error("{0} trailing bytes after the data item")]
    TrailingBytes(usize),
    #[error("input is {0} bytes, over the {1} byte limit")]
    TooLarge(usize, usize),
    #[error("nesting deeper than {0}")]
    TooDeep(usize),
    #[error("integer or length is not in shortest form")]
    NonShortestForm,
    #[error("indefinite-length items are not allowed")]
    IndefiniteLength,
    #[error("unsupported item (float, tag, undefined, or other simple value): initial byte {0:#04x}")]
    Unsupported(u8),
    #[error("text string is not valid UTF-8")]
    InvalidUtf8,
    #[error("map keys are duplicated or not in bytewise order")]
    MapKeyOrder,
    #[error("map has a duplicate key")]
    DuplicateKey,
    #[error("a declared length exceeds the remaining input")]
    LengthExceedsInput,
    #[error("protocol object map has a non-integer key")]
    NonIntegerKey,
    #[error("unknown critical key {0}")]
    UnknownCriticalKey(u64),
}

// ---- encoding -----------------------------------------------------------------------------

fn put_head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xff {
        out.extend([m | 24, n as u8]);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend((n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend((n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend(n.to_be_bytes());
    }
}

fn encode_into(v: &Value, out: &mut Vec<u8>, dedup: bool) -> Result<(), CborError> {
    match v {
        Value::Uint(n) => put_head(out, 0, *n),
        Value::Nint(n) => put_head(out, 1, *n),
        Value::Bytes(b) => {
            put_head(out, 2, b.len() as u64);
            out.extend(b);
        }
        Value::Text(s) => {
            put_head(out, 3, s.len() as u64);
            out.extend(s.as_bytes());
        }
        Value::Array(items) => {
            put_head(out, 4, items.len() as u64);
            for item in items {
                encode_into(item, out, dedup)?;
            }
        }
        Value::Map(entries) => {
            let mut encoded = Vec::with_capacity(entries.len());
            for (k, val) in entries {
                let mut kb = Vec::new();
                encode_into(k, &mut kb, dedup)?;
                let mut vb = Vec::new();
                encode_into(val, &mut vb, dedup)?;
                encoded.push((kb, vb));
            }
            encoded.sort_by(|a, b| a.0.cmp(&b.0));
            if dedup {
                // The first of two equal keys wins; the rest are dropped. Used only for values this program built.
                encoded.dedup_by(|later, earlier| later.0 == earlier.0);
            } else if encoded.windows(2).any(|w| w.first().map(|a| &a.0) == w.get(1).map(|b| &b.0)) {
                return Err(CborError::DuplicateKey);
            }
            put_head(out, 5, encoded.len() as u64);
            for (kb, vb) in encoded {
                out.extend(kb);
                out.extend(vb);
            }
        }
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Null => out.push(0xf6),
    }
    Ok(())
}

/// Encodes `v` canonically. Fails only if a map contains a duplicate key.
pub fn encode(v: &Value) -> Result<Vec<u8>, CborError> {
    let mut out = Vec::new();
    encode_into(v, &mut out, false)?;
    Ok(out)
}

/// Encodes a value this program built itself, canonically, with no way to fail. The only error [`encode`] can
/// return is a map with a repeated key, which cannot be the case for a value built by [`crate::Obj`] with distinct
/// keys; if one is ever built with a repeated key, the first occurrence is kept rather than the program stopping.
/// Use [`encode`] for anything that came from outside.
pub fn to_bytes(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    // In dedup mode `encode_into` has no error to return.
    let _ = encode_into(v, &mut out, true);
    out
}

// ---- decoding -----------------------------------------------------------------------------

/// Per-object-type decode limits (RFC 0001 section 5.1: reject objects over their type's limit).
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_len: usize,
    pub max_depth: usize,
}

impl Limits {
    pub const DEFAULT_MAX_DEPTH: usize = 32;

    pub const fn new(max_len: usize) -> Self {
        Self { max_len, max_depth: Self::DEFAULT_MAX_DEPTH }
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, CborError> {
        let b = *self.buf.get(self.pos).ok_or(CborError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CborError> {
        let end = self.pos.checked_add(n).ok_or(CborError::LengthExceedsInput)?;
        let s = self.buf.get(self.pos..end).ok_or(CborError::LengthExceedsInput)?;
        self.pos = end;
        Ok(s)
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Reads the argument for `info`, enforcing shortest form.
    fn argument(&mut self, info: u8) -> Result<u64, CborError> {
        let (n, min) = match info {
            0..=23 => return Ok(info as u64),
            24 => (self.byte()? as u64, 24),
            25 => (cryptiom_core::be_u64(self.take(2)?), 0x100),
            26 => (cryptiom_core::be_u64(self.take(4)?), 0x1_0000),
            27 => (cryptiom_core::be_u64(self.take(8)?), 0x1_0000_0000),
            31 => return Err(CborError::IndefiniteLength),
            _ => return Err(CborError::Unsupported(info)),
        };
        if n < min { Err(CborError::NonShortestForm) } else { Ok(n) }
    }

    fn item(&mut self, depth: usize, max_depth: usize) -> Result<Value, CborError> {
        if depth > max_depth {
            return Err(CborError::TooDeep(max_depth));
        }
        let initial = self.byte()?;
        let (major, info) = (initial >> 5, initial & 0x1f);
        match major {
            0 => Ok(Value::Uint(self.argument(info)?)),
            1 => Ok(Value::Nint(self.argument(info)?)),
            2 | 3 => {
                let len = self.argument(info)?;
                let len = usize::try_from(len).map_err(|_| CborError::LengthExceedsInput)?;
                let bytes = self.take(len)?;
                if major == 2 {
                    Ok(Value::Bytes(bytes.to_vec()))
                } else {
                    let s = std::str::from_utf8(bytes).map_err(|_| CborError::InvalidUtf8)?;
                    Ok(Value::Text(s.to_owned()))
                }
            }
            4 => {
                let len = self.argument(info)?;
                // Every element takes at least one byte, so this bounds allocation by input size.
                if len > self.remaining() as u64 {
                    return Err(CborError::LengthExceedsInput);
                }
                let mut items = Vec::with_capacity(len as usize);
                for _ in 0..len {
                    items.push(self.item(depth + 1, max_depth)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let len = self.argument(info)?;
                if len > (self.remaining() / 2) as u64 {
                    return Err(CborError::LengthExceedsInput);
                }
                let mut entries = Vec::with_capacity(len as usize);
                let mut prev_key: Option<&'a [u8]> = None;
                for _ in 0..len {
                    let start = self.pos;
                    let key = self.item(depth + 1, max_depth)?;
                    let key_bytes = self.buf.get(start..self.pos).ok_or(CborError::Truncated)?;
                    if prev_key.is_some_and(|prev| key_bytes <= prev) {
                        return Err(CborError::MapKeyOrder);
                    }
                    prev_key = Some(key_bytes);
                    let val = self.item(depth + 1, max_depth)?;
                    entries.push((key, val));
                }
                Ok(Value::Map(entries))
            }
            7 => match info {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                _ => Err(CborError::Unsupported(initial)),
            },
            _ => Err(CborError::Unsupported(initial)),
        }
    }
}

/// Decodes exactly one data item, rejecting any non-canonical encoding.
pub fn decode(bytes: &[u8], limits: Limits) -> Result<Value, CborError> {
    if bytes.len() > limits.max_len {
        return Err(CborError::TooLarge(bytes.len(), limits.max_len));
    }
    let mut r = Reader { buf: bytes, pos: 0 };
    let v = r.item(0, limits.max_depth)?;
    match r.remaining() {
        0 => Ok(v),
        n => Err(CborError::TrailingBytes(n)),
    }
}

/// Checks a protocol object's keys against the critical/optional rule (RFC 0001 section 5.1):
/// every key is an unsigned integer, and a key below 1000 that the caller does not know rejects
/// the object. Unknown keys of 1000 and above are allowed; they stay in the `Value`, so
/// re-encoding it for signature verification reproduces the original bytes.
pub fn check_critical_keys(entries: &[(Value, Value)], known: &[u64]) -> Result<(), CborError> {
    for (k, _) in entries {
        let Value::Uint(k) = k else { return Err(CborError::NonIntegerKey) };
        if *k < FIRST_OPTIONAL_KEY && !known.contains(k) {
            return Err(CborError::UnknownCriticalKey(*k));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: Limits = Limits::new(1 << 20);

    fn hex(s: &str) -> Vec<u8> {
        cryptiom_core::hex::decode(s).unwrap()
    }

    fn rt(v: Value, h: &str) {
        let bytes = encode(&v).unwrap();
        assert_eq!(bytes, hex(h), "encode {v:?}");
        assert_eq!(decode(&bytes, L).unwrap(), v, "decode {h}");
    }

    /// Vectors from RFC 8949 Appendix A.
    #[test]
    fn rfc8949_appendix_a_vectors() {
        rt(Value::Uint(0), "00");
        rt(Value::Uint(23), "17");
        rt(Value::Uint(24), "1818");
        rt(Value::Uint(100), "1864");
        rt(Value::Uint(1000), "1903e8");
        rt(Value::Uint(1_000_000), "1a000f4240");
        rt(Value::Uint(1_000_000_000_000), "1b000000e8d4a51000");
        rt(Value::Uint(u64::MAX), "1bffffffffffffffff");
        rt(Value::Nint(u64::MAX), "3bffffffffffffffff");
        rt(Value::int(-1), "20");
        rt(Value::int(-10), "29");
        rt(Value::int(-100), "3863");
        rt(Value::int(-1000), "3903e7");
        rt(Value::Bytes(vec![]), "40");
        rt(Value::Bytes(vec![1, 2, 3, 4]), "4401020304");
        rt(Value::Text(String::new()), "60");
        rt(Value::Text("a".into()), "6161");
        rt(Value::Text("IETF".into()), "6449455446");
        rt(Value::Text("\u{00fc}".into()), "62c3bc");
        rt(Value::Array(vec![]), "80");
        rt(Value::Array(vec![Value::Uint(1), Value::Uint(2), Value::Uint(3)]), "83010203");
        rt(Value::Map(vec![]), "a0");
        rt(Value::Map(vec![(Value::Uint(1), Value::Uint(2)), (Value::Uint(3), Value::Uint(4))]), "a201020304");
        rt(Value::Bool(false), "f4");
        rt(Value::Bool(true), "f5");
        rt(Value::Null, "f6");
    }

    #[test]
    fn nested_value_round_trips() {
        let v = Value::Array(vec![
            Value::Uint(1),
            Value::Array(vec![Value::Uint(2), Value::Uint(3)]),
            Value::Array(vec![Value::Uint(4), Value::Uint(5)]),
        ]);
        assert_eq!(encode(&v).unwrap(), hex("8301820203820405"));
        assert_eq!(decode(&hex("8301820203820405"), L).unwrap(), v);
    }

    #[test]
    fn int_covers_i64_extremes() {
        assert_eq!(Value::int(i64::MIN).as_i64(), Some(i64::MIN));
        assert_eq!(Value::int(i64::MAX).as_i64(), Some(i64::MAX));
        assert_eq!(Value::Uint(u64::MAX).as_i64(), None);
    }

    #[test]
    fn encoder_sorts_map_keys_bytewise() {
        let v = Value::Map(vec![
            (Value::Uint(100), Value::Null),
            (Value::Uint(1), Value::Null),
            (Value::Uint(10), Value::Null),
            (Value::Text("a".into()), Value::Null),
        ]);
        // Encoded keys: 01, 0a, 1864, 6161.
        assert_eq!(encode(&v).unwrap(), hex("a401f60af618 64f66161f6".replace(' ', "").as_str()));
    }

    #[test]
    fn encoder_rejects_duplicate_keys() {
        let v = Value::Map(vec![(Value::Uint(1), Value::Null), (Value::Uint(1), Value::Null)]);
        assert_eq!(encode(&v), Err(CborError::DuplicateKey));
    }

    #[test]
    fn decoder_rejects_non_canonical_input() {
        let cases: &[(&str, CborError)] = &[
            ("1800", CborError::NonShortestForm),
            ("1817", CborError::NonShortestForm),
            ("1900ff", CborError::NonShortestForm),
            ("1a0000ffff", CborError::NonShortestForm),
            ("1b00000000ffffffff", CborError::NonShortestForm),
            ("5800", CborError::NonShortestForm),
            ("9f01ff", CborError::IndefiniteLength),
            ("5f4101ff", CborError::IndefiniteLength),
            ("bf0102ff", CborError::IndefiniteLength),
            ("f93c00", CborError::Unsupported(0xf9)),
            ("fb3ff0000000000000", CborError::Unsupported(0xfb)),
            ("f7", CborError::Unsupported(0xf7)),
            ("f0", CborError::Unsupported(0xf0)),
            ("c074323031332d30332d32315432303a30343a30305a", CborError::Unsupported(0xc0)),
            ("0000", CborError::TrailingBytes(1)),
            ("62c328", CborError::InvalidUtf8),
            ("a201020102", CborError::MapKeyOrder),
            ("a203040102", CborError::MapKeyOrder),
            ("18", CborError::Truncated),
            ("4301", CborError::LengthExceedsInput),
            ("9b7fffffffffffffff", CborError::LengthExceedsInput),
            ("", CborError::Truncated),
        ];
        for (h, want) in cases {
            assert_eq!(decode(&hex(h), L), Err(want.clone()), "{h}");
        }
    }

    #[test]
    fn decoder_enforces_size_and_depth_limits() {
        assert_eq!(decode(&[0u8; 5], Limits::new(4)), Err(CborError::TooLarge(5, 4)));
        let mut deep = vec![0x81; 100];
        deep.push(0x00);
        assert_eq!(decode(&deep, L), Err(CborError::TooDeep(32)));
        let mut ok = vec![0x81; 32];
        ok.push(0x00);
        assert!(decode(&ok, L).is_ok());
    }

    #[test]
    fn huge_declared_lengths_do_not_allocate() {
        // Array and map claiming 2^32 entries with no data behind them.
        assert_eq!(decode(&hex("9a ffffffff".replace(' ', "").as_str()), L), Err(CborError::LengthExceedsInput));
        assert_eq!(decode(&hex("ba ffffffff".replace(' ', "").as_str()), L), Err(CborError::LengthExceedsInput));
    }

    #[test]
    fn critical_and_optional_keys() {
        let known = [0, 1];
        let ok = [(Value::Uint(0), Value::Null), (Value::Uint(1), Value::Null), (Value::Uint(1000), Value::Null)];
        assert_eq!(check_critical_keys(&ok, &known), Ok(()));
        let crit = [(Value::Uint(2), Value::Null)];
        assert_eq!(check_critical_keys(&crit, &known), Err(CborError::UnknownCriticalKey(2)));
        let text = [(Value::Text("x".into()), Value::Null)];
        assert_eq!(check_critical_keys(&text, &known), Err(CborError::NonIntegerKey));
    }

    #[test]
    fn unknown_optional_keys_survive_re_encoding() {
        let original = encode(&Value::Map(vec![
            (Value::Uint(0), Value::Uint(1)),
            (Value::Uint(1500), Value::Text("future".into())),
        ]))
        .unwrap();
        let decoded = decode(&original, L).unwrap();
        assert_eq!(encode(&decoded).unwrap(), original);
    }

    #[test]
    fn get_finds_integer_keys() {
        let v = Value::Map(vec![(Value::Uint(7), Value::Text("x".into()))]);
        assert_eq!(v.get(7).and_then(Value::as_text), Some("x"));
        assert_eq!(v.get(8), None);
    }
}

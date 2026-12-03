//! A minimal reader for the CBOR inside WebAuthn objects (attestation objects and COSE keys).
//!
//! Authenticators emit general CBOR (negative integers, text keys), which the protocol's strict dCBOR
//! codec rightly refuses, so this is a separate, deliberately tiny reader: definite lengths only, a
//! depth limit, no floats, no tags.

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cbor {
    Uint(u64),
    /// The value, e.g. -7 for `0x26`.
    Neg(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Simple(u8),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Malformed;

use cryptiom_constants::backend::auth_passkey::cbor::MAX_DEPTH;
use cryptiom_constants::backend::auth_passkey::cbor::MAX_ITEMS;

/// Parses one item from the front of `b` and returns it with the number of bytes it used.
pub fn parse(b: &[u8]) -> Result<(Cbor, usize), Malformed> {
    item(b, 0)
}

fn head(b: &[u8]) -> Result<(u8, u64, usize), Malformed> {
    let first = *b.first().ok_or(Malformed)?;
    let (major, info) = (first >> 5, first & 0x1f);
    let take = |n: usize| -> Result<u64, Malformed> {
        let bytes = b.get(1..1 + n).ok_or(Malformed)?;
        Ok(bytes.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x)))
    };
    match info {
        0..=23 => Ok((major, u64::from(info), 1)),
        24 => Ok((major, take(1)?, 2)),
        25 => Ok((major, take(2)?, 3)),
        26 => Ok((major, take(4)?, 5)),
        27 => Ok((major, take(8)?, 9)),
        _ => Err(Malformed),
    }
}

fn item(b: &[u8], depth: u32) -> Result<(Cbor, usize), Malformed> {
    if depth > MAX_DEPTH {
        return Err(Malformed);
    }
    let (major, n, used) = head(b)?;
    match major {
        0 => Ok((Cbor::Uint(n), used)),
        1 => Ok((Cbor::Neg(-1 - i64::try_from(n).map_err(|_| Malformed)?), used)),
        2 | 3 => {
            let len = usize::try_from(n).map_err(|_| Malformed)?;
            let body = b.get(used..used.checked_add(len).ok_or(Malformed)?).ok_or(Malformed)?;
            let v = if major == 2 { Cbor::Bytes(body.to_vec()) } else { Cbor::Text(String::from_utf8(body.to_vec()).map_err(|_| Malformed)?) };
            Ok((v, used + len))
        }
        4 | 5 => {
            let count = usize::try_from(n).map_err(|_| Malformed)?;
            if count > MAX_ITEMS {
                return Err(Malformed);
            }
            let mut at = used;
            let (mut items, mut pairs) = (vec![], vec![]);
            for _ in 0..count {
                let (k, u) = item(b.get(at..).ok_or(Malformed)?, depth + 1)?;
                at += u;
                if major == 4 {
                    items.push(k);
                } else {
                    let (v, u) = item(b.get(at..).ok_or(Malformed)?, depth + 1)?;
                    at += u;
                    pairs.push((k, v));
                }
            }
            Ok((if major == 4 { Cbor::Array(items) } else { Cbor::Map(pairs) }, at))
        }
        7 if n <= 23 && b.first().is_some_and(|b0| b0 & 0x1f <= 23) => Ok((Cbor::Simple(n as u8), used)),
        _ => Err(Malformed),
    }
}

impl Cbor {
    pub fn get_int(&self, key: i64) -> Option<&Cbor> {
        let Cbor::Map(m) = self else { return None };
        m.iter().find(|(k, _)| matches!(k, Cbor::Uint(n) if i64::try_from(*n) == Ok(key)) || matches!(k, Cbor::Neg(n) if *n == key)).map(|(_, v)| v)
    }

    pub fn get_text(&self, key: &str) -> Option<&Cbor> {
        let Cbor::Map(m) = self else { return None };
        m.iter().find(|(k, _)| matches!(k, Cbor::Text(t) if t == key)).map(|(_, v)| v)
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Cbor::Uint(n) => i64::try_from(*n).ok(),
            Cbor::Neg(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        if let Cbor::Bytes(b) = self { Some(b) } else { None }
    }
}

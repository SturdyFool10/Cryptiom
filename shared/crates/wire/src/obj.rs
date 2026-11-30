//! Typed access to CBOR protocol objects (maps with unsigned-integer keys).
//!
//! [`Obj`] builds an object; [`Reader`] reads one, enforcing the critical/optional key rule
//! (RFC 0001 section 5.1) and returning the unknown optional keys so a signed object can be
//! re-encoded byte-for-byte for signature verification.

use cryptiom_core::{AccountRef, Head, IssuerId, SubjectId};

use crate::cbor::{self, Value};
use crate::error::WireError;

impl From<u64> for Value {
    fn from(n: u64) -> Self {
        Value::Uint(n)
    }
}
impl From<u32> for Value {
    fn from(n: u32) -> Self {
        Value::Uint(n.into())
    }
}
impl From<u16> for Value {
    fn from(n: u16) -> Self {
        Value::Uint(n.into())
    }
}
impl From<u8> for Value {
    fn from(n: u8) -> Self {
        Value::Uint(n.into())
    }
}
impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Value::Bool(b)
    }
}
impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::Text(s.to_owned())
    }
}
impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::Text(s)
    }
}
impl From<Vec<u8>> for Value {
    fn from(b: Vec<u8>) -> Self {
        Value::Bytes(b)
    }
}
impl From<&[u8]> for Value {
    fn from(b: &[u8]) -> Self {
        Value::Bytes(b.to_vec())
    }
}
impl<const N: usize> From<[u8; N]> for Value {
    fn from(b: [u8; N]) -> Self {
        Value::Bytes(b.to_vec())
    }
}
impl<const N: usize> From<&[u8; N]> for Value {
    fn from(b: &[u8; N]) -> Self {
        Value::Bytes(b.to_vec())
    }
}

/// Builder for a protocol object. Keys may be added in any order; encoding sorts them.
#[derive(Default)]
pub struct Obj(Vec<(Value, Value)>);

impl Obj {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(mut self, key: u64, v: impl Into<Value>) -> Self {
        self.0.push((Value::Uint(key), v.into()));
        self
    }

    /// Signed integers (timestamps) are not `Into<Value>` to keep `put(1, 5)` unambiguous.
    pub fn put_int(self, key: u64, n: i64) -> Self {
        self.put(key, Value::int(n))
    }

    pub fn put_opt(self, key: u64, v: Option<impl Into<Value>>) -> Self {
        match v {
            Some(v) => self.put(key, v),
            None => self,
        }
    }

    /// Re-attaches unknown optional keys captured by [`Reader::ext`].
    pub fn ext(mut self, ext: &[(Value, Value)]) -> Self {
        self.0.extend(ext.iter().cloned());
        self
    }

    pub fn entries(self) -> Vec<(Value, Value)> {
        self.0
    }

    pub fn build(self) -> Value {
        Value::Map(self.0)
    }
}

/// Reader over a decoded object.
pub struct Reader<'a> {
    entries: &'a [(Value, Value)],
}

impl<'a> Reader<'a> {
    /// `known` lists every key this reader's object type defines. Keys below 1000 that are not
    /// known reject the object.
    pub fn new(v: &'a Value, known: &[u64]) -> Result<Self, WireError> {
        let Value::Map(entries) = v else { return Err(WireError::Schema("expected a map")) };
        cbor::check_critical_keys(entries, known)?;
        Ok(Self { entries })
    }

    pub fn get(&self, key: u64) -> Option<&'a Value> {
        self.entries.iter().find(|(k, _)| *k == Value::Uint(key)).map(|(_, v)| v)
    }

    pub fn req(&self, key: u64) -> Result<&'a Value, WireError> {
        self.get(key).ok_or(WireError::Missing(key))
    }

    pub fn u64(&self, key: u64) -> Result<u64, WireError> {
        self.req(key)?.as_u64().ok_or(WireError::Field { key, expected: "an unsigned integer" })
    }

    pub fn opt_u64(&self, key: u64) -> Result<Option<u64>, WireError> {
        self.get(key).map(|v| v.as_u64().ok_or(WireError::Field { key, expected: "an unsigned integer" })).transpose()
    }

    pub fn i64(&self, key: u64) -> Result<i64, WireError> {
        self.req(key)?.as_i64().ok_or(WireError::Field { key, expected: "an integer" })
    }

    pub fn opt_i64(&self, key: u64) -> Result<Option<i64>, WireError> {
        self.get(key).map(|v| v.as_i64().ok_or(WireError::Field { key, expected: "an integer" })).transpose()
    }

    pub fn bool(&self, key: u64) -> Result<bool, WireError> {
        match self.req(key)? {
            Value::Bool(b) => Ok(*b),
            _ => Err(WireError::Field { key, expected: "a boolean" }),
        }
    }

    pub fn bytes(&self, key: u64) -> Result<&'a [u8], WireError> {
        self.req(key)?.as_bytes().ok_or(WireError::Field { key, expected: "a byte string" })
    }

    pub fn opt_bytes(&self, key: u64) -> Result<Option<&'a [u8]>, WireError> {
        self.get(key).map(|v| v.as_bytes().ok_or(WireError::Field { key, expected: "a byte string" })).transpose()
    }

    pub fn bytes_n<const N: usize>(&self, key: u64) -> Result<[u8; N], WireError> {
        self.bytes(key)?.try_into().map_err(|_| WireError::Field { key, expected: "a byte string of the exact size" })
    }

    pub fn opt_bytes_n<const N: usize>(&self, key: u64) -> Result<Option<[u8; N]>, WireError> {
        self.opt_bytes(key)?
            .map(|b| b.try_into().map_err(|_| WireError::Field { key, expected: "a byte string of the exact size" }))
            .transpose()
    }

    pub fn text(&self, key: u64) -> Result<&'a str, WireError> {
        self.req(key)?.as_text().ok_or(WireError::Field { key, expected: "a text string" })
    }

    pub fn opt_text(&self, key: u64) -> Result<Option<&'a str>, WireError> {
        self.get(key).map(|v| v.as_text().ok_or(WireError::Field { key, expected: "a text string" })).transpose()
    }

    pub fn array(&self, key: u64) -> Result<&'a [Value], WireError> {
        match self.req(key)? {
            Value::Array(a) => Ok(a),
            _ => Err(WireError::Field { key, expected: "an array" }),
        }
    }

    pub fn opt_array(&self, key: u64) -> Result<Option<&'a [Value]>, WireError> {
        match self.get(key) {
            None => Ok(None),
            Some(Value::Array(a)) => Ok(Some(a)),
            Some(_) => Err(WireError::Field { key, expected: "an array" }),
        }
    }

    /// Entries with keys of 1000 and above that the type does not define, to be re-emitted by
    /// [`Obj::ext`] so signature verification sees the original bytes.
    pub fn ext(&self, known: &[u64]) -> Vec<(Value, Value)> {
        self.entries
            .iter()
            .filter(|(k, _)| matches!(k, Value::Uint(n) if *n >= cbor::FIRST_OPTIONAL_KEY && !known.contains(n)))
            .cloned()
            .collect()
    }
}

pub fn head_to_value(h: &Head) -> Value {
    Value::Array(vec![Value::Uint(h.seq), Value::Bytes(h.hash.to_vec())])
}

pub fn head_from_value(v: &Value, key: u64) -> Result<Head, WireError> {
    let bad = WireError::Field { key, expected: "a [seq, hash] pair" };
    let Value::Array(a) = v else { return Err(bad) };
    match a.as_slice() {
        [Value::Uint(seq), Value::Bytes(h)] => {
            Ok(Head { seq: *seq, hash: h.as_slice().try_into().map_err(|_| WireError::Field { key, expected: "a 32-byte hash" })? })
        }
        _ => Err(bad),
    }
}

pub fn account_to_value(a: &AccountRef) -> Value {
    Value::Array(account_fields(a))
}

/// The two items of an account's `[issuer_id, subject_id]` pair, for embedding in a larger array.
pub fn account_fields(a: &AccountRef) -> Vec<Value> {
    vec![Value::Bytes(a.issuer.as_bytes().to_vec()), Value::Bytes(a.subject.as_bytes().to_vec())]
}

pub fn account_from_value(v: &Value, key: u64) -> Result<AccountRef, WireError> {
    let bad = WireError::Field { key, expected: "an [issuer_id, subject_id] pair" };
    let Value::Array(a) = v else { return Err(bad) };
    match a.as_slice() {
        [Value::Bytes(i), Value::Bytes(s)] => Ok(AccountRef::new(
            IssuerId::from_bytes(i.as_slice().try_into().map_err(|_| WireError::Field { key, expected: "16-byte ids" })?),
            SubjectId::from_bytes(s.as_slice().try_into().map_err(|_| WireError::Field { key, expected: "16-byte ids" })?),
        )),
        _ => Err(bad),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_encode_decode_read() {
        let v = Obj::new().put(2, "hi").put(0, 7u64).put_int(1, -3).put(3, [1u8, 2, 3]).put_opt(4, None::<u64>).build();
        let bytes = cbor::encode(&v).unwrap();
        let back = cbor::decode(&bytes, cbor::Limits::new(1024)).unwrap();
        let r = Reader::new(&back, &[0, 1, 2, 3, 4]).unwrap();
        assert_eq!((r.u64(0).unwrap(), r.i64(1).unwrap(), r.text(2).unwrap()), (7, -3, "hi"));
        assert_eq!(r.bytes_n::<3>(3).unwrap(), [1, 2, 3]);
        assert_eq!(r.opt_u64(4).unwrap(), None);
        assert_eq!(r.u64(9), Err(WireError::Missing(9)));
        assert!(matches!(r.u64(2), Err(WireError::Field { key: 2, .. })));
        assert!(matches!(r.bytes_n::<4>(3), Err(WireError::Field { key: 3, .. })));
    }

    #[test]
    fn unknown_critical_keys_reject_and_optional_ones_round_trip() {
        let v = Obj::new().put(0, 1u64).put(1500, "future").build();
        assert!(Reader::new(&v, &[0]).is_ok());
        assert!(Reader::new(&Obj::new().put(5, 1u64).build(), &[0]).is_err());
        let r = Reader::new(&v, &[0]).unwrap();
        let again = Obj::new().put(0, 1u64).ext(&r.ext(&[0])).build();
        assert_eq!(cbor::encode(&v).unwrap(), cbor::encode(&again).unwrap());
    }

    #[test]
    fn head_round_trip() {
        let h = Head::new(9, [4; 32]);
        assert_eq!(head_from_value(&head_to_value(&h), 0).unwrap(), h);
        assert!(head_from_value(&Value::Uint(1), 0).is_err());
    }
}

//! dCBOR encoding of the `Error` object (RFC 0001 section 6.4) and wire-level failures.
//!
//! ```text
//! Error = { 0: tstr, ? 1: tstr, ? 2: uint, ? 3: tstr, ? 4: int }
//! ```

use cryptiom_core::{ErrorCode, ProtocolError, UtcMicros};
use thiserror::Error;

use crate::cbor::{self, CborError, Limits, Value};

/// Maximum size of an encoded `Error` object.
pub const MAX_ERROR_LEN: usize = 4096;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error(transparent)]
    Cbor(#[from] CborError),
    #[error("object does not match its schema: {0}")]
    Schema(&'static str),
    #[error("key {0} is required but missing")]
    Missing(u64),
    #[error("key {key} must be {expected}")]
    Field { key: u64, expected: &'static str },
    #[error("unknown error code {0:?}")]
    UnknownErrorCode(String),
}

pub fn encode_error(e: &ProtocolError) -> Vec<u8> {
    let mut m = vec![(Value::Uint(0), Value::Text(e.code.as_str().to_owned()))];
    if let Some(s) = &e.message {
        m.push((Value::Uint(1), Value::Text(s.clone())));
    }
    if let Some(n) = e.retry_after_ms {
        m.push((Value::Uint(2), Value::Uint(n)));
    }
    if let Some(s) = &e.scope {
        m.push((Value::Uint(3), Value::Text(s.clone())));
    }
    if let Some(t) = e.server_now {
        m.push((Value::Uint(4), Value::int(t.as_unix_micros())));
    }
    cbor::to_bytes(&Value::Map(m))
}

pub fn decode_error(bytes: &[u8]) -> Result<ProtocolError, WireError> {
    let v = cbor::decode(bytes, Limits::new(MAX_ERROR_LEN))?;
    let Value::Map(entries) = &v else { return Err(WireError::Schema("Error must be a map")) };
    cbor::check_critical_keys(entries, &[0, 1, 2, 3, 4])?;

    let code = v
        .get(0)
        .and_then(Value::as_text)
        .ok_or(WireError::Schema("Error.0 (code) must be a text string"))?;
    let code = ErrorCode::from_code(code).ok_or_else(|| WireError::UnknownErrorCode(code.to_owned()))?;

    let text = |k, what| match v.get(k) {
        None => Ok(None),
        Some(Value::Text(s)) => Ok(Some(s.clone())),
        Some(_) => Err(WireError::Schema(what)),
    };
    Ok(ProtocolError {
        code,
        message: text(1, "Error.1 (message) must be text")?,
        retry_after_ms: match v.get(2) {
            None => None,
            Some(n) => Some(n.as_u64().ok_or(WireError::Schema("Error.2 (retry_after_ms) must be uint"))?),
        },
        scope: text(3, "Error.3 (scope) must be text")?,
        server_now: match v.get(4) {
            None => None,
            Some(n) => Some(UtcMicros::from_unix_micros(
                n.as_i64().ok_or(WireError::Schema("Error.4 (server_now) must be int"))?,
            )),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_round_trips() {
        for &code in ErrorCode::ALL {
            let e = ProtocolError {
                code,
                message: Some("m".into()),
                retry_after_ms: Some(1500),
                scope: Some("channel".into()),
                server_now: Some(UtcMicros::from_unix_micros(-5)),
            };
            assert_eq!(decode_error(&encode_error(&e)).unwrap(), e);
            let bare = ProtocolError::new(code);
            assert_eq!(decode_error(&encode_error(&bare)).unwrap(), bare);
        }
    }

    #[test]
    fn minimal_error_has_the_expected_bytes() {
        // {0: "FORBIDDEN"}
        let bytes = encode_error(&ProtocolError::new(ErrorCode::Forbidden));
        assert_eq!(bytes, [&[0xa1, 0x00, 0x69][..], b"FORBIDDEN"].concat());
    }

    #[test]
    fn rejects_bad_objects() {
        let enc = |v: Value| cbor::encode(&v).unwrap();
        assert!(matches!(decode_error(&enc(Value::Uint(1))), Err(WireError::Schema(_))));
        assert!(matches!(decode_error(&enc(Value::Map(vec![]))), Err(WireError::Schema(_))));
        let unknown = Value::Map(vec![(Value::Uint(0), Value::Text("WAT".into()))]);
        assert_eq!(decode_error(&enc(unknown)), Err(WireError::UnknownErrorCode("WAT".into())));
        let crit = Value::Map(vec![(Value::Uint(0), Value::Text("FORBIDDEN".into())), (Value::Uint(9), Value::Null)]);
        assert_eq!(decode_error(&enc(crit)), Err(WireError::Cbor(CborError::UnknownCriticalKey(9))));
        let opt = Value::Map(vec![(Value::Uint(0), Value::Text("FORBIDDEN".into())), (Value::Uint(1000), Value::Null)]);
        assert!(decode_error(&enc(opt)).is_ok(), "unknown optional keys are ignored");
    }
}

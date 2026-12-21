use super::*;

const L: Limits = Limits::new(1 << 20);

fn hex(s: &str) -> Vec<u8> {
    shared_core::hex::decode(s).unwrap()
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

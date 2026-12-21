use super::*;

const BASE: [u8; 32] = [7; 32];

#[test]
fn header_follows_rfc_9605_section_4_3() {
    // Small KID and CTR fit in the config byte: X=0 K=3 Y=0 C=5.
    assert_eq!(Header { kid: 3, ctr: 5 }.encode(), [0x35]);
    // KID 0x1234 needs two bytes (X=1, K=1); CTR 2 stays inline: 1 001 0 010.
    assert_eq!(Header { kid: 0x1234, ctr: 2 }.encode(), [0x92, 0x12, 0x34]);
    // KID 0 and CTR 0x0100: X=0 K=0, Y=1 C=1 (two bytes).
    assert_eq!(Header { kid: 0, ctr: 0x100 }.encode(), [0x09, 0x01, 0x00]);
    // Both extended.
    assert_eq!(Header { kid: 8, ctr: 8 }.encode(), [0x88, 0x08, 0x08]);
    assert_eq!(Header { kid: u64::MAX, ctr: u64::MAX }.encode().len(), 1 + 8 + 8);
}

#[test]
fn headers_round_trip_and_reject_non_minimal_or_truncated_forms() {
    for kid in [0u64, 1, 7, 8, 255, 256, 65_535, 65_536, 1 << 40, u64::MAX] {
        for ctr in [0u64, 7, 8, 255, 256, 1 << 33, u64::MAX] {
            let h = Header { kid, ctr };
            let enc = h.encode();
            assert_eq!(Header::decode(&enc).unwrap(), (h, enc.len()), "{kid} {ctr}");
        }
    }
    // KID 5 written as an extended one-byte field: valid parse of a non-canonical header, refused.
    assert_eq!(Header::decode(&[0x80, 0x05]), Err(SframeError::BadHeader));
    assert_eq!(Header::decode(&[0x90, 0x00, 0x05]), Err(SframeError::BadHeader), "leading zero byte");
    assert_eq!(Header::decode(&[]), Err(SframeError::BadHeader));
    assert_eq!(Header::decode(&[0xf8, 1]), Err(SframeError::BadHeader), "truncated");
}

#[test]
fn kid_packs_epoch_and_leaf() {
    let k = kid(5, 9);
    assert_eq!((kid_epoch(k), kid_leaf(k)), (5, 9));
    assert_ne!(kid(5, 9), kid(6, 9));
    assert_ne!(kid(5, 9), kid(5, 10));
    assert_eq!(kid_leaf(kid(1, (1 << 20) - 1)), (1 << 20) - 1);
}

#[test]
fn frames_round_trip_between_sender_and_receiver() {
    let mut tx = SframeSender::new(&BASE, 3, 2).unwrap();
    let mut rx = SframeReceiver::default();
    let keys = |k: u64| (k == kid(3, 2)).then_some(BASE);
    for i in 0..300u64 {
        let frame = tx.encrypt(b"rtp-meta", format!("opus frame {i}").as_bytes()).unwrap();
        let (k, ctr, plain) = rx.decrypt(&keys, b"rtp-meta", &frame).unwrap();
        assert_eq!((k, ctr, plain), (kid(3, 2), i, format!("opus frame {i}").into_bytes()));
    }
    assert!(!tx.encrypt(b"", b"hello").unwrap().windows(5).any(|w| w == b"hello"), "ciphertext hides the payload");
}

#[test]
fn replays_tampering_wrong_keys_and_unknown_senders_are_refused() {
    let mut tx = SframeSender::new(&BASE, 1, 0).unwrap();
    let mut rx = SframeReceiver::default();
    let keys = |_: u64| Some(BASE);
    let f0 = tx.encrypt(b"a", b"zero").unwrap();
    let f1 = tx.encrypt(b"a", b"one").unwrap();
    rx.decrypt(&keys, b"a", &f1).unwrap();
    assert_eq!(rx.decrypt(&keys, b"a", &f1), Err(SframeError::Replay), "the same frame twice");
    assert_eq!(rx.decrypt(&keys, b"a", &f0).unwrap().2, b"zero", "late but inside the window");
    assert_eq!(rx.decrypt(&keys, b"a", &f0), Err(SframeError::Replay));

    let f2 = tx.encrypt(b"a", b"two").unwrap();
    let mut bad = f2.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(rx.decrypt(&keys, b"a", &bad), Err(SframeError::AuthFailed));
    assert_eq!(rx.decrypt(&keys, b"other-aad", &f2), Err(SframeError::AuthFailed), "metadata is authenticated");
    assert!(rx.decrypt(&keys, b"a", &f2).is_ok(), "a rejected forgery does not burn the real frame's counter");
    let mut other = SframeReceiver::default();
    assert_eq!(other.decrypt(&|_| Some([9; 32]), b"a", &f2), Err(SframeError::AuthFailed), "wrong key");
    assert_eq!(SframeReceiver::default().decrypt(&|_| None, b"a", &f2), Err(SframeError::UnknownKey));
    assert!(rx.decrypt(&keys, b"a", &[]).is_err() && rx.decrypt(&keys, b"a", &[0x80]).is_err());
}

#[test]
fn the_window_drops_frames_that_are_far_too_old_but_accepts_reordering() {
    let mut tx = SframeSender::new(&BASE, 1, 0).unwrap();
    let mut rx = SframeReceiver::default();
    let keys = |_: u64| Some(BASE);
    let frames: Vec<_> = (0..400).map(|_| tx.encrypt(b"", b"x").unwrap()).collect();
    rx.decrypt(&keys, b"", &frames[399]).unwrap();
    assert_eq!(rx.decrypt(&keys, b"", &frames[0]), Err(SframeError::Replay), "400 frames behind is outside the 128 window");
    assert!(rx.decrypt(&keys, b"", &frames[300]).is_ok());
    assert!(rx.decrypt(&keys, b"", &frames[299]).is_ok(), "out of order within the window");
}

#[test]
fn keys_are_separated_by_kid_epoch_and_sender() {
    let enc = |epoch, leaf| SframeSender::new(&BASE, epoch, leaf).unwrap().encrypt(b"", b"same").unwrap();
    let (a, b, c) = (enc(1, 0), enc(1, 1), enc(2, 0));
    // Same base key, same counter, same plaintext: different KIDs give different keys, so different ciphertexts.
    assert!(a[1..] != b[1..] && a[1..] != c[1..]);
    // And a receiver holding the wrong sender's key cannot open the frame.
    assert!(SframeReceiver::default().decrypt(&|_| Some([1; 32]), b"", &a).is_err());
}

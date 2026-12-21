use super::*;

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 % 251) as u8).collect()
}

#[test]
fn round_trip_across_chunk_boundaries() {
    for n in [0, 1, 100, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 3 * CHUNK_SIZE + 17, 500_000] {
        let plain = data(n);
        let (r, ct) = encrypt(&plain, "application/octet-stream", "f.bin", DEFAULT_MAX_FILE_BYTES).unwrap();
        assert_eq!(r.id, sha256(&ct), "addressed by ciphertext hash");
        assert_eq!(decrypt(&r, &ct).unwrap(), plain, "{n} bytes");
    }
}

#[test]
fn size_is_padded_and_the_ciphertext_hides_the_plaintext() {
    let plain = data(1000);
    let (r, ct) = encrypt(&plain, "t", "f", DEFAULT_MAX_FILE_BYTES).unwrap();
    assert!(!ct.windows(32).any(|w| plain.windows(32).any(|p| p == w)));
    assert_eq!(ct.len(), padding::padme_len(1001) + TAG, "padmé-padded, one chunk, one tag");
    let (_, other) = encrypt(&plain, "t", "f", DEFAULT_MAX_FILE_BYTES).unwrap();
    assert_ne!(ct, other, "random keys: no cross-message deduplication");
    assert_ne!(r.id, sha256(&other));
}

#[test]
fn truncation_extension_reordering_and_tampering_are_detected() {
    let plain = data(3 * CHUNK_SIZE + 5);
    let (r, ct) = encrypt(&plain, "t", "f", DEFAULT_MAX_FILE_BYTES).unwrap();
    let step = CHUNK_SIZE + TAG;
    // Each of these changes the hash, so the id check catches it first; re-bind the id to
    // prove the STREAM construction rejects the stream by itself.
    let rebind = |bytes: &[u8]| AttachmentRef { id: sha256(bytes), ..r.clone() };
    let truncated = ct[..3 * step].to_vec();
    assert_eq!(decrypt(&rebind(&truncated), &truncated), Err(AttachmentError::BadStream), "dropping the final chunk");
    let mut extended = ct.clone();
    extended.extend_from_slice(&ct[..step]);
    assert_eq!(decrypt(&rebind(&extended), &extended), Err(AttachmentError::BadStream));
    let mut reordered = ct.clone();
    let (a, b) = (reordered[..step].to_vec(), reordered[step..2 * step].to_vec());
    reordered[..step].copy_from_slice(&b);
    reordered[step..2 * step].copy_from_slice(&a);
    assert_eq!(decrypt(&rebind(&reordered), &reordered), Err(AttachmentError::BadStream));
    let mut flipped = ct.clone();
    flipped[10] ^= 1;
    assert_eq!(decrypt(&rebind(&flipped), &flipped), Err(AttachmentError::BadStream));
    assert_eq!(decrypt(&r, &flipped), Err(AttachmentError::HashMismatch), "without re-binding, the id catches it");
    assert_eq!(decrypt(&r, &[]), Err(AttachmentError::HashMismatch));
    let wrong_size = AttachmentRef { plaintext_size: 1, ..r };
    assert_eq!(decrypt(&wrong_size, &ct), Err(AttachmentError::BadStream));
}

#[test]
fn upload_binding_and_limits() {
    let (r, ct) = encrypt(b"hello", "t", "f", 10).unwrap();
    assert!(verify_upload(&r.id, &ct).is_ok());
    assert_eq!(verify_upload(&r.id, b"other"), Err(AttachmentError::HashMismatch));
    assert_eq!(encrypt(&[0; 11], "t", "f", 10).err(), Some(AttachmentError::TooLarge));
}

#[test]
fn the_spoiler_mark_travels_with_the_reference_and_defaults_to_off() {
    let (r, _) = encrypt(b"x", "image/png", "a.png", DEFAULT_MAX_FILE_BYTES).unwrap();
    assert!(!r.spoiler);
    assert!(!AttachmentRef::from_value(&r.to_value()).unwrap().spoiler);
    let marked = AttachmentRef { spoiler: true, ..r.clone() };
    assert!(AttachmentRef::from_value(&marked.to_value()).unwrap().spoiler);
    // An unmarked reference carries no extra field at all.
    assert!(r.to_value().get(7).is_none() && marked.to_value().get(7).is_some());
}

#[test]
fn reference_round_trip_and_helpers() {
    let (mut r, _) = encrypt(b"x", "image/png", "cat.png", 10).unwrap();
    r.thumbnail = Some([3; 32]);
    assert_eq!(AttachmentRef::from_value(&r.to_value()).unwrap(), r);
    assert_eq!(sign_only_digest(b"abc"), sha256(b"abc"));
    assert!(is_risky_file_name("setup.EXE") && is_risky_file_name("run.sh") && !is_risky_file_name("cat.png") && !is_risky_file_name("exe"));
}

#[test]
fn streaming_makes_ciphertext_the_one_shot_decrypt_opens_and_the_other_way_round() {
    for n in [0usize, 1, 100, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 3 * CHUNK_SIZE, 300_000] {
        let plain = data(n);
        let sealer = Sealer::new(n as u64, MAX_FILE_BYTES).unwrap();
        let mut cipher = Vec::new();
        sealer.reader(&plain[..]).read_to_end(&mut cipher).unwrap();
        assert_eq!(cipher.len() as u64, sealer.ciphertext_len(), "length for {n}");
        let id = sealer.id_of(&plain[..]).unwrap();
        assert_eq!(id, sha256(&cipher), "the id is the hash of what is sent, whichever pass made it");
        let reference = sealer.finish(id, "video/mp4", "clip.mp4");
        assert_eq!(decrypt(&reference, &cipher).unwrap(), plain, "one-shot opens the streamed ciphertext ({n})");
        let mut back = Vec::new();
        decrypt_to(&reference, &cipher[..], &mut back).unwrap();
        assert_eq!(back, plain, "streaming opens it too ({n})");
        // And the other direction: what encrypt makes, the streaming opener reads.
        let (r2, c2) = encrypt(&plain, "t", "f", DEFAULT_MAX_FILE_BYTES).unwrap();
        let mut back2 = Vec::new();
        decrypt_to(&r2, &c2[..], &mut back2).unwrap();
        assert_eq!(back2, plain);
    }
}

#[test]
fn the_streaming_opener_refuses_truncation_reordering_damage_and_bad_padding() {
    let plain = data(3 * CHUNK_SIZE + 5);
    let sealer = Sealer::new(plain.len() as u64, MAX_FILE_BYTES).unwrap();
    let mut cipher = Vec::new();
    sealer.reader(&plain[..]).read_to_end(&mut cipher).unwrap();
    let reference = sealer.finish(sha256(&cipher), "image/png", "a.png");
    let open = |c: &[u8]| decrypt_to(&reference, c, Vec::new());
    assert!(open(&cipher).is_ok());
    let step = CHUNK_SIZE + TAG;
    assert!(open(&cipher[..cipher.len() - step.min(cipher.len() - 1)]).is_err(), "a missing last chunk");
    assert!(open(&cipher[..cipher.len() - 1]).is_err(), "a cut chunk");
    let mut swapped = cipher.clone();
    let (a, b) = swapped.split_at_mut(step);
    a.swap_with_slice(&mut b[..step]);
    assert!(open(&swapped).is_err(), "chunks in the wrong order");
    let mut damaged = cipher.clone();
    damaged[10] ^= 1;
    assert!(open(&damaged).is_err());
    assert!(open(&[]).is_err());
    let mut longer = cipher.clone();
    longer.extend_from_slice(&[0; 40]);
    assert!(open(&longer).is_err(), "bytes after the end");
}

#[test]
fn any_kind_of_file_may_be_large_and_only_pictures_and_videos_are_previewed() {
    assert!(Sealer::new(MAX_FILE_BYTES, MAX_FILE_BYTES).is_ok());
    assert!(Sealer::new(MAX_FILE_BYTES + 1, MAX_FILE_BYTES).is_err());
    assert!(is_media("video/webm") && is_media("image/png"));
    assert!(!is_media("application/zip") && !is_media("application/octet-stream"));
}

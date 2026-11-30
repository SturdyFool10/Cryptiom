//! Encrypted attachments, upload binding, and sign-only attachment digests.
//!
//! RFC 0001 section 15. Each file gets a random key and is encrypted in 64 KiB chunks with
//! ChaCha20-Poly1305 in the STREAM construction. Files are addressed by the hash of their
//! ciphertext, so the server cannot test whether a user holds a known file.

use cryptiom_crypto_suite::aead::{self, AeadKey, NONCE_LEN};
use cryptiom_crypto_suite::hash::{Sha256Stream, sha256};
use std::io::{Read, Write};
use cryptiom_crypto_suite::{CryptoError, kdf, padding, random};
use cryptiom_wire::{Obj, Reader, Value, WireError};
use thiserror::Error;

pub const CHUNK_SIZE: usize = 64 * 1024;
const TAG: usize = aead::TAG_LEN;
const PREFIX_LEN: usize = 8;
/// The largest file (before encryption) of any kind: 1 GB.
pub const MAX_FILE_BYTES: u64 = 1_000_000_000;
/// The most a stored upload (the ciphertext) can be: a 1 GB file, padded (Padmé adds at most about 3.5% at this size) and with a 16 byte tag on
/// each 64 KiB chunk.
pub const MAX_STORED_BYTES: usize = 1_100_000_000;
/// The limit for [`encrypt`] and [`decrypt`], which hold the whole file in memory; big files use [`Sealer`] and [`decrypt_to`].
pub const DEFAULT_MAX_FILE_BYTES: usize = 25 * 1024 * 1024;

/// Whether this is a picture or a video: the kinds a client may fetch by itself to show a preview.
pub fn is_media(media_type: &str) -> bool {
    media_type.starts_with("image/") || media_type.starts_with("video/")
}


#[derive(Debug, Error, PartialEq, Eq)]
pub enum AttachmentError {
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("ciphertext is truncated, extended, or reordered")]
    BadStream,
    #[error("upload does not hash to its declared id")]
    HashMismatch,
    #[error("file is larger than the limit")]
    TooLarge,
    #[error("reading or writing the file failed: {0}")]
    Io(String),
}

/// The reference carried inside the encrypted message: everything needed to fetch and open the
/// file. The server never sees any of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentRef {
    /// SHA-256 of the full ciphertext.
    pub id: [u8; 32],
    pub key: [u8; 32],
    pub nonce_prefix: [u8; PREFIX_LEN],
    pub plaintext_size: u64,
    pub media_type: String,
    pub file_name: String,
    /// Optional encrypted thumbnail, itself an attachment.
    pub thumbnail: Option<[u8; 32]>,
    /// The sender marked this file as a spoiler: it is shown hidden until the reader chooses to see it. Each file in a message has its own.
    pub spoiler: bool,
}

impl AttachmentRef {
    pub fn to_value(&self) -> Value {
        Obj::new()
            .put(0, self.id)
            .put(1, self.key)
            .put(2, self.nonce_prefix)
            .put(3, self.plaintext_size)
            .put(4, self.media_type.as_str())
            .put(5, self.file_name.as_str())
            .put_opt(6, self.thumbnail)
            .put_opt(7, self.spoiler.then_some(true))
            .build()
    }

    pub fn from_value(v: &Value) -> Result<Self, AttachmentError> {
        let r = Reader::new(v, &[0, 1, 2, 3, 4, 5, 6, 7])?;
        Ok(Self {
            id: r.bytes_n(0)?,
            key: r.bytes_n(1)?,
            nonce_prefix: r.bytes_n(2)?,
            plaintext_size: r.u64(3)?,
            media_type: r.text(4)?.to_owned(),
            file_name: r.text(5)?.to_owned(),
            thumbnail: r.opt_bytes_n(6)?,
            spoiler: r.get(7).is_some() && r.bool(7)?,
        })
    }
}

fn chunk_nonce(prefix: &[u8; PREFIX_LEN], index: u32) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    n[..PREFIX_LEN].copy_from_slice(prefix);
    n[PREFIX_LEN..].copy_from_slice(&index.to_be_bytes());
    n
}

/// Each chunk's associated data is its last-chunk flag, which prevents truncation; its index is in
/// the nonce, which prevents reordering.
fn chunk_aad(last: bool) -> [u8; 1] {
    [last as u8]
}

/// Encrypts `plaintext` (Padmé-padded first, so its size leaks little) and returns the reference and
/// the ciphertext to upload.
pub fn encrypt(plaintext: &[u8], media_type: &str, file_name: &str, max_bytes: usize) -> Result<(AttachmentRef, Vec<u8>), AttachmentError> {
    if plaintext.len() > max_bytes {
        return Err(AttachmentError::TooLarge);
    }
    let key_bytes: [u8; 32] = random::array()?;
    let key = AeadKey::from_bytes(key_bytes);
    let prefix: [u8; PREFIX_LEN] = random::array()?;
    let padded = padding::pad(plaintext, 0);
    let chunks: Vec<&[u8]> = padded.chunks(CHUNK_SIZE).collect();
    let mut out = Vec::with_capacity(padded.len() + chunks.len() * TAG);
    for (i, chunk) in chunks.iter().enumerate() {
        let last = i + 1 == chunks.len();
        out.extend(aead::seal(&key, &chunk_nonce(&prefix, i as u32), &chunk_aad(last), chunk)?);
    }
    let reference = AttachmentRef {
        id: sha256(&out),
        key: key_bytes,
        nonce_prefix: prefix,
        plaintext_size: plaintext.len() as u64,
        media_type: media_type.to_owned(),
        file_name: file_name.to_owned(),
        thumbnail: None,
        spoiler: false,
    };
    Ok((reference, out))
}

/// Verifies the ciphertext against the reference's id, then decrypts, strips padding, and checks the size.
pub fn decrypt(reference: &AttachmentRef, ciphertext: &[u8]) -> Result<Vec<u8>, AttachmentError> {
    verify_upload(&reference.id, ciphertext)?;
    let key = AeadKey::from_bytes(reference.key);
    let step = CHUNK_SIZE + TAG;
    let chunks: Vec<&[u8]> = ciphertext.chunks(step).collect();
    if chunks.is_empty() {
        return Err(AttachmentError::BadStream);
    }
    let mut padded = Vec::with_capacity(ciphertext.len());
    for (i, chunk) in chunks.iter().enumerate() {
        let last = i + 1 == chunks.len();
        // A chunk that is not the last must be full-size; the last flag is authenticated.
        if !last && chunk.len() != step {
            return Err(AttachmentError::BadStream);
        }
        let plain = aead::open(&key, &chunk_nonce(&reference.nonce_prefix, i as u32), &chunk_aad(last), chunk).map_err(|_| AttachmentError::BadStream)?;
        padded.extend(plain);
    }
    let plain = padding::unpad(&padded)?;
    if plain.len() as u64 != reference.plaintext_size {
        return Err(AttachmentError::BadStream);
    }
    Ok(plain.to_vec())
}

fn io(e: std::io::Error) -> AttachmentError {
    AttachmentError::Io(e.to_string())
}

/// Reads up to `n` bytes (fewer only at the end of the stream).
fn read_up_to(src: &mut impl Read, n: usize) -> Result<Vec<u8>, AttachmentError> {
    let mut buf = Vec::with_capacity(n);
    src.take(n as u64).read_to_end(&mut buf).map_err(io)?;
    Ok(buf)
}

/// Encrypts a file of any size one chunk at a time, so it never has to be in memory whole. The ciphertext is exactly what [`encrypt`] makes
/// for the same key, so it is made twice when needed: once to learn its hash (the file's id), once to send it.
#[derive(Clone)]
pub struct Sealer {
    key: [u8; 32],
    prefix: [u8; PREFIX_LEN],
    plain_len: u64,
    padded_len: u64,
}

impl Sealer {
    /// A fresh key for a file of `plain_len` bytes. Refused when that is over `max_bytes`.
    pub fn new(plain_len: u64, max_bytes: u64) -> Result<Self, AttachmentError> {
        if plain_len > max_bytes {
            return Err(AttachmentError::TooLarge);
        }
        let padded_len = padding::padme_len(usize::try_from(plain_len).map_err(|_| AttachmentError::TooLarge)?.saturating_add(1)) as u64;
        Ok(Self { key: random::array()?, prefix: random::array()?, plain_len, padded_len })
    }

    /// How many bytes the ciphertext is.
    pub fn ciphertext_len(&self) -> u64 {
        self.padded_len + self.padded_len.div_ceil(CHUNK_SIZE as u64).max(1) * TAG as u64
    }

    /// The ciphertext, as a reader over the plaintext `src` (which must hold exactly `plain_len` bytes each time).
    pub fn reader<R: Read>(&self, src: R) -> SealReader<R> {
        SealReader { src, key: AeadKey::from_bytes(self.key), prefix: self.prefix, plain_len: self.plain_len, padded_len: self.padded_len, produced: 0, index: 0, out: Vec::new(), pos: 0 }
    }

    /// The hash of the whole ciphertext, which is the file's id on the server.
    pub fn id_of<R: Read>(&self, src: R) -> Result<[u8; 32], AttachmentError> {
        let mut hash = Sha256Stream::new();
        let mut reader = self.reader(src);
        let mut buf = vec![0u8; CHUNK_SIZE];
        loop {
            let n = reader.read(&mut buf).map_err(io)?;
            let Some(got) = buf.get(..n).filter(|g| !g.is_empty()) else { break };
            hash.update(got);
        }
        Ok(hash.finish())
    }

    /// The reference to put in the message, once the ciphertext's hash is known.
    pub fn finish(self, id: [u8; 32], media_type: &str, file_name: &str) -> AttachmentRef {
        AttachmentRef { id, key: self.key, nonce_prefix: self.prefix, plaintext_size: self.plain_len, media_type: media_type.to_owned(), file_name: file_name.to_owned(), thumbnail: None, spoiler: false }
    }
}

/// The ciphertext of a file, produced as it is read. See [`Sealer::reader`].
pub struct SealReader<R> {
    src: R,
    key: AeadKey,
    prefix: [u8; PREFIX_LEN],
    plain_len: u64,
    padded_len: u64,
    /// How much of the padded plaintext has been turned into ciphertext.
    produced: u64,
    index: u32,
    out: Vec<u8>,
    pos: usize,
}

impl<R: Read> SealReader<R> {
    fn next_chunk(&mut self) -> Result<bool, AttachmentError> {
        if self.produced >= self.padded_len {
            return Ok(false);
        }
        let n = (self.padded_len - self.produced).min(CHUNK_SIZE as u64) as usize;
        let from_file = (self.plain_len.saturating_sub(self.produced)).min(n as u64) as usize;
        let mut plain = read_up_to(&mut self.src, from_file)?;
        if plain.len() != from_file {
            return Err(AttachmentError::Io("the file changed while it was being read".into()));
        }
        // After the file: the 0x80 marker (right after its last byte), then zeros.
        let marker = self.plain_len.checked_sub(self.produced).filter(|at| (*at as usize) < n).map(|at| at as usize);
        plain.resize(n, 0);
        if let Some(at) = marker
            && let Some(b) = plain.get_mut(at)
        {
            *b = 0x80;
        }
        let last = self.produced + n as u64 == self.padded_len;
        self.out = aead::seal(&self.key, &chunk_nonce(&self.prefix, self.index), &chunk_aad(last), &plain)?;
        self.pos = 0;
        self.index += 1;
        self.produced += n as u64;
        Ok(true)
    }
}

impl<R: Read> Read for SealReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.out.len() && !self.next_chunk().map_err(|e| std::io::Error::other(e.to_string()))? {
            return Ok(0);
        }
        let rest = self.out.get(self.pos..).unwrap_or_default();
        let n = rest.len().min(buf.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..n), rest.get(..n)) {
            dst.copy_from_slice(src);
        }
        self.pos += n;
        Ok(n)
    }
}

/// Decrypts a file one chunk at a time into `out`, checking every chunk, the last-chunk mark, the padding and the size. Nothing is
/// held but two chunks. (Whether the ciphertext hashes to the id is the caller's check, made when it was stored.)
pub fn decrypt_to(reference: &AttachmentRef, mut cipher: impl Read, mut out: impl Write) -> Result<(), AttachmentError> {
    let key = AeadKey::from_bytes(reference.key);
    let step = CHUNK_SIZE + TAG;
    let mut current = read_up_to(&mut cipher, step)?;
    if current.is_empty() {
        return Err(AttachmentError::BadStream);
    }
    let (mut index, mut written, mut padded_seen) = (0u32, 0u64, 0u64);
    loop {
        let next = read_up_to(&mut cipher, step)?;
        let last = next.is_empty();
        if !last && current.len() != step {
            return Err(AttachmentError::BadStream);
        }
        let plain = aead::open(&key, &chunk_nonce(&reference.nonce_prefix, index), &chunk_aad(last), &current).map_err(|_| AttachmentError::BadStream)?;
        // The file's bytes come first; after them one 0x80 and then only zeros.
        let file_part = (reference.plaintext_size.saturating_sub(padded_seen)).min(plain.len() as u64) as usize;
        let (file, pad) = plain.split_at_checked(file_part).ok_or(AttachmentError::BadStream)?;
        out.write_all(file).map_err(io)?;
        written += file.len() as u64;
        for (i, b) in pad.iter().enumerate() {
            let first = written == reference.plaintext_size && padded_seen + file_part as u64 + i as u64 == reference.plaintext_size;
            if (first && *b != 0x80) || (!first && *b != 0) {
                return Err(AttachmentError::BadStream);
            }
        }
        padded_seen += plain.len() as u64;
        index = index.checked_add(1).ok_or(AttachmentError::BadStream)?;
        if last {
            break;
        }
        current = next;
    }
    if written != reference.plaintext_size || padded_seen <= reference.plaintext_size {
        return Err(AttachmentError::BadStream);
    }
    out.flush().map_err(io)
}

/// Server side: an upload is bound to the id declared when the slot was reserved only if it hashes to it.
pub fn verify_upload(declared_id: &[u8; 32], bytes: &[u8]) -> Result<(), AttachmentError> {
    if kdf::ct_eq(&sha256(bytes), declared_id) { Ok(()) } else { Err(AttachmentError::HashMismatch) }
}

/// Sign-only attachments are plaintext; the signed message carries each file's SHA-256, and the
/// server verifies it at upload (section 15.3).
pub fn sign_only_digest(plaintext: &[u8]) -> [u8; 32] {
    sha256(plaintext)
}

/// File extensions clients must warn about before opening (section 15.2). The server cannot scan encrypted files.
pub fn is_risky_file_name(name: &str) -> bool {
    const RISKY: &[&str] = &[
        "exe", "msi", "bat", "cmd", "com", "scr", "ps1", "vbs", "js", "jar", "sh", "app", "dmg", "pkg", "deb", "rpm", "appimage", "lnk", "reg", "hta", "py", "pl",
    ];
    name.rsplit_once('.').is_some_and(|(_, ext)| RISKY.contains(&ext.to_ascii_lowercase().as_str()))
}

#[cfg(test)]
mod tests {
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
}

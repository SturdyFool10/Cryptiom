//! Encrypted attachments, upload binding, and sign-only attachment digests.
//!
//! RFC 0001 section 15. Each file gets a random key and is encrypted in 64 KiB chunks with
//! ChaCha20-Poly1305 in the STREAM construction. Files are addressed by the hash of their
//! ciphertext, so the server cannot test whether a user holds a known file.

use crypto_suite::aead::{self, AeadKey, NONCE_LEN};
use crypto_suite::hash::{Sha256Stream, sha256};
use std::io::{Read, Write};
use crypto_suite::{CryptoError, kdf, padding, random};
use wire::{Obj, Reader, Value, WireError};
use thiserror::Error;

pub use constants::shared::attachments::CHUNK_SIZE;
const TAG: usize = aead::TAG_LEN;
use constants::shared::attachments::PREFIX_LEN;
pub use constants::shared::attachments::MAX_FILE_BYTES;
pub use constants::shared::attachments::MAX_STORED_BYTES;
pub use constants::shared::attachments::DEFAULT_MAX_FILE_BYTES;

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
mod tests;

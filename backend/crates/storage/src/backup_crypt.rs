//! Encrypted backups (RFC 0001 section 19.5): a backup file is sealed to the operator's backup public
//! key, so the server can write backups but cannot read them back, and a stolen file is useless.
//!
//! Format: `MAGIC | HPKE-sealed file key | chunks`. The file key is random and sealed with HPKE to the
//! backup key; the body is ChaCha20-Poly1305 in 64 KiB chunks. Each chunk's nonce is its index, and the
//! last chunk is marked in the nonce, so reordering, dropping, truncating and extending all fail.

use std::io::{self, Read, Write};

use cryptiom_crypto_suite::aead::{self, AeadKey};
use cryptiom_crypto_suite::hpke::{self, HpkePublicKey, HpkeSecretKey, Sealed};
use cryptiom_crypto_suite::random;

use cryptiom_constants::backend::storage::backup_crypt::MAGIC;
use cryptiom_constants::backend::storage::backup_crypt::INFO;
use cryptiom_constants::backend::storage::backup_crypt::CHUNK;

fn nonce(index: u64, last: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&index.to_be_bytes());
    n[8] = u8::from(last);
    n
}

fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Reads up to `buf.len()` bytes, returning fewer only at end of input.
fn fill(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        let Some(rest) = buf.get_mut(n..) else { break };
        match r.read(rest)? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

pub fn seal(mut input: impl Read, mut out: impl Write, backup_key: &HpkePublicKey) -> io::Result<()> {
    let file_key: [u8; 32] = random::array().map_err(|e| io::Error::other(format!("the system could not supply random bytes for the backup file key: {e}")))?;
    let sealed = hpke::seal(backup_key, INFO, MAGIC, &file_key).map_err(|e| io::Error::other(format!("sealing the backup file key to the backup public key failed (is the configured backup key a valid public key?): {e}")))?;
    out.write_all(MAGIC)?;
    out.write_all(&sealed.enc)?;
    out.write_all(&(sealed.ciphertext.len() as u16).to_be_bytes())?;
    out.write_all(&sealed.ciphertext)?;
    let key = AeadKey::from_bytes(file_key);
    let (mut cur, mut next) = (vec![0u8; CHUNK], vec![0u8; CHUNK]);
    let mut cur_len = fill(&mut input, &mut cur)?;
    let mut index = 0u64;
    loop {
        // Look one chunk ahead so the final chunk (possibly empty) can be marked.
        let next_len = if cur_len == CHUNK { fill(&mut input, &mut next)? } else { 0 };
        let last = next_len == 0;
        let ct = aead::seal(&key, &nonce(index, last), MAGIC, cur.get(..cur_len).ok_or_else(|| io::Error::other("internal error: a backup chunk length exceeded its buffer"))?).map_err(|e| io::Error::other(format!("encrypting a backup chunk failed: {e}")))?;
        out.write_all(&(ct.len() as u32).to_be_bytes())?;
        out.write_all(&ct)?;
        if last {
            return out.flush();
        }
        std::mem::swap(&mut cur, &mut next);
        cur_len = next_len;
        index += 1;
    }
}

pub fn open(mut input: impl Read, mut out: impl Write, secret: &HpkeSecretKey) -> io::Result<()> {
    let mut magic = [0u8; 16];
    input.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(bad("not a Cryptiom backup"));
    }
    let mut enc = [0u8; hpke::ENC_LEN];
    input.read_exact(&mut enc)?;
    let mut len = [0u8; 2];
    input.read_exact(&mut len)?;
    let mut ct = vec![0u8; u16::from_be_bytes(len) as usize];
    input.read_exact(&mut ct)?;
    let file_key = hpke::open(secret, INFO, MAGIC, &Sealed { enc, ciphertext: ct }).map_err(|_| bad("this is not the key the backup was sealed to"))?;
    let key = AeadKey::from_bytes(file_key.try_into().map_err(|_| bad("bad file key"))?);
    let mut index = 0u64;
    loop {
        let mut l = [0u8; 4];
        input.read_exact(&mut l).map_err(|_| bad("the backup is truncated"))?;
        let l = u32::from_be_bytes(l) as usize;
        if !(aead::TAG_LEN..=CHUNK + aead::TAG_LEN).contains(&l) {
            return Err(bad("corrupt chunk length"));
        }
        let mut c = vec![0u8; l];
        input.read_exact(&mut c).map_err(|_| bad("the backup is truncated"))?;
        // A chunk shorter than full must be the last; a full one may be either, so try the likely marking first.
        let full = l == CHUNK + aead::TAG_LEN;
        let (plain, last) = if full {
            match aead::open(&key, &nonce(index, false), MAGIC, &c) {
                Ok(p) => (p, false),
                Err(_) => (aead::open(&key, &nonce(index, true), MAGIC, &c).map_err(|_| bad("the backup is damaged"))?, true),
            }
        } else {
            (aead::open(&key, &nonce(index, true), MAGIC, &c).map_err(|_| bad("the backup is damaged"))?, true)
        };
        out.write_all(&plain)?;
        if last {
            let mut extra = [0u8; 1];
            return if input.read(&mut extra)? == 0 { out.flush() } else { Err(bad("data after the end of the backup")) };
        }
        index += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_len(n: usize) {
        let (sk, pk) = hpke::generate_keypair();
        let data: Vec<u8> = (0..n).map(|i| (i * 31 % 251) as u8).collect();
        let mut sealed = Vec::new();
        seal(&data[..], &mut sealed, &pk).unwrap();
        assert!(!sealed.windows(32).any(|w| data.len() >= 32 && w == &data[..32]), "plaintext must not appear");
        let mut back = Vec::new();
        open(&sealed[..], &mut back, &sk).unwrap();
        assert_eq!(back, data, "{n} bytes");
    }

    #[test]
    fn round_trips_at_every_chunk_boundary() {
        for n in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 2 * CHUNK + 5, 5 * CHUNK] {
            roundtrip_len(n);
        }
    }

    #[test]
    fn wrong_key_tampering_truncation_and_extension_are_refused() {
        let (sk, pk) = hpke::generate_keypair();
        let data = vec![7u8; 3 * CHUNK + 10];
        let mut sealed = Vec::new();
        seal(&data[..], &mut sealed, &pk).unwrap();
        let try_open = |bytes: &[u8], key: &HpkeSecretKey| open(bytes, Vec::new(), key);
        assert!(try_open(&sealed, &hpke::generate_keypair().0).is_err(), "another key");
        for at in [20, 60, 200, sealed.len() / 2, sealed.len() - 1] {
            let mut t = sealed.clone();
            t[at] ^= 1;
            assert!(try_open(&t, &sk).is_err(), "flip at {at}");
        }
        assert!(try_open(&sealed[..sealed.len() - 5], &sk).is_err(), "truncated mid-chunk");
        // Cut cleanly at a chunk boundary: the missing last-chunk marker gives it away.
        let first_chunk_end = 16 + hpke::ENC_LEN + 2 + (u16::from_be_bytes([sealed[16 + hpke::ENC_LEN], sealed[17 + hpke::ENC_LEN]]) as usize) + 4 + CHUNK + aead::TAG_LEN;
        assert!(try_open(&sealed[..first_chunk_end], &sk).is_err(), "truncated at a boundary");
        let mut longer = sealed.clone();
        longer.push(0);
        assert!(try_open(&longer, &sk).is_err(), "trailing data");
        assert!(try_open(&b"not a backup at all...."[..], &sk).is_err());
    }
}

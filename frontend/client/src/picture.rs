//! Taking a picture's hidden details out before it leaves this computer.
//!
//! A photograph carries more than its pixels: where it was taken, with what camera and lens, when, who owns the camera, a thumbnail of what was there before it was
//! cropped, and whatever an editing program wrote into it. The guild's server cannot read an attachment, but everyone it is sent to can, and a picture is passed on. So
//! it is cleaned *here*, before it is encrypted, by this client and not by anything that could be told to skip it.
//!
//! The picture is not decoded and written again, so nothing about how it looks changes: the cleaner reads the file's own structure and writes it out again without the
//! parts that are not the picture. What is kept is what is needed to show it: the pixel data, the colour profile, the palette, animation and transparency, and a bare
//! orientation number (so a photo taken sideways is not shown sideways). Anything after the end of the picture is dropped, since that is where cameras and phones hide
//! motion-photo videos and where programs leave what they did not mean to.
//!
//! Pictures in a form that cannot be cleaned this way (HEIC, AVIF, TIFF and camera raw files, JPEG XL, SVG) are refused, with a message that says to save a PNG or
//! JPEG, rather than sent with their details in them. A file that is not a picture at all passes untouched.

use cryptiom_constants::frontend::client::picture::MAX_PICTURE_BYTES;

/// Why a picture was not sent.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PictureError {
    #[error("that picture is damaged or cut short, so its details cannot be taken out of it")]
    Damaged,
    #[error("{0} pictures carry details that cannot be taken out here: save the picture as a PNG or JPEG and send that")]
    Unsupported(&'static str),
    #[error("that picture is larger than {} MiB, which is as big as can be cleaned before it is sent", MAX_PICTURE_BYTES / (1024 * 1024))]
    TooLarge,
}

/// What came of looking at a file.
#[derive(Debug, PartialEq, Eq)]
pub enum Cleaned {
    /// A picture, written out without its hidden details. `removed` is how many bytes that took out.
    Picture { bytes: Vec<u8>, removed: usize, kind: Kind },
    /// Not a picture: to be sent as it is.
    NotAPicture,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Jpeg,
    Png,
    Gif,
    Webp,
}

/// The kind of picture the first bytes say this is, for the formats that are cleaned.
pub fn sniff(head: &[u8]) -> Option<Kind> {
    if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(Kind::Jpeg)
    } else if head.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some(Kind::Png)
    } else if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        Some(Kind::Gif)
    } else if head.get(..4) == Some(b"RIFF") && head.get(8..12) == Some(b"WEBP") {
        Some(Kind::Webp)
    } else {
        None
    }
}

/// The name of a picture format that cannot be cleaned, if the first bytes are one.
fn unsupported(head: &[u8]) -> Option<&'static str> {
    if head.get(4..8) == Some(b"ftyp") {
        let brand = head.get(8..12).unwrap_or_default();
        return match brand {
            b"heic" | b"heix" | b"hevc" | b"hevx" | b"heim" | b"heis" | b"mif1" | b"msf1" => Some("HEIC"),
            b"avif" | b"avis" => Some("AVIF"),
            _ => None,
        };
    }
    if head.starts_with(&[b'I', b'I', 42, 0]) || head.starts_with(&[b'M', b'M', 0, 42]) {
        return Some("TIFF and camera raw");
    }
    if head.starts_with(&[0xFF, 0x0A]) || head.starts_with(&[0, 0, 0, 0x0C, b'J', b'X', b'L', b' ']) {
        return Some("JPEG XL");
    }
    let text = head.get(..256).unwrap_or(head);
    if text.windows(4).any(|w| w == b"<svg") {
        return Some("SVG");
    }
    None
}

/// What the first bytes of a file say about it: a picture of a kind that is cleaned (`Some`), not a picture (`None`), or a picture that cannot be cleaned (an error).
/// Lets a caller decide whether it has to read the whole file.
pub fn inspect(head: &[u8]) -> Result<Option<Kind>, PictureError> {
    match sniff(head) {
        Some(kind) => Ok(Some(kind)),
        None => match unsupported(head) {
            Some(name) => Err(PictureError::Unsupported(name)),
            None => Ok(None),
        },
    }
}

/// Cleans a file's bytes if they are a picture.
pub fn clean(bytes: &[u8]) -> Result<Cleaned, PictureError> {
    let head = bytes.get(..bytes.len().min(512)).unwrap_or_default();
    let Some(kind) = sniff(head) else {
        return match unsupported(head) {
            Some(name) => Err(PictureError::Unsupported(name)),
            None => Ok(Cleaned::NotAPicture),
        };
    };
    if bytes.len() > MAX_PICTURE_BYTES {
        return Err(PictureError::TooLarge);
    }
    let cleaned = match kind {
        Kind::Jpeg => jpeg(bytes),
        Kind::Png => png(bytes),
        Kind::Gif => gif(bytes),
        Kind::Webp => webp(bytes),
    }
    .ok_or(PictureError::Damaged)?;
    Ok(Cleaned::Picture { removed: bytes.len().saturating_sub(cleaned.len()), bytes: cleaned, kind })
}

// ---- JPEG --------------------------------------------------------------------------------------------------------------------------------------------------------------------

/// The orientation (1 to 8) an Exif block states, if it does.
fn exif_orientation(exif: &[u8]) -> Option<u16> {
    let tiff = exif.strip_prefix(b"Exif\0\0")?;
    let big = match tiff.get(..2)? {
        b"MM" => true,
        b"II" => false,
        _ => return None,
    };
    let u16_at = |at: usize| -> Option<u16> {
        let two: [u8; 2] = tiff.get(at..at.checked_add(2)?)?.try_into().ok()?;
        Some(if big { u16::from_be_bytes(two) } else { u16::from_le_bytes(two) })
    };
    let u32_at = |at: usize| -> Option<u32> {
        let four: [u8; 4] = tiff.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if big { u32::from_be_bytes(four) } else { u32::from_le_bytes(four) })
    };
    if u16_at(2)? != 42 {
        return None;
    }
    let ifd = usize::try_from(u32_at(4)?).ok()?;
    let entries = usize::from(u16_at(ifd)?);
    for n in 0..entries.min(256) {
        let at = ifd.checked_add(2)?.checked_add(n.checked_mul(12)?)?;
        if u16_at(at)? == 0x0112 {
            let value = u16_at(at.checked_add(8)?)?;
            return (1..=8).contains(&value).then_some(value);
        }
    }
    None
}

/// An Exif block that says nothing but the orientation.
fn orientation_only(orientation: u16) -> Vec<u8> {
    let mut seg = Vec::with_capacity(36);
    seg.extend_from_slice(b"Exif\0\0");
    seg.extend_from_slice(&[b'M', b'M', 0, 42, 0, 0, 0, 8]); // big-endian, the first directory at 8
    seg.extend_from_slice(&[0, 1]); // one entry
    seg.extend_from_slice(&[0x01, 0x12, 0, 3, 0, 0, 0, 1]); // Orientation, SHORT, one
    seg.extend_from_slice(&orientation.to_be_bytes());
    seg.extend_from_slice(&[0, 0]); // padding of the value field
    seg.extend_from_slice(&[0, 0, 0, 0]); // no next directory
    seg
}

fn jpeg(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(b.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut i = 2;
    let mut orientation = None;
    let mut closed = false;
    while i < b.len() {
        if *b.get(i)? != 0xFF {
            return None;
        }
        while b.get(i) == Some(&0xFF) {
            i += 1;
        }
        let marker = *b.get(i)?;
        i += 1;
        match marker {
            0x00 => return None,
            // Markers that stand alone.
            0x01 | 0xD0..=0xD8 => {
                out.extend_from_slice(&[0xFF, marker]);
                continue;
            }
            0xD9 => {
                out.extend_from_slice(&[0xFF, 0xD9]);
                closed = true;
                break;
            }
            _ => {}
        }
        let len = usize::from(u16::from_be_bytes(b.get(i..i + 2)?.try_into().ok()?));
        let end = i.checked_add(len)?;
        if len < 2 || end > b.len() {
            return None;
        }
        let segment = b.get(i + 2..end)?;
        let keep = match marker {
            // JFIF itself (not its thumbnail extension), the colour profile and Adobe's colour transform are how the picture is shown.
            0xE0 => segment.starts_with(b"JFIF\0"),
            0xE1 => {
                if orientation.is_none() {
                    orientation = exif_orientation(segment);
                }
                false
            }
            0xE2 => segment.starts_with(b"ICC_PROFILE\0"),
            0xEE => segment.starts_with(b"Adobe"),
            // Every other application segment (XMP, IPTC and Photoshop blocks, maker notes, MPF thumbnails) and every comment.
            0xE3..=0xED | 0xEF | 0xFE => false,
            _ => true,
        };
        if keep {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(b.get(i..end)?);
        }
        i = end;
        if marker == 0xDA {
            // The entropy-coded data of a scan runs to the next marker that is not a stuffed zero or a restart.
            let start = i;
            loop {
                let at = b.get(i..)?.iter().position(|x| *x == 0xFF)? + i;
                match b.get(at + 1)? {
                    0x00 | 0xD0..=0xD7 => i = at + 2,
                    _ => {
                        i = at;
                        break;
                    }
                }
            }
            out.extend_from_slice(b.get(start..i)?);
        }
    }
    if !closed {
        return None;
    }
    if let Some(o) = orientation.filter(|o| *o != 1) {
        let seg = orientation_only(o);
        let mut with = Vec::with_capacity(out.len() + seg.len() + 4);
        with.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xE1]);
        with.extend_from_slice(&u16::try_from(seg.len() + 2).ok()?.to_be_bytes());
        with.extend_from_slice(&seg);
        with.extend_from_slice(out.get(2..)?);
        return Some(with);
    }
    Some(out)
}

// ---- PNG ---------------------------------------------------------------------------------------------------------------------------------------------------------------------

fn png(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(b.len());
    out.extend_from_slice(b.get(..8)?);
    let mut i = 8;
    let mut first = true;
    loop {
        let len = usize::try_from(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?)).ok()?;
        let kind: [u8; 4] = b.get(i + 4..i + 8)?.try_into().ok()?;
        let end = i.checked_add(12)?.checked_add(len)?;
        let chunk = b.get(i..end)?;
        if first && &kind != b"IHDR" {
            return None;
        }
        first = false;
        let critical = kind.first().is_some_and(u8::is_ascii_uppercase);
        let keep = match &kind {
            b"IHDR" | b"PLTE" | b"IDAT" | b"IEND" => true,
            // How the picture is shown: transparency, colour, gamma, size of a pixel, the background, animation and high-dynamic-range hints.
            b"tRNS" | b"gAMA" | b"cHRM" | b"sRGB" | b"iCCP" | b"sBIT" | b"bKGD" | b"pHYs" | b"acTL" | b"fcTL" | b"fdAT" | b"cICP" | b"mDCV" | b"cLLI" => true,
            // Text, the time it was saved, Exif, and any chunk this does not know to be about showing the picture.
            _ if critical => return None,
            _ => false,
        };
        if keep {
            out.extend_from_slice(chunk);
        }
        i = end;
        if &kind == b"IEND" {
            return Some(out);
        }
    }
}

// ---- WebP --------------------------------------------------------------------------------------------------------------------------------------------------------------------

fn webp(b: &[u8]) -> Option<Vec<u8>> {
    let total = usize::try_from(u32::from_le_bytes(b.get(4..8)?.try_into().ok()?)).ok()?.checked_add(8)?;
    let body = b.get(12..total.min(b.len()))?;
    let mut chunks: Vec<u8> = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        let kind: [u8; 4] = body.get(i..i + 4)?.try_into().ok()?;
        let len = usize::try_from(u32::from_le_bytes(body.get(i + 4..i + 8)?.try_into().ok()?)).ok()?;
        let padded = len.checked_add(len & 1)?;
        let end = i.checked_add(8)?.checked_add(padded)?;
        let chunk = body.get(i..end.min(body.len()))?;
        match &kind {
            b"VP8X" => {
                // The flags say whether Exif and XMP follow: they do not any more.
                let mut c = chunk.to_vec();
                *c.get_mut(8)? &= !(0x08 | 0x04);
                chunks.extend_from_slice(&c);
            }
            b"VP8 " | b"VP8L" | b"ALPH" | b"ANIM" | b"ANMF" | b"ICCP" => chunks.extend_from_slice(chunk),
            // EXIF, XMP, and anything else.
            _ => {}
        }
        i = end;
    }
    let mut out = Vec::with_capacity(chunks.len() + 12);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&u32::try_from(chunks.len() + 4).ok()?.to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(&chunks);
    Some(out)
}

// ---- GIF ---------------------------------------------------------------------------------------------------------------------------------------------------------------------

/// The index just past the sub-blocks that start at `i` (each a length byte and that much data, ended by a zero length).
fn skip_sub_blocks(b: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let n = usize::from(*b.get(i)?);
        i = i.checked_add(1)?.checked_add(n)?;
        if n == 0 {
            return (i <= b.len()).then_some(i);
        }
    }
}

fn gif(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(b.len());
    let packed = *b.get(10)?;
    let mut i = 13usize;
    if packed & 0x80 != 0 {
        i = i.checked_add(3usize << (usize::from(packed & 7) + 1))?;
    }
    out.extend_from_slice(b.get(..i)?);
    loop {
        match *b.get(i)? {
            0x3B => {
                out.push(0x3B);
                return Some(out);
            }
            0x21 => {
                let label = *b.get(i + 1)?;
                let end = skip_sub_blocks(b, i + 2)?;
                let keep = match label {
                    0xF9 => true,
                    // The loop count of an animation; every other application block (XMP among them), comment and plain-text block goes.
                    0xFF => matches!(b.get(i + 3..i + 14), Some(x) if x == b"NETSCAPE2.0" || x == b"ANIMEXTS1.0"),
                    _ => false,
                };
                if keep {
                    out.extend_from_slice(b.get(i..end)?);
                }
                i = end;
            }
            0x2C => {
                let local = *b.get(i + 9)?;
                let mut at = i + 10;
                if local & 0x80 != 0 {
                    at = at.checked_add(3usize << (usize::from(local & 7) + 1))?;
                }
                let end = skip_sub_blocks(b, at.checked_add(1)?)?;
                out.extend_from_slice(b.get(i..end)?);
                i = end;
            }
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests;

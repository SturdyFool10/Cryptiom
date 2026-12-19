//! Tests of cleaning pictures: every hidden detail is gone, every pixel is kept.

use super::*;

fn seg(marker: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0xFF, marker];
    v.extend_from_slice(&u16::try_from(payload.len() + 2).unwrap().to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn exif(orientation: u16, secret: &[u8]) -> Vec<u8> {
    // Little-endian, two entries: orientation, and a made-up tag holding where it was taken.
    let mut t = vec![b'I', b'I', 42, 0, 8, 0, 0, 0, 2, 0];
    t.extend_from_slice(&[0x12, 0x01, 3, 0, 1, 0, 0, 0]);
    t.extend_from_slice(&orientation.to_le_bytes());
    t.extend_from_slice(&[0, 0]);
    t.extend_from_slice(&[0x02, 0x88, 2, 0, secret.len() as u8, 0, 0, 0, 26, 0, 0, 0]);
    t.extend_from_slice(&[0, 0, 0, 0]);
    t.extend_from_slice(secret);
    let mut payload = b"Exif\0\0".to_vec();
    payload.extend_from_slice(&t);
    payload
}

const SCAN: &[u8] = &[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0xFF, 0x00, 0x78];

fn photo(orientation: u16) -> Vec<u8> {
    let mut v = vec![0xFF, 0xD8];
    v.extend(seg(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0"));
    v.extend(seg(0xE1, &exif(orientation, b"GPS 51.5N 0.12W camera 1234")));
    v.extend(seg(0xE1, b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta>owner: Alice</x:xmpmeta>"));
    v.extend(seg(0xE2, b"ICC_PROFILE\0\x01\x01profile-bytes"));
    v.extend(seg(0xED, b"Photoshop 3.0\0IPTC caption: at home"));
    v.extend(seg(0xFE, b"a comment with a secret"));
    v.extend(seg(0xDB, &[0; 65]));
    v.extend(seg(0xC0, &[8, 0, 8, 0, 8, 1, 1, 0x11, 0]));
    v.extend(seg(0xC4, &[0; 17]));
    v.extend(seg(0xDA, &[1, 1, 0, 0, 63, 0]));
    v.extend_from_slice(SCAN);
    v.extend_from_slice(&[0xFF, 0xD9]);
    v.extend_from_slice(b"TRAILING-MOTION-PHOTO-VIDEO");
    v
}

fn has(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn picture(c: Cleaned) -> Vec<u8> {
    match c {
        Cleaned::Picture { bytes, .. } => bytes,
        Cleaned::NotAPicture => panic!("it is a picture"),
    }
}

#[test]
fn a_jpeg_loses_its_exif_xmp_iptc_comments_and_anything_after_it_and_keeps_every_pixel() {
    let original = photo(1);
    let out = picture(clean(&original).unwrap());
    for secret in [&b"GPS"[..], b"camera 1234", b"xmpmeta", b"Alice", b"IPTC", b"at home", b"secret", b"TRAILING"] {
        assert!(!has(&out, secret), "{}", String::from_utf8_lossy(secret));
    }
    assert!(has(&out, b"JFIF") && has(&out, b"profile-bytes"), "how it is shown stays");
    assert!(has(&out, SCAN), "the scan is byte for byte what it was, restart markers and stuffed zeros and all");
    assert!(out.starts_with(&[0xFF, 0xD8]) && out.ends_with(&[0xFF, 0xD9]));
    assert!(out.len() < original.len());
    assert!(!has(&out, b"Exif"), "an upright picture has no Exif left at all");
    assert_eq!(clean(&out).unwrap(), Cleaned::Picture { bytes: out.clone(), removed: 0, kind: Kind::Jpeg }, "cleaning a clean picture changes nothing");
}

#[test]
fn a_photo_taken_sideways_keeps_the_one_number_that_says_so_and_nothing_else() {
    let out = picture(clean(&photo(6)).unwrap());
    assert!(!has(&out, b"GPS") && !has(&out, b"camera"));
    let at = out.windows(6).position(|w| w == b"Exif\0\0").expect("the orientation is kept");
    assert_eq!(exif_orientation(&out[at..]), Some(6));
    assert!(out.starts_with(&[0xFF, 0xD8, 0xFF, 0xE1]), "right after the start of the picture");
    assert_eq!(picture(clean(&out).unwrap()), out, "and cleaning it again changes nothing");
}

#[test]
fn big_endian_exif_is_read_too_and_junk_exif_is_just_dropped() {
    let mut payload = b"Exif\0\0MM\0\x2A\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0\x03\0\0\0\0\0\0".to_vec();
    assert_eq!(exif_orientation(&payload), Some(3));
    payload.truncate(12);
    assert_eq!(exif_orientation(&payload), None);
    assert_eq!(exif_orientation(b"Exif\0\0not a tiff header"), None);
    assert_eq!(exif_orientation(b"nothing"), None);
}

#[test]
fn a_jpeg_that_is_cut_short_or_not_a_jpeg_inside_is_refused_and_never_sent_as_it_was() {
    let whole = photo(1);
    assert_eq!(clean(&whole[..whole.len() - 40]), Err(PictureError::Damaged), "no end of picture");
    assert_eq!(clean(&whole[..20]), Err(PictureError::Damaged));
    assert_eq!(clean(&[0xFF, 0xD8, 0xFF, 0x00, 1, 2, 3]), Err(PictureError::Damaged));
}

fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut v = u32::try_from(data.len()).unwrap().to_be_bytes().to_vec();
    v.extend_from_slice(kind);
    v.extend_from_slice(data);
    v.extend_from_slice(&[0xC5, 0xC5, 0xC5, 0xC5]);
    v
}

fn png_file(extra: Vec<Vec<u8>>) -> Vec<u8> {
    let mut v = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    v.extend(chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
    v.extend(chunk(b"tEXt", b"Author\0Alice"));
    v.extend(chunk(b"eXIf", b"GPS-position"));
    v.extend(chunk(b"tIME", &[7, 0xE9, 12, 17, 9, 30, 0]));
    v.extend(chunk(b"gAMA", &[0, 1, 0x86, 0xA0]));
    for e in extra {
        v.extend(e);
    }
    v.extend(chunk(b"IDAT", &[1, 2, 3, 4, 5]));
    v.extend(chunk(b"IEND", &[]));
    v.extend_from_slice(b"TRAILING");
    v
}

#[test]
fn a_png_loses_its_text_time_and_exif_chunks_and_unknown_ones_but_keeps_how_it_is_shown() {
    let out = picture(clean(&png_file(vec![chunk(b"prVt", b"private to some editor"), chunk(b"iTXt", b"xmp: Alice")])).unwrap());
    for gone in [&b"Alice"[..], b"GPS", b"tEXt", b"eXIf", b"tIME", b"prVt", b"editor", b"TRAILING"] {
        assert!(!has(&out, gone), "{}", String::from_utf8_lossy(gone));
    }
    for kept in [&b"IHDR"[..], b"gAMA", b"IDAT", b"IEND"] {
        assert!(has(&out, kept), "{}", String::from_utf8_lossy(kept));
    }
    assert!(out.ends_with(&chunk(b"IEND", &[])));
    assert_eq!(picture(clean(&out).unwrap()), out);
    assert_eq!(clean(&png_file(vec![chunk(b"ZZZZ", b"unknown but critical")])), Err(PictureError::Damaged), "a critical chunk that is not understood is not guessed at");
    let whole = png_file(vec![]);
    assert_eq!(clean(&whole[..whole.len() - 20]), Err(PictureError::Damaged));
}

fn riff_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut v = kind.to_vec();
    v.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
    v.extend_from_slice(data);
    if data.len() % 2 == 1 {
        v.push(0);
    }
    v
}

#[test]
fn a_webp_loses_its_exif_and_xmp_chunks_and_the_flags_that_announced_them() {
    let mut chunks = Vec::new();
    chunks.extend(riff_chunk(b"VP8X", &[0x10 | 0x08 | 0x04, 0, 0, 0, 7, 0, 0, 7, 0, 0]));
    chunks.extend(riff_chunk(b"ALPH", &[1, 2, 3]));
    chunks.extend(riff_chunk(b"VP8 ", &[9, 9, 9, 9, 9]));
    chunks.extend(riff_chunk(b"EXIF", b"GPS Alice's house"));
    chunks.extend(riff_chunk(b"XMP ", b"<xmp>Alice</xmp>"));
    let mut file = b"RIFF".to_vec();
    file.extend_from_slice(&u32::try_from(chunks.len() + 4).unwrap().to_le_bytes());
    file.extend_from_slice(b"WEBP");
    file.extend_from_slice(&chunks);
    let out = picture(clean(&file).unwrap());
    assert!(!has(&out, b"Alice") && !has(&out, b"GPS") && !has(&out, b"EXIF") && !has(&out, b"XMP "));
    assert!(has(&out, b"VP8 ") && has(&out, b"ALPH"));
    assert_eq!(out.get(20), Some(&0x10), "only the alpha flag is left");
    assert_eq!(u32::from_le_bytes(out[4..8].try_into().unwrap()) as usize, out.len() - 8, "the size in the header is the size it is");
    assert_eq!(picture(clean(&out).unwrap()), out);
}

#[test]
fn a_gif_loses_its_comments_and_application_blocks_but_keeps_its_loop_and_frames() {
    let mut v = b"GIF89a".to_vec();
    v.extend_from_slice(&[1, 0, 1, 0, 0x00, 0, 0]); // 1x1, no colour table
    v.extend_from_slice(&[0x21, 0xFF, 11]);
    v.extend_from_slice(b"NETSCAPE2.0");
    v.extend_from_slice(&[3, 1, 0, 0, 0]);
    v.extend_from_slice(&[0x21, 0xFE, 9]);
    v.extend_from_slice(b"secret!!!");
    v.push(0);
    v.extend_from_slice(&[0x21, 0xFF, 11]);
    v.extend_from_slice(b"XMP DataXMP");
    v.extend_from_slice(&[4, b'A', b'l', b'i', b'c', 0]);
    v.extend_from_slice(&[0x21, 0xF9, 4, 0, 0, 0, 0, 0]);
    v.extend_from_slice(&[0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0]);
    v.extend_from_slice(&[2, 2, 0x44, 0x01, 0]);
    v.push(0x3B);
    v.extend_from_slice(b"TRAILING");
    let out = picture(clean(&v).unwrap());
    assert!(!has(&out, b"secret") && !has(&out, b"Alic") && !has(&out, b"XMP") && !has(&out, b"TRAILING"));
    assert!(has(&out, b"NETSCAPE2.0") && out.ends_with(&[2, 2, 0x44, 0x01, 0, 0x3B]));
    assert_eq!(picture(clean(&out).unwrap()), out);
    assert_eq!(clean(&v[..v.len() - 12]), Err(PictureError::Damaged));
}

#[test]
fn pictures_that_cannot_be_cleaned_are_refused_with_what_to_do_and_other_files_pass() {
    let mut heic = vec![0, 0, 0, 0x18];
    heic.extend_from_slice(b"ftypheic");
    assert_eq!(clean(&heic), Err(PictureError::Unsupported("HEIC")));
    let mut avif = vec![0, 0, 0, 0x18];
    avif.extend_from_slice(b"ftypavif");
    assert_eq!(clean(&avif), Err(PictureError::Unsupported("AVIF")));
    assert_eq!(clean(&[b'I', b'I', 42, 0, 8, 0, 0, 0]), Err(PictureError::Unsupported("TIFF and camera raw")));
    assert_eq!(clean(&[b'M', b'M', 0, 42, 0, 0, 0, 8]), Err(PictureError::Unsupported("TIFF and camera raw")));
    assert_eq!(clean(b"<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"), Err(PictureError::Unsupported("SVG")));
    assert!(PictureError::Unsupported("HEIC").to_string().contains("PNG or JPEG"));
    // A video from a phone is an mp4, whose brand is not a picture's: it is not touched here.
    let mut mp4 = vec![0, 0, 0, 0x18];
    mp4.extend_from_slice(b"ftypmp42");
    assert_eq!(clean(&mp4), Ok(Cleaned::NotAPicture));
    assert_eq!(clean(b"just some text"), Ok(Cleaned::NotAPicture));
    assert_eq!(clean(&[]), Ok(Cleaned::NotAPicture));
}

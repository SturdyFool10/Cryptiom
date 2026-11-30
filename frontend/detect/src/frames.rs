//! The pictures an image is made of, read from the file's own format, one after another.
//!
//! An animated image (GIF, APNG, animated WebP) can show something in a single frame that the rest of it does not, so every frame has to be looked at
//! before any of it is shown. The frames are read from the file itself, not from a playback: playing it would take as long as the animation and might
//! skip a frame that lasts a moment, while the file hands over each stored picture at once. The decoder gives every frame whole (a frame that only draws
//! what changed is laid on the one before it, as the format says), and a frame that is the same picture as one already seen is not looked at again.

use std::collections::HashSet;
use std::io::Cursor;

use image::codecs::gif::GifDecoder;
use image::codecs::png::PngDecoder;
use image::codecs::webp::WebPDecoder;
use image::{AnimationDecoder, ImageFormat, RgbImage};

use crate::DetectError;

/// How many frames an image has, and how many of them were different pictures.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Count {
    pub frames: usize,
    pub distinct: usize,
}

fn fingerprint(rgb: &RgbImage) -> u64 {
    // FNV-1a over the size and the pixels: only to tell pictures apart cheaply.
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in rgb.width().to_le_bytes().into_iter().chain(rgb.height().to_le_bytes()).chain(rgb.as_raw().iter().copied()) {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
    }
    hash
}

fn whole(frame: image::Frame) -> RgbImage {
    image::DynamicImage::ImageRgba8(frame.into_buffer()).to_rgb8()
}

/// Calls `visit` with every different picture of `picture` (a still image is one). Stops at the first error `visit` gives, or at a frame that cannot be read.
pub fn for_each(picture: &[u8], mut visit: impl FnMut(&RgbImage) -> Result<(), DetectError>) -> Result<Count, DetectError> {
    let bad = |e: image::ImageError| DetectError::Picture(e.to_string());
    let cursor = Cursor::new(picture);
    let frames = match image::guess_format(picture) {
        Ok(ImageFormat::Gif) => Some(GifDecoder::new(cursor).map_err(bad)?.into_frames()),
        Ok(ImageFormat::Png) => {
            let decoder = PngDecoder::new(cursor).map_err(bad)?;
            if decoder.is_apng().map_err(bad)? { Some(decoder.apng().map_err(bad)?.into_frames()) } else { None }
        }
        Ok(ImageFormat::WebP) => {
            let decoder = WebPDecoder::new(cursor).map_err(bad)?;
            if decoder.has_animation() { Some(decoder.into_frames()) } else { None }
        }
        _ => None,
    };
    let Some(frames) = frames else {
        visit(&crate::infer::decode(picture)?)?;
        return Ok(Count { frames: 1, distinct: 1 });
    };
    let (mut seen, mut count) = (HashSet::new(), Count::default());
    for frame in frames {
        let rgb = whole(frame.map_err(bad)?);
        count.frames += 1;
        if seen.insert(fingerprint(&rgb)) {
            count.distinct += 1;
            visit(&rgb)?;
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::codecs::gif::{GifEncoder, Repeat};
    use image::{Delay, Frame, Rgba, RgbaImage};

    fn gif(colors: &[[u8; 3]]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut encoder = GifEncoder::new(&mut out);
            encoder.set_repeat(Repeat::Infinite).unwrap();
            for c in colors {
                let frame = Frame::from_parts(RgbaImage::from_pixel(8, 8, Rgba([c[0], c[1], c[2], 255])), 0, 0, Delay::from_numer_denom_ms(200, 1));
                encoder.encode_frame(frame).unwrap();
            }
        }
        out
    }

    #[test]
    fn every_frame_of_an_animation_is_visited_and_a_repeat_is_not_looked_at_twice() {
        let bytes = gif(&[[255, 0, 0], [0, 255, 0], [255, 0, 0], [0, 0, 255]]);
        let mut seen = Vec::new();
        let count = for_each(&bytes, |rgb| {
            seen.push(rgb.get_pixel(0, 0).0);
            Ok(())
        })
        .unwrap();
        assert_eq!(count, Count { frames: 4, distinct: 3 });
        assert_eq!(seen.len(), 3);
        // The colors survive the palette of a GIF only roughly, but each frame is its own.
        assert!(seen[0][0] > 200 && seen[1][1] > 200 && seen[2][2] > 200, "{seen:?}");
    }

    #[test]
    fn a_still_picture_is_one_frame() {
        let mut png = Vec::new();
        RgbImage::from_pixel(5, 5, image::Rgb([9, 9, 9])).write_to(&mut Cursor::new(&mut png), ImageFormat::Png).unwrap();
        let mut n = 0;
        let count = for_each(&png, |_| {
            n += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!((count, n), (Count { frames: 1, distinct: 1 }, 1));
    }

    #[test]
    fn something_that_is_not_a_picture_is_refused_and_a_failing_visit_stops_it() {
        assert!(for_each(b"not a picture", |_| Ok(())).is_err());
        let bytes = gif(&[[255, 0, 0], [0, 255, 0]]);
        let mut calls = 0;
        let stopped = for_each(&bytes, |_| {
            calls += 1;
            Err(DetectError::Run("stop".into()))
        });
        assert!(stopped.is_err() && calls == 1);
    }
}

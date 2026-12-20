//! Changing between the shapes of a picture: what cameras give (packed YUV, NV12, JPEG), what encoders take (planar YUV) and what the window draws (RGBA).
//!
//! Colour is BT.601 with the usual studio range (luma 16 to 235), which is what every codec here assumes when a stream does not say otherwise.

use zeroize::Zeroizing;
use zune_core::bytestream::ZCursor;
use zune_core::colorspace::ColorSpace;
use zune_core::options::DecoderOptions;
use zune_jpeg::JpegDecoder;

use crate::frame::{Picture, YuvFrame};

fn clamp8(v: i32) -> u8 {
    u8::try_from(v.clamp(0, 255)).unwrap_or(0)
}

/// Luma of a pixel, in studio range.
fn luma(r: i32, g: i32, b: i32) -> u8 {
    clamp8(16 + ((66 * r + 129 * g + 25 * b + 128) >> 8))
}

fn chroma_u(r: i32, g: i32, b: i32) -> u8 {
    clamp8(128 + ((-38 * r - 74 * g + 112 * b + 128) >> 8))
}

fn chroma_v(r: i32, g: i32, b: i32) -> u8 {
    clamp8(128 + ((112 * r - 94 * g - 18 * b + 128) >> 8))
}

fn dims(width: u32, height: u32) -> Option<(usize, usize)> {
    (width >= 2 && height >= 2 && width % 2 == 0 && height % 2 == 0).then_some(())?;
    Some((usize::try_from(width).ok()?, usize::try_from(height).ok()?))
}

/// A picture of `width` by `height` pixels in three bytes (red, green, blue) each, as planar YUV.
pub fn rgb_to_yuv(width: u32, height: u32, rgb: &[u8]) -> Option<YuvFrame> {
    let (w, h) = dims(width, height)?;
    if rgb.len() != w.checked_mul(h)?.checked_mul(3)? {
        return None;
    }
    let mut y = vec![0u8; w * h];
    let mut u = vec![0u8; w / 2 * (h / 2)];
    let mut v = vec![0u8; w / 2 * (h / 2)];
    let mut rows = rgb.chunks_exact(w * 3);
    let mut y_rows = y.chunks_exact_mut(w);
    let mut u_rows = u.chunks_exact_mut(w / 2);
    let mut v_rows = v.chunks_exact_mut(w / 2);
    while let (Some(r0), Some(r1), Some(y0), Some(y1), Some(ur), Some(vr)) = (rows.next(), rows.next(), y_rows.next(), y_rows.next(), u_rows.next(), v_rows.next()) {
        let blocks = r0.chunks_exact(6).zip(r1.chunks_exact(6)).zip(y0.chunks_exact_mut(2)).zip(y1.chunks_exact_mut(2)).zip(ur.iter_mut()).zip(vr.iter_mut());
        for (((((a, b), ya), yb), uo), vo) in blocks {
            let (Ok([r00, g00, b00, r01, g01, b01]), Ok([r10, g10, b10, r11, g11, b11])) = (<[u8; 6]>::try_from(a), <[u8; 6]>::try_from(b)) else { continue };
            let px = [(r00, g00, b00), (r01, g01, b01), (r10, g10, b10), (r11, g11, b11)].map(|(r, g, b)| (i32::from(r), i32::from(g), i32::from(b)));
            let [p00, p01, p10, p11] = px;
            for (out, p) in ya.iter_mut().zip([p00, p01]).chain(yb.iter_mut().zip([p10, p11])) {
                *out = luma(p.0, p.1, p.2);
            }
            let (r, g, bl) = (px.iter().map(|p| p.0).sum::<i32>() / 4, px.iter().map(|p| p.1).sum::<i32>() / 4, px.iter().map(|p| p.2).sum::<i32>() / 4);
            *uo = chroma_u(r, g, bl);
            *vo = chroma_v(r, g, bl);
        }
    }
    YuvFrame::from_planes(width, height, y, u, v)
}

/// A planar picture as RGBA for the window.
pub fn yuv_to_picture(frame: &YuvFrame) -> Picture {
    let (w, h) = (usize::try_from(frame.width()).unwrap_or(0), usize::try_from(frame.height()).unwrap_or(0));
    let (y, u, v) = frame.planes();
    let mut rgba = Zeroizing::new(vec![255u8; w * h * 4]);
    let u_rows: Vec<&[u8]> = u.chunks_exact((w / 2).max(1)).collect();
    let v_rows: Vec<&[u8]> = v.chunks_exact((w / 2).max(1)).collect();
    for (row, (y_row, out_row)) in y.chunks_exact(w.max(1)).zip(rgba.chunks_exact_mut((w * 4).max(1))).enumerate() {
        let (Some(u_row), Some(v_row)) = (u_rows.get(row / 2), v_rows.get(row / 2)) else { continue };
        for (x, (yy, px)) in y_row.iter().zip(out_row.chunks_exact_mut(4)).enumerate() {
            let (Some(uu), Some(vv)) = (u_row.get(x / 2), v_row.get(x / 2)) else { continue };
            let (c, d, e) = (i32::from(*yy) - 16, i32::from(*uu) - 128, i32::from(*vv) - 128);
            let (r, g, b) = (298 * c + 409 * e + 128, 298 * c - 100 * d - 208 * e + 128, 298 * c + 516 * d + 128);
            for (o, val) in px.iter_mut().zip([clamp8(r >> 8), clamp8(g >> 8), clamp8(b >> 8)]) {
                *o = val;
            }
        }
    }
    Picture::new(frame.width(), frame.height(), std::mem::take(&mut *rgba))
}

/// A camera's packed YUYV (luma, blue difference, luma, red difference, for each two pixels) as planar.
pub fn yuyv_to_yuv(width: u32, height: u32, packed: &[u8]) -> Option<YuvFrame> {
    let (w, h) = dims(width, height)?;
    if packed.len() != w.checked_mul(h)?.checked_mul(2)? {
        return None;
    }
    let mut y = vec![0u8; w * h];
    let mut u = vec![0u8; w / 2 * (h / 2)];
    let mut v = vec![0u8; w / 2 * (h / 2)];
    let mut rows = packed.chunks_exact(w * 2);
    let mut y_rows = y.chunks_exact_mut(w);
    let mut u_rows = u.chunks_exact_mut(w / 2);
    let mut v_rows = v.chunks_exact_mut(w / 2);
    while let (Some(r0), Some(r1), Some(y0), Some(y1), Some(ur), Some(vr)) = (rows.next(), rows.next(), y_rows.next(), y_rows.next(), u_rows.next(), v_rows.next()) {
        let groups = r0.chunks_exact(4).zip(r1.chunks_exact(4)).zip(y0.chunks_exact_mut(2)).zip(y1.chunks_exact_mut(2)).zip(ur.iter_mut()).zip(vr.iter_mut());
        for (((((a, b), ya), yb), uo), vo) in groups {
            let (Ok([ya0, ua, ya1, va]), Ok([yb0, ub, yb1, vb])) = (<[u8; 4]>::try_from(a), <[u8; 4]>::try_from(b)) else { continue };
            for (out, val) in ya.iter_mut().zip([ya0, ya1]).chain(yb.iter_mut().zip([yb0, yb1])) {
                *out = val;
            }
            *uo = u8::try_from((u16::from(ua) + u16::from(ub)) / 2).unwrap_or(128);
            *vo = u8::try_from((u16::from(va) + u16::from(vb)) / 2).unwrap_or(128);
        }
    }
    YuvFrame::from_planes(width, height, y, u, v)
}

/// A camera's NV12 (a luma plane, then one plane of interleaved blue and red differences) as planar.
pub fn nv12_to_yuv(width: u32, height: u32, data: &[u8]) -> Option<YuvFrame> {
    let (w, h) = dims(width, height)?;
    let luma_len = w.checked_mul(h)?;
    if data.len() != luma_len.checked_add(luma_len / 2)? {
        return None;
    }
    let (y, uv) = data.split_at(luma_len);
    let (mut u, mut v) = (Vec::with_capacity(luma_len / 4), Vec::with_capacity(luma_len / 4));
    for pair in uv.chunks_exact(2) {
        if let [a, b] = pair {
            u.push(*a);
            v.push(*b);
        }
    }
    YuvFrame::from_planes(width, height, y.to_vec(), u, v)
}

/// A camera's JPEG frame as planar. A frame that does not decode is `None` (cameras do send the odd bad one).
pub fn jpeg_to_yuv(data: &[u8]) -> Option<YuvFrame> {
    let options = DecoderOptions::default().jpeg_set_out_colorspace(ColorSpace::RGB);
    let mut decoder = JpegDecoder::new_with_options(ZCursor::new(data), options);
    let pixels = Zeroizing::new(decoder.decode().ok()?);
    let info = decoder.info()?;
    // An odd side loses its last row or column.
    let (w, h) = (u32::from(info.width) & !1, u32::from(info.height) & !1);
    if usize::from(info.width) == usize::try_from(w).ok()? && usize::from(info.height) == usize::try_from(h).ok()? {
        return rgb_to_yuv(w, h, &pixels);
    }
    let (full_w, keep_w, keep_h) = (usize::from(info.width), usize::try_from(w).ok()?, usize::try_from(h).ok()?);
    let mut cropped = Zeroizing::new(Vec::with_capacity(keep_w * keep_h * 3));
    for row in pixels.chunks_exact(full_w * 3).take(keep_h) {
        cropped.extend_from_slice(row.get(..keep_w * 3)?);
    }
    rgb_to_yuv(w, h, &cropped)
}

/// One plane, made `to_w` by `to_h` by interpolating between the nearest pixels.
fn scale_plane(src: &[u8], from_w: usize, from_h: usize, to_w: usize, to_h: usize) -> Vec<u8> {
    let (sx, sy) = (from_w as f32 / to_w as f32, from_h as f32 / to_h as f32);
    // Rows `from..to` of the result.
    let rows = |from: usize, to: usize| -> Vec<u8> {
        let at = |x: usize, y: usize| -> f32 { src.get(y.min(from_h.saturating_sub(1)) * from_w + x.min(from_w.saturating_sub(1))).map_or(0.0, |p| f32::from(*p)) };
        let mut out = Vec::with_capacity((to - from) * to_w);
        for dy in from..to {
            let fy = ((dy as f32 + 0.5) * sy - 0.5).max(0.0);
            let (y0, ty) = (fy as usize, fy.fract());
            for dx in 0..to_w {
                let fx = ((dx as f32 + 0.5) * sx - 0.5).max(0.0);
                let (x0, tx) = (fx as usize, fx.fract());
                let top = at(x0, y0) * (1.0 - tx) + at(x0 + 1, y0) * tx;
                let bottom = at(x0, y0 + 1) * (1.0 - tx) + at(x0 + 1, y0 + 1) * tx;
                out.push((top * (1.0 - ty) + bottom * ty).round().clamp(0.0, 255.0) as u8);
            }
        }
        out
    };
    // A big picture is cut into bands of rows, each made on a thread of its own: this runs for every frame of a camera.
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).min(4).min(to_h.max(1));
    if to_w * to_h < 100_000 || threads < 2 {
        return rows(0, to_h);
    }
    let band = to_h.div_ceil(threads);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads).map(|k| scope.spawn(move || rows((k * band).min(to_h), ((k + 1) * band).min(to_h)))).collect();
        handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
    })
}

/// A picture made `width` by `height` (both even), or the same picture if it already is.
pub fn scale(frame: &YuvFrame, width: u32, height: u32) -> Option<YuvFrame> {
    let (tw, th) = dims(width, height)?;
    let (fw, fh) = (usize::try_from(frame.width()).ok()?, usize::try_from(frame.height()).ok()?);
    let (y, u, v) = frame.planes();
    YuvFrame::from_planes(width, height, scale_plane(y, fw, fh, tw, th), scale_plane(u, fw / 2, fh / 2, tw / 2, th / 2), scale_plane(v, fw / 2, fh / 2, tw / 2, th / 2))
}

/// The size a camera's picture is sent at: as tall as `target_height` (never taller than the camera made it), as wide as keeps its shape, both even.
pub fn fit(camera_width: u32, camera_height: u32, target_height: u32) -> (u32, u32) {
    if camera_height == 0 || camera_width == 0 {
        return (0, 0);
    }
    let h = target_height.min(camera_height) & !1;
    let w = u64::from(camera_width) * u64::from(h) / u64::from(camera_height);
    ((u32::try_from(w).unwrap_or(0)) & !1, h)
}

//! QR codes drawn with rounded modules.
//!
//! Adjacent dark modules are merged into one shape and only its outer corners are rounded (a rounded rectangle per
//! module whose corner has no dark neighbour), with the inner corners filled in as smooth concave arcs, so a code looks
//! like soft blobs instead of a grid of squares. The drawing follows the one in the Vertex Launcher's sign-in QR code.
//! It is rendered at four times the size and averaged down for clean edges, and returned as PNG bytes, which the UI
//! shows like any other image.
//!
//! Rounding does not make a code harder to scan: the three finder squares and the module grid stay where they are, and
//! the colors keep a high contrast. Use [`Palette::default`] unless a theme needs something else.

use thiserror::Error;
use tiny_skia::{FillRule, Paint, Path, PathBuilder, Pixmap, Transform};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum QrError {
    #[error("this text is too long to fit in a QR code ({0} bytes)")]
    TooLong(usize),
    #[error("could not draw the QR code: {0}")]
    Draw(&'static str),
    #[error("could not encode the QR code image: {0}")]
    Encode(String),
}

/// Colors as straight RGBA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    pub dark: [u8; 4],
    pub light: [u8; 4],
}

impl Default for Palette {
    /// Near-black on white: the highest contrast, which is what scanners want.
    fn default() -> Self {
        Self { dark: [26, 26, 46, 255], light: [255, 255, 255, 255] }
    }
}

/// Pixels per module in the finished image, and the width of the empty border in modules.
const MODULE_PX: u32 = 10;
const QUIET_MODULES: usize = 2;
/// The drawing is made this many times larger and then averaged down.
const SUPERSAMPLE: u32 = 4;
/// How round the corners are, as a fraction of a module.
const ROUNDNESS: f32 = 0.40;
/// Cubic Bezier constant for a quarter circle.
const K: f32 = 0.5523;

/// The QR matrix for `text`: its width and whether each module is dark (row by row).
pub fn matrix(text: &str) -> Result<(usize, Vec<bool>), QrError> {
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(|_| QrError::TooLong(text.len()))?;
    let width = code.width();
    Ok((width, code.to_colors().into_iter().map(|c| c == qrcode::Color::Dark).collect()))
}

/// The side of the finished image for a code `modules` wide.
pub fn image_size(modules: usize) -> u32 {
    u32::try_from(modules + QUIET_MODULES * 2).unwrap_or(u32::MAX).saturating_mul(MODULE_PX)
}

/// A PNG of the QR code for `text`.
pub fn render_png(text: &str, palette: Palette) -> Result<Vec<u8>, QrError> {
    let (width, dark) = matrix(text)?;
    let is_dark = |row: i64, col: i64| -> bool {
        let (Ok(r), Ok(c)) = (usize::try_from(row), usize::try_from(col)) else { return false };
        r < width && c < width && dark.get(r * width + c).copied().unwrap_or(false)
    };

    let side = image_size(width);
    let big = side.saturating_mul(SUPERSAMPLE);
    let module = (MODULE_PX * SUPERSAMPLE) as f32;
    let radius = module * ROUNDNESS;
    let mut pixmap = Pixmap::new(big, big).ok_or(QrError::Draw("the image is too large"))?;
    let [lr, lg, lb, la] = palette.light;
    pixmap.fill(tiny_skia::Color::from_rgba8(lr, lg, lb, la));
    let mut paint = Paint::default();
    let [dr, dg, db, da] = palette.dark;
    paint.set_color_rgba8(dr, dg, db, da);
    paint.anti_alias = true;

    let mut fill = |path: Option<Path>| {
        if let Some(p) = path {
            pixmap.fill_path(&p, &paint, FillRule::Winding, Transform::identity(), None);
        }
    };
    for row in 0..width as i64 {
        for col in 0..width as i64 {
            if !is_dark(row, col) {
                continue;
            }
            let x = (col as usize + QUIET_MODULES) as f32 * module;
            let y = (row as usize + QUIET_MODULES) as f32 * module;
            let (top, bottom, left, right) = (is_dark(row - 1, col), is_dark(row + 1, col), is_dark(row, col - 1), is_dark(row, col + 1));
            // A corner is rounded only when neither neighbour along it is dark: a true outer corner of the merged shape.
            let corner = |a: bool, b: bool| if a || b { 0.0 } else { radius };
            fill(rounded_rect(x, y, module, [corner(top, left), corner(top, right), corner(bottom, left), corner(bottom, right)]));
            // Inner corners: two dark neighbours whose shared diagonal is light get a concave arc filled in.
            if top && left && !is_dark(row - 1, col - 1) {
                fill(inner_corner(x, y, radius, 0));
            }
            if top && right && !is_dark(row - 1, col + 1) {
                fill(inner_corner(x + module, y, radius, 1));
            }
            if bottom && left && !is_dark(row + 1, col - 1) {
                fill(inner_corner(x, y + module, radius, 2));
            }
            if bottom && right && !is_dark(row + 1, col + 1) {
                fill(inner_corner(x + module, y + module, radius, 3));
            }
        }
    }

    let rgba = downsample(pixmap.data(), big, SUPERSAMPLE);
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, side, side);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|e| QrError::Encode(e.to_string()))?;
    writer.write_image_data(&rgba).map_err(|e| QrError::Encode(e.to_string()))?;
    writer.finish().map_err(|e| QrError::Encode(e.to_string()))?;
    Ok(out)
}

/// Averages each `factor` x `factor` block of premultiplied RGBA pixels into one (box filter), giving smooth edges.
/// The result is straight (un-premultiplied) RGBA, as PNG wants.
fn downsample(data: &[u8], big: u32, factor: u32) -> Vec<u8> {
    let side = (big / factor) as usize;
    let (big, factor) = (big as usize, factor as usize);
    let mut out = Vec::with_capacity(side * side * 4);
    for y in 0..side {
        for x in 0..side {
            let mut sum = [0u32; 4];
            for dy in 0..factor {
                for dx in 0..factor {
                    let at = ((y * factor + dy) * big + x * factor + dx) * 4;
                    for (channel, total) in sum.iter_mut().enumerate() {
                        *total += u32::from(data.get(at + channel).copied().unwrap_or(0));
                    }
                }
            }
            let n = (factor * factor) as u32;
            let alpha = sum[3] / n;
            let straight = |c: u32| -> u8 {
                let premultiplied = c / n;
                if alpha == 0 { 0 } else { u8::try_from((premultiplied * 255 + alpha / 2) / alpha).unwrap_or(255) }
            };
            out.extend_from_slice(&[straight(sum[0]), straight(sum[1]), straight(sum[2]), u8::try_from(alpha).unwrap_or(255)]);
        }
    }
    out
}

/// A square of side `s` at `(x, y)` with a radius per corner: `[north-west, north-east, south-west, south-east]`.
fn rounded_rect(x: f32, y: f32, s: f32, [nw, ne, sw, se]: [f32; 4]) -> Option<Path> {
    let mut pb = PathBuilder::new();
    pb.move_to(x + nw, y);
    pb.line_to(x + s - ne, y);
    if ne > 0.0 {
        pb.cubic_to(x + s - ne * (1.0 - K), y, x + s, y + ne * (1.0 - K), x + s, y + ne);
    }
    pb.line_to(x + s, y + s - se);
    if se > 0.0 {
        pb.cubic_to(x + s, y + s - se * (1.0 - K), x + s - se * (1.0 - K), y + s, x + s - se, y + s);
    }
    pb.line_to(x + sw, y + s);
    if sw > 0.0 {
        pb.cubic_to(x + sw * (1.0 - K), y + s, x, y + s - sw * (1.0 - K), x, y + s - sw);
    }
    pb.line_to(x, y + nw);
    if nw > 0.0 {
        pb.cubic_to(x, y + nw * (1.0 - K), x + nw * (1.0 - K), y, x + nw, y);
    }
    pb.close();
    pb.finish()
}

/// The filled-in corner between two dark modules meeting at `(cx, cy)`, so the notch between them is a smooth arc.
/// `quadrant`: 0 north-west, 1 north-east, 2 south-west, 3 south-east.
fn inner_corner(cx: f32, cy: f32, r: f32, quadrant: u8) -> Option<Path> {
    let mut pb = PathBuilder::new();
    pb.move_to(cx, cy);
    match quadrant {
        0 => {
            pb.line_to(cx, cy - r);
            pb.cubic_to(cx, cy - r + K * r, cx - r + K * r, cy, cx - r, cy);
        }
        1 => {
            pb.line_to(cx, cy - r);
            pb.cubic_to(cx, cy - r + K * r, cx + r - K * r, cy, cx + r, cy);
        }
        2 => {
            pb.line_to(cx, cy + r);
            pb.cubic_to(cx, cy + r - K * r, cx - r + K * r, cy, cx - r, cy);
        }
        _ => {
            pb.line_to(cx, cy + r);
            pb.cubic_to(cx, cy + r - K * r, cx + r - K * r, cy, cx + r, cy);
        }
    }
    pb.close();
    pb.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(png_bytes: &[u8]) -> (u32, Vec<u8>) {
        let decoder = png::Decoder::new(png_bytes);
        let mut reader = decoder.read_info().unwrap();
        let mut buf = vec![0; reader.output_buffer_size()];
        let info = reader.next_frame(&mut buf).unwrap();
        assert_eq!((info.color_type, info.bit_depth), (png::ColorType::Rgba, png::BitDepth::Eight));
        (info.width, buf)
    }

    #[test]
    fn the_image_is_a_square_png_of_the_expected_size() {
        let png_bytes = render_png("FIDO:/12345678901234567890", Palette::default()).unwrap();
        assert_eq!(&png_bytes[..8], b"\x89PNG\r\n\x1a\n");
        let (modules, _) = matrix("FIDO:/12345678901234567890").unwrap();
        let (width, pixels) = decode(&png_bytes);
        assert_eq!(width, image_size(modules));
        assert_eq!(pixels.len(), (width * width * 4) as usize);
    }

    #[test]
    fn dark_modules_are_dark_and_the_quiet_zone_is_light() {
        let text = "cryptiom://passkey/test";
        let (modules, dark) = matrix(text).unwrap();
        let (width, pixels) = decode(&render_png(text, Palette::default()).unwrap());
        let at = |x: u32, y: u32| -> [u8; 4] {
            let i = ((y * width + x) * 4) as usize;
            [pixels[i], pixels[i + 1], pixels[i + 2], pixels[i + 3]]
        };
        assert_eq!(at(1, 1), [255, 255, 255, 255], "the quiet zone is light");
        // The centre of every module has the color of its module.
        for row in 0..modules {
            for col in 0..modules {
                let (x, y) = ((col + QUIET_MODULES) as u32 * MODULE_PX + MODULE_PX / 2, (row + QUIET_MODULES) as u32 * MODULE_PX + MODULE_PX / 2);
                let want = if dark[row * modules + col] { [26, 26, 46, 255] } else { [255, 255, 255, 255] };
                assert_eq!(at(x, y), want, "module {row},{col}");
            }
        }
    }

    #[test]
    fn the_outer_corner_of_the_code_is_rounded_but_the_middle_of_an_edge_is_not() {
        // The top-left finder square starts at module (0, 0): its outermost corner pixel is cut away by the rounding,
        // while a pixel just inside the same module's edge is solid.
        let (_, dark) = matrix("hello").unwrap();
        assert!(dark[0], "the finder pattern starts in the corner");
        let (width, pixels) = decode(&render_png("hello", Palette::default()).unwrap());
        let at = |x: u32, y: u32| pixels[((y * width + x) * 4) as usize];
        let (x0, y0) = (QUIET_MODULES as u32 * MODULE_PX, QUIET_MODULES as u32 * MODULE_PX);
        assert!(at(x0, y0) > 200, "the very corner is background (rounded away)");
        assert!(at(x0 + MODULE_PX / 2, y0 + MODULE_PX / 2) < 60, "the module's centre is dark");
    }

    #[test]
    fn colors_come_from_the_palette_and_too_much_text_is_refused() {
        let blue = Palette { dark: [0, 0, 200, 255], light: [250, 250, 200, 255] };
        let (width, pixels) = decode(&render_png("hi", blue).unwrap());
        assert_eq!(&pixels[..4], &[250, 250, 200, 255], "the border takes the light color");
        assert!(pixels.chunks(4).any(|p| p == [0, 0, 200, 255]), "dark modules take the dark color");
        let _ = width;
        assert_eq!(render_png(&"x".repeat(10_000), Palette::default()), Err(QrError::TooLong(10_000)));
    }
}

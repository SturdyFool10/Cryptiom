//! The two shapes a picture takes: planar YUV (what encoders take) and RGBA (what the window draws).
//!
//! Both hold their bytes in a wiping buffer: when a frame is dropped, its bytes are overwritten first, so a face does not outlive the moment it was needed in memory
//! that is later handed to something else.

use zeroize::Zeroizing;

/// A picture as 4:2:0 planes: a full-size luma plane and two chroma planes of half the width and height. Width and height are even.
pub struct YuvFrame {
    width: u32,
    height: u32,
    y: Zeroizing<Vec<u8>>,
    u: Zeroizing<Vec<u8>>,
    v: Zeroizing<Vec<u8>>,
}

impl YuvFrame {
    /// A frame of mid-grey. `None` if a side is odd, zero or beyond what a camera makes.
    pub fn blank(width: u32, height: u32) -> Option<Self> {
        Self::valid_size(width, height)?;
        let (w, h) = (usize::try_from(width).ok()?, usize::try_from(height).ok()?);
        Some(Self { width, height, y: Zeroizing::new(vec![128; w * h]), u: Zeroizing::new(vec![128; w / 2 * (h / 2)]), v: Zeroizing::new(vec![128; w / 2 * (h / 2)]) })
    }

    /// Takes planes made elsewhere. `None` unless each is the size its plane has to be.
    pub fn from_planes(width: u32, height: u32, y: Vec<u8>, u: Vec<u8>, v: Vec<u8>) -> Option<Self> {
        Self::valid_size(width, height)?;
        let (w, h) = (usize::try_from(width).ok()?, usize::try_from(height).ok()?);
        (y.len() == w * h && u.len() == w / 2 * (h / 2) && v.len() == w / 2 * (h / 2)).then(|| Self { width, height, y: Zeroizing::new(y), u: Zeroizing::new(u), v: Zeroizing::new(v) })
    }

    fn valid_size(width: u32, height: u32) -> Option<()> {
        (width >= 2 && height >= 2 && width % 2 == 0 && height % 2 == 0 && width <= 8192 && height <= 8192).then_some(())
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    /// The planes, luma then the two chroma ones; each row is as wide as the plane (no padding between rows).
    pub fn planes(&self) -> (&[u8], &[u8], &[u8]) {
        (&self.y, &self.u, &self.v)
    }

    pub fn planes_mut(&mut self) -> (&mut [u8], &mut [u8], &mut [u8]) {
        (&mut self.y, &mut self.u, &mut self.v)
    }

    /// Sets every pixel to one colour (in YUV).
    pub fn fill(&mut self, y: u8, u: u8, v: u8) {
        self.y.fill(y);
        self.u.fill(u);
        self.v.fill(v);
    }
}

impl std::fmt::Debug for YuvFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "YuvFrame({}x{})", self.width, self.height)
    }
}

/// A picture as the window draws it: four bytes (red, green, blue, opaque) a pixel, row after row.
pub struct Picture {
    pub width: u32,
    pub height: u32,
    pub rgba: Zeroizing<Vec<u8>>,
}

impl Picture {
    pub fn new(width: u32, height: u32, rgba: Vec<u8>) -> Self {
        Self { width, height, rgba: Zeroizing::new(rgba) }
    }

    /// The same picture flipped left to right, as a mirror shows it.
    pub fn mirrored(&self) -> Self {
        let row = usize::try_from(self.width).unwrap_or(0) * 4;
        let mut out = Zeroizing::new(Vec::with_capacity(self.rgba.len()));
        if row > 0 {
            for line in self.rgba.chunks_exact(row) {
                for px in line.chunks_exact(4).rev() {
                    out.extend_from_slice(px);
                }
            }
        }
        Self { width: self.width, height: self.height, rgba: out }
    }
}

impl std::fmt::Debug for Picture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Picture({}x{})", self.width, self.height)
    }
}

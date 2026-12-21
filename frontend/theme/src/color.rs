//! A colour and how it is written in a theme file.

use super::*;

pub type Rgba = [f32; 4];

/// An 8-bit sRGB color with alpha. Written in files as `#rrggbb` (or `#rrggbbaa` when not opaque).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    pub const BLACK: Self = Self::rgb(0x000000);
    pub const WHITE: Self = Self::rgb(0xffffff);

    /// Opaque, from `0xRRGGBB`.
    pub const fn rgb(rgb: u32) -> Self {
        Self { r: ((rgb >> 16) & 0xff) as u8, g: ((rgb >> 8) & 0xff) as u8, b: (rgb & 0xff) as u8, a: 255 }
    }

    pub fn to_rgba(self) -> Rgba {
        [f32::from(self.r) / 255.0, f32::from(self.g) / 255.0, f32::from(self.b) / 255.0, f32::from(self.a) / 255.0]
    }

    pub fn from_rgba(c: Rgba) -> Self {
        let byte = |v: f32| (v.clamp(0.0, 1.0) * 255.0).round() as u8;
        Self { r: byte(c[0]), g: byte(c[1]), b: byte(c[2]), a: byte(c[3]) }
    }

    /// `amount` of the way from `self` to `other` (0 is `self`, 1 is `other`).
    pub fn mix(self, other: Self, amount: f32) -> Self {
        let (a, b) = (self.to_rgba(), other.to_rgba());
        let step = |from: f32, to: f32| from + (to - from) * amount;
        Self::from_rgba([step(a[0], b[0]), step(a[1], b[1]), step(a[2], b[2]), step(a[3], b[3])])
    }

    pub fn to_hex(self) -> String {
        if self.a == 255 { format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b) } else { format!("#{:02x}{:02x}{:02x}{:02x}", self.r, self.g, self.b, self.a) }
    }

    pub fn from_hex(text: &str) -> Option<Self> {
        let digits = text.strip_prefix('#')?;
        if !digits.is_ascii() || !(digits.len() == 6 || digits.len() == 8) {
            return None;
        }
        let byte = |at: usize| digits.get(at..at + 2).and_then(|d| u8::from_str_radix(d, 16).ok());
        Some(Self { r: byte(0)?, g: byte(2)?, b: byte(4)?, a: if digits.len() == 8 { byte(6)? } else { 255 } })
    }
}

impl Serialize for Color {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Color {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::from_hex(&text).ok_or_else(|| de::Error::custom(format!("\"{text}\" is not a color like #1e1f22")))
    }
}

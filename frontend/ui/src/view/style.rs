//! Colours, gradients, cursors and the small text helpers the drawing shares.

use super::*;

/// The cursor over anything that can be clicked.
pub(super) const HAND: sturdy::ui::Cursor = sturdy::ui::Cursor::Pointer;

pub(super) static WANTED_CURSOR: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// The cursor the interface wants right now, as the engine's cursor number (0 and 1 mean the ordinary arrow). The window
/// owner applies it after every frame; see `cursor_icon`.
pub fn wanted_cursor() -> u8 {
    WANTED_CURSOR.load(std::sync::atomic::Ordering::Relaxed)
}

pub(super) fn c(v: Rgba) -> Vec4 {
    Vec4::from_array(v)
}

/// An account's name in a list, with what is notable about it.
pub(super) fn account_label(a: &AccountEntry) -> String {
    if a.news {
        format!("{}  (new activity)", a.label)
    } else if !a.signed_in {
        format!("{}  (locked)", a.label)
    } else {
        a.label.clone()
    }
}

pub(super) fn text(theme: &Theme, size: u16, muted: bool) -> TextStyle {
    TextStyle { color: c(if muted { theme.text_muted } else { theme.text }), font_size: size, ..TextStyle::default() }
}

/// This computer's offset from UTC at a moment (Unix microseconds), in seconds, daylight saving included.
pub(super) fn system_offset(at_micros: i64) -> i32 {
    use chrono::{Offset, TimeZone};
    chrono::Local.timestamp_micros(at_micros).single().map_or(0, |t| t.offset().fix().local_minus_utc())
}

/// The engine effect that draws a theme's gradient: the engine's gradient maker, with the colors spaced evenly and mixed in sRGB as a CSS
/// gradient is. The angle is CSS's (0 is upward); the engine's is 0 left to right, growing clockwise.
pub(super) fn gradient_effect(g: &cryptiom_client_model::theme::Gradient, opacity_percent: u8) -> Result<sturdy::ui_effects::UiEffect, String> {
    use sturdy::ui_effects::{ColorSpace, EffectOptions, HueMethod, Interpolation};
    // A window that is see-through shows what is behind it through the gradient too: its colors are as opaque as the interface is.
    let alpha = f32::from(opacity_percent.min(100)) / 100.0;
    let colors: Vec<Vec4> = g.colors.iter().map(|k| c(k.to_rgba()) * Vec4::new(1.0, 1.0, 1.0, alpha)).collect();
    sturdy::ui_gradient::Gradient::linear((g.angle as f32 - 90.0).to_radians())
        .interpolation(Interpolation { space: ColorSpace::Srgb, hue: HueMethod::Shorter })
        .evenly(&colors)
        .dither(dither_amount(&colors))
        .build(EffectOptions::default())
}

/// How much noise (in the engine's units of 1/255 of linear light) hides the banding of a gradient on an 8-bit display. The engine mixes the
/// gradient in half floats, so the steps come from the display's 8 bits; one 8-bit step is much smaller in linear light when the colors are
/// dark than when they are pale, so the noise is sized to one step at the gradient's average brightness. A display that takes half floats
/// (HDR) has no such steps, and the same noise is far below what it can show.
pub(super) fn dither_amount(colors: &[Vec4]) -> f32 {
    let brightness = colors.iter().map(|k| 0.2126 * k.x + 0.7152 * k.y + 0.0722 * k.z).sum::<f32>() / colors.len().max(1) as f32;
    // The size of one 8-bit sRGB step in linear light, times 255.
    (2.4 / 1.055 * ((brightness + 0.055) / 1.055).powf(1.4) * 1.5).clamp(0.1, 4.0)
}

/// Draws a gradient made by [`gradient_effect`] on an element that fills the parent at `z` (the engine sizes a floating element to its parent only when it grows; a percentage leaves it empty), taking no clicks. Call it inside the element to fill
/// (the window, or a preview strip).
pub(super) fn gradient_fill(ui: &mut Ui<'_>, id: &str, effect: &sturdy::ui_effects::UiEffect, z: i16) {
    let mut at = Floating::new(FloatTarget::Parent);
    at.element_attach_point = AttachPoint::LeftTop;
    at.parent_attach_point = AttachPoint::LeftTop;
    at.z_index = z;
    at.capture_pointer = false;
    let _fill = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Grow).background(Vec4::ONE).effect(Some(effect.clone())).floating(Some(at)));
}

/// The computer's clock now, in Unix microseconds.
pub(super) fn now_micros() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
}

/// The background of a message row: the hover color, or the accent fading out for a message that was just jumped to.
/// The yellow of a message that pings you (and of warnings).
pub(super) const PING_YELLOW: Rgba = [0.98, 0.80, 0.18, 1.0];

pub(super) fn flash_color(t: &Theme, flash: &Option<(String, std::time::Instant)>, id: &str, hot: bool) -> Rgba {
    if let Some((flashed, at)) = flash
        && flashed == id
    {
        let seconds = at.elapsed().as_secs_f32();
        if seconds < 1.8 {
            let strength = 0.40 * (1.0 - seconds / 1.8);
            return [t.accent[0], t.accent[1], t.accent[2], strength];
        }
    }
    if hot { t.hover } else { Rgba::default() }
}

pub(super) fn initials(name: &str) -> String {
    let w: Vec<&str> = name.split_whitespace().collect();
    match w.as_slice() {
        [] => "?".into(),
        [one] => one.chars().take(2).collect::<String>().to_uppercase(),
        [a, .., z] => format!("{}{}", a.chars().next().unwrap_or('?'), z.chars().next().unwrap_or('?')).to_uppercase(),
    }
}

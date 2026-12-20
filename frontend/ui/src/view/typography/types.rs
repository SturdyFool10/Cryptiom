//! The little types the text settings and the font dialog pass around.

use super::*;


/// The font being chosen.
pub(in crate::view) struct FontPicker {
    pub(in crate::view) target: FontTarget,
}


/// What a font is being chosen for: a kind of text, or the font emoji or Chinese, Japanese and Korean text falls back to.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::view) enum FontTarget {
    Slot(FontSlot),
    Emoji,
    Cjk,
    /// An extra fallback font: the place in the list (one past the end adds a new one).
    Extra(usize),
}


/// Which setting a color is being chosen for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::view) enum ColorTarget {
    /// Your profile color.
    Profile,
    Text(ColorSlot),
    /// One of the colors of the theme being made.
    Theme(ThemeColor),
    /// The role being edited: its one color (0), or color `n` of its gradient.
    Role(usize),
}


/// Which color of the theme being made: one of the colors its panels are worked out from, or one color of its palette.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::view) enum ThemeColor {
    Seed(usize),
    Slot(cryptiom_client_model::theme::PaletteSlot),
}


/// What stands in front of a setting's label.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::view) enum OptionKind {
    Checkbox,
    Radio,
}

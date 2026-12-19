//! Message text as Markdown, and the settings for how every kind of text looks: the fonts, sizes, colors and which parts of Markdown are
//! used (see [`TextSettings`]), a live preview, the dialog for choosing a font, and the question before a link is opened.
//!
//! Only messages that have been decoded and are being shown are formatted: one that cannot be read keeps its notice, and the message
//! being edited is shown exactly as typed. The drawing engine fetches nothing, and neither do we: an image in a message stays its
//! description until clicked (which asks before opening it), so reading a message never tells a stranger's server that you did.

use sturdy::markdown::{
    AlertColors, CodeColors, LineStyle, LinkUnderline, MarkdownEvent, MarkdownFeatures, MarkdownImage, MarkdownResources, MarkdownStyle, MathMode, NumberFormat, SoftBreak,
};

use cryptiom_client_model::spoiler;

use super::*;
use crate::text_settings::{self, ColorSlot, FEATURES, FontSlot, MathChoice, NumberStyle, TextSettings, UnderlineMode, UnderlineStyle, steppers, toggles};
use text_settings::{HEADING_SCALE_RANGE, SIZE_RANGE};


use cryptiom_constants::frontend::ui::view::typography::{BULLET_SETS, COLOR_GROUPS};

mod helpers;
mod links;
mod markdown;
mod settings_page;
mod types;

#[allow(unused_imports)]
pub(in crate::view) use self::helpers::*;
#[allow(unused_imports)]
pub(in crate::view) use self::links::*;
#[allow(unused_imports)]
pub(in crate::view) use self::markdown::*;
#[allow(unused_imports)]
pub(in crate::view) use self::settings_page::*;
#[allow(unused_imports)]
pub(in crate::view) use self::types::*;

#[cfg(test)]
mod tests;

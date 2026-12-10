//! Fonts: one for each kind of text, plus emoji and every script it lacks.
//!
//! The interface font and the default of every other kind is Maple Mono (SIL Open Font License, kept in `assets/fonts` with its bold,
//! italic and bold italic faces). It has Latin and symbols only, so each stack adds a color emoji font (Noto Color Emoji, also kept in
//! the program) and fallbacks for other scripts, found among the fonts installed on the computer, so Chinese, Japanese, Korean, Arabic,
//! Hebrew, Hindi, Thai and the rest draw instead of showing empty boxes. A family that is not installed is simply left out; its
//! characters then fall back to whatever comes next.
//!
//! Any installed family can be chosen for each kind of text (see [`TextSettings`]); the choice is applied live by registering the stacks
//! again.

use std::sync::OnceLock;

use sturdy::ui::{FontSource, FontStack, FontVariation, Ui, system_font_families};

use crate::text_settings::{FontSlot, TextSettings};

const REGULAR: &[u8] = include_bytes!("../assets/fonts/MapleMono-NF-Regular.ttf");
const BOLD: &[u8] = include_bytes!("../assets/fonts/MapleMono-NF-Bold.ttf");
const ITALIC: &[u8] = include_bytes!("../assets/fonts/MapleMono-NF-Italic.ttf");
const BOLD_ITALIC: &[u8] = include_bytes!("../assets/fonts/MapleMono-NF-BoldItalic.ttf");

/// Noto Color Emoji (SIL Open Font License, kept in `assets/fonts`): kept in the program so every emoji of the Unicode data the picker
/// offers draws the same on every computer, instead of depending on how recent the installed emoji font is.
const BUNDLED_EMOJI: &[u8] = include_bytes!("../assets/fonts/NotoColorEmoji.ttf");

use cryptiom_constants::frontend::ui::fonts::EMOJI;

/// The family name of the emoji font that comes with the program.
const BUNDLED_EMOJI_FAMILY: &str = "Noto Color Emoji";

/// Other scripts, in the order they are tried. Each is used if installed.
const SCRIPTS: &[&str] = &[
    "Noto Sans CJK JP", "Noto Sans CJK SC", "Noto Sans CJK KR", "Noto Sans CJK TC", "Noto Sans Mono CJK JP", "Microsoft YaHei", "Yu Gothic", "PingFang SC", "Malgun Gothic",
    "Noto Sans Arabic", "Noto Naskh Arabic", "Segoe UI",
    "Noto Sans Hebrew",
    "Noto Sans Devanagari", "Noto Sans Bengali", "Noto Sans Tamil", "Noto Sans Telugu", "Noto Sans Gujarati", "Noto Sans Gurmukhi", "Noto Sans Kannada", "Noto Sans Malayalam",
    "Noto Sans Thai", "Noto Sans Lao", "Noto Sans Khmer", "Noto Sans Myanmar", "Noto Sans Georgian", "Noto Sans Armenian", "Noto Sans Ethiopic", "Noto Sans Sinhala",
    "Noto Sans", "DejaVu Sans", "Noto Sans Symbols", "Noto Sans Symbols 2", "Noto Sans Math",
];

/// The font families installed on this computer, sorted and without repeats. Looked up once.
pub fn families() -> &'static [String] {
    static FAMILIES: OnceLock<Vec<String>> = OnceLock::new();
    FAMILIES.get_or_init(|| {
        let mut all = system_font_families();
        all.sort_by_key(|f| f.to_lowercase());
        all.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        all
    })
}

/// The face that comes with the program for a kind of text.
fn built_in(slot: FontSlot) -> &'static [u8] {
    match slot {
        FontSlot::Bold => BOLD,
        FontSlot::Italic => ITALIC,
        FontSlot::BoldItalic => BOLD_ITALIC,
        FontSlot::Interface | FontSlot::Body | FontSlot::Code | FontSlot::Heading | FontSlot::Quote | FontSlot::Table | FontSlot::TableHeader | FontSlot::Link | FontSlot::ListMarker => REGULAR,
    }
}

/// The OpenType feature list in the engine's comma-separated form: the person's list, or the built-in one when theirs is empty, or nothing (the font's own
/// defaults) when features are off.
fn open_type_features(settings: &TextSettings) -> String {
    if !settings.open_type {
        return String::new();
    }
    let list = |text: &str| text.split(|c: char| c == ',' || c.is_whitespace()).map(str::trim).filter(|f| !f.is_empty()).collect::<Vec<_>>().join(",");
    let own = list(&settings.open_type_features);
    if own.is_empty() { list(DEFAULT_FEATURES) } else { own }
}

use cryptiom_constants::frontend::ui::fonts::DEFAULT_FEATURES;

/// The stack for one kind of text: the chosen family (or the built-in face), then emoji, then the scripts it lacks. Also returns the
/// families used, for the log. `family` is used only if it is installed.
fn stack(slot: FontSlot, settings: &TextSettings, bundled_emoji: bool) -> (FontStack, Vec<String>) {
    let family = settings.font(slot).family.as_str();
    let installed = families();
    let has = |name: &str| installed.iter().any(|f| f.eq_ignore_ascii_case(name));
    let primary = match installed.iter().find(|f| f.eq_ignore_ascii_case(family)).filter(|_| !family.is_empty()) {
        Some(found) => FontSource::System { family: found.clone(), bold: slot.bold(), italic: slot.italic() },
        None => FontSource::Static(built_in(slot)),
    };
    // An emoji font chosen in the settings (and installed) is used instead of the built-in one.
    let chosen_emoji = installed.iter().find(|f| f.eq_ignore_ascii_case(&settings.emoji_family)).filter(|_| !settings.emoji_family.is_empty());
    let emoji = match chosen_emoji {
        // The one that comes with the program is used from its own bytes, not looked up among the installed fonts: the same file on every computer.
        Some(found) if found.eq_ignore_ascii_case(BUNDLED_EMOJI_FAMILY) && bundled_emoji => Some(FontSource::Static(BUNDLED_EMOJI)),
        Some(found) => Some(FontSource::system(found.as_str())),
        None if bundled_emoji => Some(FontSource::Static(BUNDLED_EMOJI)),
        None => EMOJI.iter().find(|f| has(f)).map(|f| FontSource::system(*f)),
    };
    // A CJK font chosen in the settings (and installed) is tried before the others.
    let chosen_cjk = installed.iter().find(|f| f.eq_ignore_ascii_case(&settings.cjk_family)).filter(|_| !settings.cjk_family.is_empty());
    // The extra fonts come next, in the order they were added, then the scripts the computer has.
    let extras = settings.extra_families.iter().filter_map(|want| installed.iter().find(|f| f.eq_ignore_ascii_case(want)));
    let fallbacks: Vec<FontSource> = chosen_cjk.into_iter().chain(extras).map(|f| FontSource::system(f.as_str())).chain(SCRIPTS.iter().filter(|f| has(f)).map(|f| FontSource::system(*f))).collect();
    let used = std::iter::once(&primary).chain(emoji.iter()).chain(fallbacks.iter()).filter_map(|s| if let FontSource::System { family, .. } = s { Some(family.clone()) } else { None }).collect();
    let weight = settings.font(slot).weight;
    let variations = if weight == 0 { vec![] } else { vec![FontVariation::weight(f32::from(weight))] };
    (FontStack { primary, emoji, fallbacks, variations, features: open_type_features(settings) }, used)
}

/// Registers the font of every kind of text as the settings say. Called at start and whenever a font changes. A choice that cannot be
/// used falls back to the built-in face for that kind of text, and the emoji font falls back to an installed one.
pub fn apply(ui: &mut Ui<'_>, settings: &TextSettings) {
    for slot in FontSlot::ALL {
        let family = settings.font(slot).family.as_str();
        // A kind of text with no font of its own uses the one of the element it sits in: nothing to register.
        if slot.inherits() && family.is_empty() {
            continue;
        }
        let (bundled, used) = stack(slot, settings, true);
        let result = ui.register_font_stack(slot.font_id(), &bundled).or_else(|e| {
            // The emoji font that comes with the program could not be used: try one installed on this computer.
            tracing::warn!(error = %e, slot = slot.label(), "could not use the bundled emoji font; trying an installed one");
            ui.register_font_stack(slot.font_id(), &stack(slot, settings, false).0)
        });
        match result {
            Ok(()) => tracing::debug!(slot = slot.label(), fonts = ?used, emoji = %settings.emoji_family, "font ready"),
            Err(e) => {
                tracing::warn!(error = %e, slot = slot.label(), family, "could not use that font; using the built-in one");
                let mut plain = settings.clone();
                plain.font_mut(slot).family.clear();
                if let Err(e) = ui.register_font_stack(slot.font_id(), &stack(slot, &plain, true).0) {
                    tracing::warn!(error = %e, slot = slot.label(), "could not set up this font at all; its text shows only what the built-in font has");
                }
            }
        }
    }
    tracing::info!(interface = %settings.interface.family, body = %settings.body.family, code = %settings.code.family, "interface fonts ready");
}

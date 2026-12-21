//! The colours Markdown text is drawn in.

use super::*;

/// The colors Markdown draws with, worked out from a theme so that every one of them can be read on the backgrounds text sits on.
/// The Markdown renderer's own defaults are made for dark panels (pale code colors, a white tint behind code), which fade away on a light theme.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MarkdownColors {
    /// Body text, headings, list items, table cells and math.
    pub text: Rgba,
    pub muted: Rgba,
    pub link: Rgba,
    pub link_visited: Rgba,
    pub link_hover: Rgba,
    /// The fill behind inline code and code blocks: one of the theme's own panel colors.
    pub code_background: Rgba,
    /// The outline of a code block.
    pub code_border: Rgba,
    /// Laid over every other row of a table.
    pub table_zebra: Rgba,
    /// The bar beside a quote, the lines of rules and the borders of tables: marks, not text.
    pub quote_bar: Rgba,
    pub rule: Rgba,
    pub table_border: Rgba,
    /// The fill of a table's header row, and the color of its text.
    pub table_header: Rgba,
    pub table_header_text: Rgba,
    /// The ticked box of a task item.
    pub task_box: Rgba,
    /// The Copy button of a code block: resting, under the pointer, and pressed.
    pub button_idle: Rgba,
    pub button_hover: Rgba,
    pub button_pressed: Rgba,
    /// The highlight behind selected text, see-through.
    pub selection: Rgba,
    /// The thumb of a code block's sideways scrollbar: resting, under the pointer, and being dragged.
    pub scroll_thumb: Rgba,
    pub scroll_thumb_hover: Rgba,
    pub scroll_thumb_drag: Rgba,
    pub keyword: Rgba,
    pub string: Rgba,
    pub comment: Rgba,
    pub number: Rgba,
    pub ty: Rgba,
    pub function: Rgba,
    pub punctuation: Rgba,
    pub note: Rgba,
    pub tip: Rgba,
    pub important: Rgba,
    pub warning: Rgba,
    pub caution: Rgba,
}

impl Theme {
    /// The Markdown colors for this theme: a different hue for each kind of code token and each alert, kept apart from each other by
    /// their hues, and moved toward the theme's text color just far enough to reach [`MARKDOWN_CONTRAST`] on the panels, the code
    /// background included.
    pub fn markdown_colors(&self) -> MarkdownColors {
        let p = &self.palette;
        let dark = contrast(p.bg_light.to_rgba(), [1.0; 4]) > contrast(p.bg_light.to_rgba(), [0.0, 0.0, 0.0, 1.0]);
        // The code background is one of the theme's own panel colors, whichever sets it apart from the page most; a theme whose panels are all
        // alike (high contrast) gets a tint of white or black over the page instead.
        let tint = if dark { Color::WHITE } else { Color::BLACK };
        let code_bg = [p.bg_dark, p.raised, p.bg]
            .into_iter()
            .max_by(|a, b| contrast(a.to_rgba(), p.bg_light.to_rgba()).total_cmp(&contrast(b.to_rgba(), p.bg_light.to_rgba())))
            .filter(|c| contrast(c.to_rgba(), p.bg_light.to_rgba()) >= 1.08)
            .unwrap_or_else(|| p.bg_light.mix(tint, 0.10));
        // The table header's fill is the highlight color, moved toward the page just far enough for the text to be readable on it.
        let header_fill = (0..=10).map(|i| p.highlight.mix(p.bg_light, i as f32 / 10.0)).find(|c| contrast(p.text.to_rgba(), c.to_rgba()) >= MARKDOWN_CONTRAST).unwrap_or(p.highlight);
        let zebra = p.hover;
        let zebra_over_page = p.bg_light.mix(zebra, 0.5);
        let panels = [p.bg_light, p.bg, p.raised, code_bg, header_fill, zebra_over_page];
        // Pale hues for dark panels, deep ones for light panels.
        let hue = |dark_rgb: u32, light_rgb: u32| {
            let base = Color::rgb(if dark { dark_rgb } else { light_rgb });
            push_toward(base, p.text, &panels, MARKDOWN_CONTRAST).to_rgba()
        };
        let readable = |color: Color| push_toward(color, p.text, &panels, MARKDOWN_CONTRAST);
        let link = readable(p.primary);
        let accent_color = push_toward(p.primary, p.text, &[p.bg_light, p.raised], 3.0);
        let accent_mark = accent_color.to_rgba();
        // The most the accent can tint a fill and still leave the text readable on it.
        let tinted = |base: Color, amount: f32| {
            (0..=10).map(|i| base.mix(p.primary, amount * (1.0 - i as f32 / 10.0))).find(|c| contrast(p.text.to_rgba(), c.to_rgba()) >= MARKDOWN_CONTRAST).unwrap_or(base)
        };
        let border = p.border.to_rgba();
        let rgb = |c: Color, a: f32| {
            let v = c.to_rgba();
            [v[0], v[1], v[2], a]
        };
        MarkdownColors {
            text: readable(p.text).to_rgba(),
            muted: readable(p.text_muted).to_rgba(),
            link: link.to_rgba(),
            link_visited: readable(link.mix(p.text_muted, 0.5)).to_rgba(),
            link_hover: link.mix(p.text, 0.35).to_rgba(),
            code_background: code_bg.to_rgba(),
            code_border: border,
            table_zebra: rgb(zebra, 0.5),
            quote_bar: accent_mark,
            rule: p.border_muted.to_rgba(),
            table_border: border,
            table_header: header_fill.to_rgba(),
            table_header_text: push_toward(p.text, most_visible_on(header_fill, &[Color::WHITE, Color::BLACK]), &panels, MARKDOWN_CONTRAST).to_rgba(),
            task_box: accent_mark,
            button_idle: tinted(code_bg, 0.22).to_rgba(),
            button_hover: tinted(code_bg, 0.36).to_rgba(),
            button_pressed: tinted(code_bg, 0.12).to_rgba(),
            selection: rgb(accent_color, 0.35),
            scroll_thumb: rgb(p.border, 0.6),
            scroll_thumb_hover: rgb(p.border, 0.8),
            scroll_thumb_drag: rgb(p.border, 1.0),
            keyword: hue(0xc785eb, 0x8c33bf),
            string: hue(0x9ed173, 0x2e8026),
            comment: hue(0x8d98a6, 0x66737f),
            number: hue(0xf2a65a, 0xbf590d),
            ty: hue(0x59c7d9, 0x0d8094),
            function: hue(0x73a6ff, 0x264dd9),
            punctuation: hue(0xb3b8c2, 0x596070),
            note: hue(0x599af9, 0x1a59d9),
            tip: hue(0x4dc773, 0x1a8033),
            important: hue(0xa880f5, 0x8040cc),
            warning: hue(0xe6b333, 0xa66b00),
            caution: hue(0xf25959, 0xcc2626),
        }
    }
}

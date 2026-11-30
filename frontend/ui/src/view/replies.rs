//! The line above a reply that says what it answers.
//!
//! `@nickname: what they said` when the reply pinged them, `nickname: what they said` when it did not. The nickname is in the person's own
//! color. What they said is one line of inline Markdown only (links, bold, italic, strikethrough, code), never anything that would put
//! content on a line of its own, and never a picture (see `cryptiom_client_model::reply`).

use cryptiom_client_model::reply;
use sturdy::markdown::inline_text;
use sturdy::widgets::{RichSpan, ScrollAreaState, ScrollbarStyle, ScrollbarVisibility, TextEditState, TextInputStyle};

use super::*;

/// The height of the line.
const LINE: f32 = 18.0;
/// More reply lines than this are kept for, before the cache starts over.
const KEEP: usize = 2000;

/// The text and spans of a reply line: the lead (`@name: ` or `name: `, in `color`) and the inline-formatted words after it.
pub(super) fn reply_text(name: &str, pinged: bool, color: Vec4, words: &sturdy::markdown::InlineText) -> (String, Vec<RichSpan>) {
    let lead = format!("{}{name}: ", if pinged { "@" } else { "" });
    let lead_len = lead.chars().count();
    let mut spans = vec![RichSpan { start: 0, len: lead_len, color: Some(color), ..RichSpan::default() }];
    spans.extend(words.spans.iter().map(|s| RichSpan { start: s.start + lead_len, ..*s }));
    (format!("{lead}{}", words.text), spans)
}

impl ClientView {
    /// Draws the reply line of message `m` (if it is a reply) and says whether it was clicked, which is to jump to the message it answers.
    pub(super) fn reply_line(&mut self, ui: &mut Ui<'_>, t: &Theme, i: usize, m: &MessageSnap) -> bool {
        let Some((name, quoted)) = &m.reply else { return false };
        let style = self.markdown_style(t);
        let words = inline_text(&reply::snippet(quoted), &style);
        let color = if m.reply_author.is_empty() { t.text_muted } else { self.person_color(&m.reply_author) };
        let (full, spans) = reply_text(name, m.reply_pinged, c(color), &words);
        let total = full.chars().count();
        let spans = super::composer::cover(spans, total);

        if self.reply_lines.len() > KEEP {
            self.reply_lines.clear();
        }
        let id = format!("msg.{i}.reply");
        let over = ui.hovered(&id);
        let clicked;
        {
            let _row = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fixed(LINE)).padding(Padding::symmetric(4, 1)).background(c(if over { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(4.0)).clip(Clip::horizontal()).cursor(HAND));
            let (state, scroll) = self.reply_lines.entry(format!("reply.{}", if m.id.is_empty() { i.to_string() } else { m.id.clone() })).or_insert_with(|| (TextEditState::new(), ScrollAreaState::new()));
            if state.text() != full {
                state.set_text(&full);
            }
            let look = TextInputStyle {
                idle: Vec4::ZERO,
                hovered: Vec4::ZERO,
                focused: Vec4::ZERO,
                disabled: Vec4::ZERO,
                border_idle: Vec4::ZERO,
                border_focused: Vec4::ZERO,
                text_color: c(if over { t.text } else { t.text_muted }),
                caret_color: Vec4::ZERO,
                corner_radius: 0.0,
                font_id: style.regular_font,
                font_size: 12,
                line_height: 16,
                wrap_lines: false,
                read_only: true,
                ..TextInputStyle::default()
            };
            let desc = ElementDesc::new().id(format!("{id}.text")).width(Sizing::Grow).height(Sizing::Fixed(16.0));
            let result = ui.rich_text_wrapping(&desc, &look, &ScrollbarStyle { visibility: ScrollbarVisibility::AlwaysHidden, ..ScrollbarStyle::default() }, state, scroll, &spans);
            clicked = result.clicked_char.is_some();
        }
        clicked || ui.clicked(&id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &str, spans: Vec<RichSpan>) -> sturdy::markdown::InlineText {
        sturdy::markdown::InlineText { text: text.to_owned(), spans, links: Vec::new() }
    }

    #[test]
    fn a_ping_reply_says_at_and_the_name_in_the_persons_color() {
        let color = Vec4::new(1.0, 0.0, 0.0, 1.0);
        let bold = RichSpan { start: 0, len: 4, font_id: Some(1), ..RichSpan::default() };
        let (text, spans) = reply_text("Ann", true, color, &words("bold now", vec![bold]));
        assert_eq!(text, "@Ann: bold now");
        assert_eq!((spans[0].start, spans[0].len, spans[0].color), (0, 6, Some(color)), "the lead is `@Ann: `");
        assert_eq!((spans[1].start, spans[1].len, spans[1].font_id), (6, 4, Some(1)), "the formatting after it moves along with the text");
    }

    #[test]
    fn a_reply_that_did_not_ping_has_no_at() {
        let (text, spans) = reply_text("Ann", false, Vec4::ONE, &words("hello", vec![]));
        assert_eq!(text, "Ann: hello");
        assert_eq!((spans[0].start, spans[0].len), (0, 5));
    }
}

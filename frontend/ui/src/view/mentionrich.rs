//! A message with mentions in it, drawn so that each mention has its own color: the person's color (their highest colored role, as on the
//! member list), a role's color for a role, the link color for `@everyone` and `@online`.
//!
//! The Markdown view has one color for all the links of a message, so a message whose text is only ordinary words (no headings, lists, quotes,
//! code blocks, tables, pictures or spoilers) is drawn here instead: its inline Markdown becomes styled text, and the mentions are colored on
//! top. Anything else falls back to the Markdown view.

use client_model::app::GuildSnap;
use client_model::members::{self, MARK_CLOSE, MARK_OPEN, Target};

use super::mention_plates::{MentionAt, PlateBlock, locate_plates};
use sturdy::markdown::{InlineText, MarkdownStyle, inline_text};
use sturdy::widgets::{RichSpan, ScrollAreaState, ScrollbarStyle, ScrollbarVisibility, TextEditState, TextInputStyle};

use super::*;

use constants::frontend::ui::view::mentionrich::KEEP;

/// Whether `text` is nothing but ordinary lines of words: no construct that needs more than a styled line.
pub(super) fn plain_enough(text: &str) -> bool {
    if text.contains("||") || text.contains("$$") || text.contains('\t') {
        return false;
    }
    text.split('\n').all(|line| {
        let l = line.trim_start();
        let numbered = l.split_once(['.', ')']).is_some_and(|(n, rest)| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) && rest.starts_with(' '));
        !(line.starts_with("    ") || l.starts_with(['#', '>', '|']) || l.starts_with("```") || l.starts_with("~~~") || l.starts_with("![") || l.starts_with("[^") || l.starts_with("- ") || l.starts_with("* ") || l.starts_with("+ ") || l.starts_with("---") || l.starts_with("***") || l.starts_with("___") || numbered)
    })
}

/// Takes the marks [`members::marked_mentions`] put round each mention out of `inline`, moving every span and link with the characters, and says
/// where each mention ended up as `(start, len)` in characters, in order.
pub(super) fn strip_marks(inline: InlineText) -> (InlineText, Vec<(usize, usize)>) {
    let chars: Vec<char> = inline.text.chars().collect();
    // Where each old character index lands once the marks are gone.
    let mut moved = Vec::with_capacity(chars.len() + 1);
    let (mut kept, mut runs, mut open) = (0usize, Vec::new(), None::<usize>);
    for ch in &chars {
        moved.push(kept);
        match *ch {
            MARK_OPEN => open = Some(kept),
            MARK_CLOSE => {
                if let Some(from) = open.take() {
                    runs.push((from, kept - from));
                }
            }
            _ => kept += 1,
        }
    }
    moved.push(kept);
    let at = |i: usize| moved.get(i).copied().unwrap_or(kept);
    let text: String = chars.iter().filter(|c| **c != MARK_OPEN && **c != MARK_CLOSE).collect();
    let spans = inline
        .spans
        .iter()
        .filter_map(|s| {
            let (from, to) = (at(s.start), at(s.start + s.len));
            (to > from).then_some(RichSpan { start: from, len: to - from, ..*s })
        })
        .collect();
    let links = inline
        .links
        .iter()
        .filter_map(|l| {
            let (from, to) = (at(l.start), at(l.start + l.len));
            (to > from).then(|| sturdy::markdown::InlineLink { start: from, len: to - from, ..l.clone() })
        })
        .collect();
    (InlineText { text, spans, links }, runs)
}

impl ClientView {
    /// Draws `text` (a message, or a run of it) with its mentions colored, if it is the kind that can be drawn here. False when it is not,
    /// and nothing was drawn.
    pub(super) fn mention_message(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, key: &str, text: &str) -> bool {
        self.mention_message_for(ui, t, g, key, text, None)
    }

    /// Like [`mention_message`](Self::mention_message), but with `only` the mentions it accepts are drawn as mentions (colored, underlined, as a name plate when they have a look)
    /// and the rest are left as plain text: for a message shown because of the mentions that name you, where only those are to stand out.
    pub(super) fn mention_message_for(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, key: &str, text: &str, only: Option<&dyn Fn(&Target) -> bool>) -> bool {
        let style = self.markdown_style(t);
        let Some((inline, mentions)) = self.mention_text(g, text, &style) else { return false };
        let element = format!("{key}.rich");
        let wanted: Vec<bool> = mentions.iter().map(|m| only.is_none_or(|f| f(&m.target))).collect();
        let plan = self.plan_mentions(ui, g, key, &element, &inline.text, style.link, &mentions, &wanted);
        let total = inline.text.chars().count();
        let mut spans = super::composer::color_ranges(super::composer::cover(inline.spans.clone(), total), &plan.colored);
        if only.is_some() {
            underline_wanted(&mut spans, &mentions, &wanted, &plan.plated);
        }
        let read_only = rich_text_style(&style);
        let clicked = self.draw_rich_block(ui, key, &element, &inline.text, &read_only, &spans);
        let label = |k: usize| mentions.get(k).map(|m| inline.text.chars().skip(m.from).take(m.to - m.from).collect::<String>()).unwrap_or_default();
        let block = PlateBlock { key, element: &element, mentions: &mentions, label: &label, style: &read_only, spans: &spans, pad: Vec2::ZERO, most_rows: None };
        if !self.show_known_plates(ui, &plan, &block) {
            let found = self.text.rich_msgs.get(key).and_then(|(state, _)| locate_plates(ui, &plan, &block, state));
            if let Some(places) = found {
                self.keep_places(ui, key, places);
            }
        }
        if let Some(at) = clicked {
            self.click_in_mention_text(ui, at, &inline, &mentions);
        }
        true
    }

    /// The text of a message as one styled line of words, and where each mention in it is: `None` when it is not the kind that is drawn here (it has no mentions, or has more than
    /// ordinary lines of words, or the Markdown ate a mark of a mention).
    fn mention_text(&self, g: &GuildSnap, text: &str, style: &MarkdownStyle) -> Option<(InlineText, Vec<MentionAt>)> {
        let tokens = members::find_tokens(text);
        if tokens.is_empty() || !self.settings.markdown || !plain_enough(text) {
            return None;
        }
        let (inline, runs) = strip_marks(inline_text(&members::marked_mentions(text, &super::mentions::label_of(g)), style));
        if runs.len() != tokens.len() {
            // The Markdown ate a mark (a name with markup in it): not worth a wrong color, so the Markdown view draws it.
            return None;
        }
        let mentions = runs.iter().zip(tokens).map(|((from, len), tok)| MentionAt { from: *from, to: from + len, target: tok.target }).collect();
        Some((inline, mentions))
    }

    /// Draws a block of read-only rich text under `element` (its state kept under `key`) and says which character was clicked, if one was.
    fn draw_rich_block(&mut self, ui: &mut Ui<'_>, key: &str, element: &str, text: &str, style: &TextInputStyle, spans: &[RichSpan]) -> Option<usize> {
        if self.text.rich_msgs.len() > KEEP {
            self.text.rich_msgs.clear();
        }
        let (state, scroll) = self.text.rich_msgs.entry(key.to_owned()).or_insert_with(|| (TextEditState::new(), ScrollAreaState::new()));
        if state.text() != text {
            state.set_text(text);
        }
        let desc = ElementDesc::new().id(element.to_owned()).width(Sizing::Grow).height(Sizing::Fit);
        ui.rich_text_wrapping(&desc, style, &ScrollbarStyle { visibility: ScrollbarVisibility::AlwaysHidden, ..ScrollbarStyle::default() }, state, scroll, spans).clicked_char
    }

    /// What a click on character `at` of a message does: a mention opens that person's profile, beside the click; a link is opened (after asking).
    fn click_in_mention_text(&mut self, ui: &Ui<'_>, at: usize, inline: &InlineText, mentions: &[MentionAt]) {
        if let Some(mention) = mentions.iter().find(|m| at >= m.from && at < m.to) {
            if let Target::Account(a) = &mention.target {
                self.open_person(a, ui.pointer_position());
            }
        } else if let Some(link) = inline.link_at(at)
            && !link.url.starts_with('#')
        {
            self.text.link_pending = Some(link.url.clone());
        }
    }
}

/// The style of the block a message's text is drawn in: the Markdown view's own font, size and color, with nothing around it, read-only.
fn rich_text_style(style: &MarkdownStyle) -> TextInputStyle {
    TextInputStyle {
        idle: Vec4::ZERO,
        hovered: Vec4::ZERO,
        focused: Vec4::ZERO,
        disabled: Vec4::ZERO,
        border_idle: Vec4::ZERO,
        border_focused: Vec4::ZERO,
        text_color: style.text,
        caret_color: Vec4::ZERO,
        corner_radius: 0.0,
        font_id: style.regular_font,
        font_size: style.font_size,
        wrap_lines: true,
        letter_spacing: style.letter_spacing,
        line_height: style.line_height,
        read_only: true,
        ..TextInputStyle::default()
    }
}

/// Underlines the mentions that are to stand out (not a plate: its place is transparent text).
fn underline_wanted(spans: &mut [RichSpan], mentions: &[MentionAt], wanted: &[bool], plated: &[bool]) {
    for span in spans {
        if mentions.iter().enumerate().any(|(k, m)| wanted[k] && !plated[k] && span.start >= m.from && span.start + span.len <= m.to) {
            span.underline = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_ordinary_lines_of_words_are_drawn_here() {
        assert!(plain_enough("hello <@x> **bold** and `code` and a [link](https://example.com)\nsecond line"));
        for not in ["# heading", "> quote", "- item", "1. item", "```\ncode\n```", "| a | b |", "![pic](x)", "a ||spoiler||", "    indented", "$$x$$"] {
            assert!(!plain_enough(not), "{not}");
        }
        assert!(plain_enough("version 1.2 of it"), "a number in the middle is not a list");
    }

    #[test]
    fn the_marks_come_out_and_every_span_and_link_moves_with_its_text() {
        let text = format!("hi {MARK_OPEN}@Eve{MARK_CLOSE} and {MARK_OPEN}@Bo{MARK_CLOSE}!");
        let spans = vec![RichSpan { start: 0, len: 3, ..RichSpan::default() }, RichSpan { start: 3, len: 6, underline: true, ..RichSpan::default() }, RichSpan { start: 9, len: 11, ..RichSpan::default() }];
        let (out, runs) = strip_marks(InlineText { text, spans, links: vec![] });
        assert_eq!(out.text, "hi @Eve and @Bo!");
        assert_eq!(runs, vec![(3, 4), (12, 3)]);
        assert_eq!(out.spans.iter().map(|s| (s.start, s.len)).collect::<Vec<_>>(), vec![(0, 3), (3, 4), (7, 9)], "the spans still cover the text once");
        assert_eq!(out.spans.iter().map(|s| s.len).sum::<usize>(), out.text.chars().count());
    }
}

//! A message with mentions in it, drawn so that each mention has its own color: the person's color (their highest colored role, as on the
//! member list), a role's color for a role, the link color for `@everyone` and `@online`.
//!
//! The Markdown view has one color for all the links of a message, so a message whose text is only ordinary words (no headings, lists, quotes,
//! code blocks, tables, pictures or spoilers) is drawn here instead: its inline Markdown becomes styled text, and the mentions are colored on
//! top. Anything else falls back to the Markdown view.

use cryptiom_client_model::app::GuildSnap;
use cryptiom_client_model::members::{self, MARK_CLOSE, MARK_OPEN, Target};
use sturdy::markdown::{InlineText, inline_text};
use sturdy::widgets::{RichSpan, ScrollAreaState, ScrollbarStyle, ScrollbarVisibility, TextEditState, TextInputStyle};

use super::*;

/// More drawn messages than this are kept for, before the cache starts over.
const KEEP: usize = 3000;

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
    /// The color a mention is drawn in.
    pub(super) fn mention_color(&self, link: Vec4, g: &GuildSnap, target: &Target) -> Vec4 {
        match target {
            Target::Account(a) => super::profile::rgb_vec(self.person_color(members::current_account(&g.moved, a))),
            Target::Role(id) => g.roles.iter().find(|r| r.id == *id && r.color != 0).map_or(link, |r| super::profile::rgb_vec(super::profile::rgb(r.color))),
            Target::Everyone | Target::Online => link,
        }
    }

    /// Draws `text` (a message, or a run of it) with its mentions colored, if it is the kind that can be drawn here. False when it is not,
    /// and nothing was drawn.
    pub(super) fn mention_message(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, key: &str, text: &str) -> bool {
        let tokens = members::find_tokens(text);
        if tokens.is_empty() || !self.settings.markdown || !plain_enough(text) {
            return false;
        }
        let style = self.markdown_style(t);
        let label_of = super::mentions::label_of(g);
        let (inline, runs) = strip_marks(inline_text(&members::marked_mentions(text, &label_of), &style));
        if runs.len() != tokens.len() {
            // The Markdown ate a mark (a name with markup in it): not worth a wrong color, so the Markdown view draws it.
            return false;
        }
        let total = inline.text.chars().count();
        let colored: Vec<(usize, usize, Vec4)> = runs.iter().zip(&tokens).map(|((from, len), tok)| (*from, from + len, self.mention_color(style.link, g, &tok.target))).collect();
        let spans = super::composer::color_ranges(super::composer::cover(inline.spans.clone(), total), &colored);

        if self.rich_msgs.len() > KEEP {
            self.rich_msgs.clear();
        }
        let id = format!("{key}.rich");
        let (state, scroll) = self.rich_msgs.entry(key.to_owned()).or_insert_with(|| (TextEditState::new(), ScrollAreaState::new()));
        if state.text() != inline.text {
            state.set_text(&inline.text);
        }
        let look = TextInputStyle {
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
        };
        let desc = ElementDesc::new().id(id).width(Sizing::Grow).height(Sizing::Fit);
        let result = ui.rich_text_wrapping(&desc, &look, &ScrollbarStyle { visibility: ScrollbarVisibility::AlwaysHidden, ..ScrollbarStyle::default() }, state, scroll, &spans);
        if let Some(at) = result.clicked_char {
            if let Some(i) = runs.iter().position(|(from, len)| at >= *from && at < from + len) {
                // A mention opens that person's profile, beside the click.
                if let Some(Target::Account(a)) = tokens.get(i).map(|tok| tok.target.clone()) {
                    let pointer = ui.pointer_position();
                    self.open_person(&a, pointer);
                }
            } else if let Some(link) = inline.link_at(at)
                && !link.url.starts_with('#')
            {
                self.link_pending = Some(link.url.clone());
            }
        }
        true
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

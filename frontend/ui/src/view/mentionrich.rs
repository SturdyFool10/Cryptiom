//! A message with mentions in it, drawn so that each mention has its own color: the person's color (their highest colored role, as on the
//! member list), a role's color for a role, the link color for `@everyone` and `@online`.
//!
//! The Markdown view has one color for all the links of a message, so a message whose text is only ordinary words (no headings, lists, quotes,
//! code blocks, tables, pictures or spoilers) is drawn here instead: its inline Markdown becomes styled text, and the mentions are colored on
//! top. Anything else falls back to the Markdown view.

use cryptiom_client_model::app::GuildSnap;
use cryptiom_client_model::theme::Rgba;
use cryptiom_client_model::members::{self, MARK_CLOSE, MARK_OPEN, Target};
use sturdy::markdown::{InlineText, inline_text};
use sturdy::widgets::{RichSpan, ScrollAreaState, ScrollbarStyle, ScrollbarVisibility, TextEditState, TextInputStyle};

use super::*;

use cryptiom_constants::frontend::ui::view::mentionrich::KEEP;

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

/// Where each mention that is drawn as a name plate (see [`ClientView::mention_message`]) is in its message's text: how far from the top left of the text block, and how tall a
/// row is. Found by asking the engine which character is under points of the block, once for each width the text has had (and each text), not every frame.
pub(super) struct PlateSpots {
    /// The text and the width of the block these were found for.
    sig: (u64, u32),
    /// For each mention, the place of its first character; `None` for one that does not sit on one row (then it is colored a letter at a time).
    spots: Vec<Option<Vec2>>,
    row_h: f32,
}

/// A hash of the text, for noticing that it changed.
fn text_sig(text: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    text.hash(&mut h);
    h.finish()
}

/// Finds where the characters at `starts` (and the last character of each, `ends`) begin in the block `id` of `bounds` (position and size): the row each is on from the
/// character at the start of every row, then how far along the row from where the characters under the points of it change. `None` for one whose first and last characters are
/// on different rows or that cannot be found.
#[allow(clippy::too_many_arguments)] // the block as it was drawn, and the characters to find
fn find_spots(ui: &Ui<'_>, id: &str, look: &TextInputStyle, state: &TextEditState, spans: &[RichSpan], bounds: (Vec2, Vec2), starts: &[usize], ends: &[usize]) -> (Vec<Option<Vec2>>, f32) {
    let (pos, size) = bounds;
    let rows = ui.rich_text_row_counts(state).iter().sum::<u32>().max(1) as usize;
    let row_h = size.y / rows as f32;
    let at = |x: f32, y: f32| ui.rich_text_char_at(id, look, state, spans, Vec2::new(x, y), false);
    let row_y = |r: usize| pos.y + (r as f32 + 0.5) * row_h;
    let row_starts: Vec<Option<usize>> = (0..rows).map(|r| at(pos.x + 0.5, row_y(r))).collect();
    let row_of = |c: usize| (0..rows).rev().find(|r| row_starts[*r].is_some_and(|s| s <= c));
    let spots = starts
        .iter()
        .zip(ends)
        .map(|(start, end)| {
            let r = row_of(*start)?;
            if row_of(*end)? != r {
                return None;
            }
            // The smallest x on the row at which the character under the point is the one that starts the mention: the left edge of that character.
            let y = row_y(r);
            let (mut lo, mut hi) = (pos.x, pos.x + size.x);
            if at(hi - 0.5, y)? < *start {
                return None;
            }
            for _ in 0..14 {
                let mid = (lo + hi) / 2.0;
                if at(mid, y).is_some_and(|c| c >= *start) {
                    hi = mid;
                } else {
                    lo = mid;
                }
            }
            Some(Vec2::new(hi - pos.x, pos.y + r as f32 * row_h - pos.y))
        })
        .collect();
    (spots, row_h)
}

impl ClientView {
    /// How a mention is drawn as a name plate (a gradient or a glow, which only an element of its own can have): the look of the person or role it names, or `None` for a plain
    /// color.
    pub(super) fn mention_look(&self, g: &GuildSnap, target: &Target, base: Rgba) -> Option<super::nameplate::NameLook> {
        let look = match target {
            Target::Account(a) => {
                let account = members::current_account(&g.moved, a);
                g.members.iter().find(|m| m.account == account).map(|_| self.name_look(account, &g.id, base))?
            }
            Target::Role(id) => {
                let r = g.roles.iter().find(|r| r.id == *id)?;
                super::nameplate::NameLook { color: if r.color != 0 { super::profile::rgb(r.color) } else { base }, gradient: r.gradient.clone(), bloom: r.bloom, icon: String::new(), clan: String::new() }
            }
            Target::Everyone | Target::Online => return None,
        };
        (look.gradient.is_set() || look.bloom != 0).then_some(look)
    }
}

/// A mention in text being typed: where it is, in characters, and whom it names.
pub(super) struct EditMention {
    pub from: usize,
    pub to: usize,
    pub target: Target,
}

impl ClientView {
    /// The colors of the mentions in the text being typed in the message box (`element`), the same way [`mention_message`](Self::mention_message) colors a sent one: a person or
    /// role with a gradient or a glow is drawn as a name plate laid over its place in the text, which is left transparent, once that place is known (the text and the box's width it
    /// was found for are kept under `key`); until then, and for a mention that wraps, a letter at a time; the rest in one color. Returns the ranges to color, each mention's look
    /// (when it has a gradient or glow), which of them are drawn as plates, and what the places were found for.
    pub(super) fn edit_mention_colors(
        &mut self, ui: &mut Ui<'_>, g: &GuildSnap, key: &str, element: &str, text: &str, link: Vec4, mentions: &[EditMention],
    ) -> (Vec<(usize, usize, Vec4)>, Vec<Option<super::nameplate::NameLook>>, Vec<bool>, (u64, u32)) {
        let sig = (text_sig(text), ui.element_bounds(element).map_or(0, |(_, size)| size.x.round() as u32));
        let found = self.mention_plates.get(key).filter(|f| f.sig == sig && sig.1 > 0);
        let looks: Vec<Option<super::nameplate::NameLook>> = mentions.iter().map(|m| self.mention_look(g, &m.target, [link.x, link.y, link.z, 1.0])).collect();
        let plated: Vec<bool> = looks.iter().enumerate().map(|(k, l)| l.is_some() && found.is_some_and(|f| f.spots.get(k).is_some_and(Option::is_some))).collect();
        let mut colored = Vec::new();
        let mut moving: Option<std::time::Duration> = None;
        for (k, mention) in mentions.iter().enumerate() {
            if plated[k] {
                colored.push((mention.from, mention.to, Vec4::ZERO));
                continue;
            }
            for (n, color) in self.mention_letters(link, g, &mention.target, mention.to - mention.from).into_iter().enumerate() {
                colored.push((mention.from + n, mention.from + n + 1, color));
            }
            if let Some(gradient) = self.mention_gradient(g, &mention.target).filter(|gr| gr.motion != cryptiom_client_model::app::Motion::Still) {
                let wait = super::nameplate::move_interval(&gradient);
                moving = Some(moving.map_or(wait, |w| w.min(wait)));
            }
        }
        if let Some(wait) = moving {
            ui.engine().request_redraw_after(wait);
        }
        (colored, looks, plated, sig)
    }

    /// Draws the name plates of the mentions in the message box over their places (see [`edit_mention_colors`](Self::edit_mention_colors)), or, when the places are not known for
    /// this text and width, asks the engine where they are and keeps them. `pad` is the box's padding, `style` and `spans` are what the box was drawn with.
    #[allow(clippy::too_many_arguments)] // the box as it was drawn, and the mentions in it
    pub(super) fn edit_mention_plates(
        &mut self, ui: &mut Ui<'_>, key: &str, element: &str, sig: (u64, u32), mentions: &[EditMention], looks: &[Option<super::nameplate::NameLook>], plated: &[bool],
        label_of: &dyn Fn(usize) -> String, style: &TextInputStyle, spans: &[RichSpan], pad: Vec2,
    ) {
        if let Some(found) = self.mention_plates.get(key).filter(|f| f.sig == sig && sig.1 > 0) {
            let (spots, row_h) = (found.spots.clone(), found.row_h);
            for (k, look_of) in looks.iter().enumerate() {
                let (Some(spot), Some(name_look), true) = (spots.get(k).copied().flatten(), look_of, plated.get(k).copied().unwrap_or(false)) else { continue };
                let mut at = Floating::new(FloatTarget::Element(element.to_owned()));
                at.element_attach_point = AttachPoint::LeftTop;
                at.parent_attach_point = AttachPoint::LeftTop;
                at.offset = spot + pad;
                at.z_index = UiLayer::Base.z(8);
                at.capture_pointer = false;
                at.clip_to_target = true;
                let plate = format!("{key}.plate.{k}");
                let _plate = ui.element(&ElementDesc::new().id(plate.clone()).width(Sizing::Fit).height(Sizing::Fixed(row_h)).direction(Direction::LeftToRight).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).floating(Some(at)));
                self.name_text(ui, &plate, &label_of(k), style.font_size, Some(style.font_id), name_look);
            }
        } else if looks.iter().any(Option::is_some) && sig.1 > 0 {
            if let (Some((pos, size)), Some(state)) = (ui.element_bounds(element), self.fields.get(element)) {
                let (origin, inner) = (pos + pad, size - pad * 2.0);
                let starts: Vec<usize> = mentions.iter().map(|m| m.from).collect();
                let ends: Vec<usize> = mentions.iter().map(|m| m.to.saturating_sub(1)).collect();
                let rows = ui.rich_text_row_counts(state).iter().sum::<u32>().max(1) as usize;
                // A box that has grown past its rows scrolls, and the places found here would not follow it: those mentions stay letter by letter.
                let (mut spots, row_h) = find_spots(ui, element, style, state, spans, (origin, inner), &starts, &ends);
                if rows > cryptiom_constants::frontend::ui::view::composer::MAX_LINES as usize {
                    spots.iter_mut().for_each(|s| *s = None);
                }
                if self.mention_plates.len() > KEEP {
                    self.mention_plates.clear();
                }
                self.mention_plates.insert(key.to_owned(), PlateSpots { sig, spots, row_h });
                ui.engine().request_redraw();
            }
        }
    }

    /// The gradient a mention is drawn in, when the person's highest colored role (or the role mentioned) has one.
    fn mention_gradient(&self, g: &GuildSnap, target: &Target) -> Option<cryptiom_client_model::app::NameGradient> {
        let gradient = match target {
            Target::Account(a) => g.members.iter().find(|m| m.account == members::current_account(&g.moved, a)).map(|m| m.gradient.clone()),
            Target::Role(id) => g.roles.iter().find(|r| r.id == *id).map(|r| r.gradient.clone()),
            Target::Everyone | Target::Online => None,
        };
        gradient.filter(cryptiom_client_model::app::NameGradient::is_set)
    }

    /// The color of each of the `len` characters of a mention: one color, or for a person or role with a gradient the color the gradient has at that letter now. A mention sits
    /// inside a line of text that the engine draws as one block, so it takes its color a letter at a time (a name on its own line is colored a pixel at a time instead);
    /// it moves as the name does and has no glow.
    pub(super) fn mention_letters(&self, link: Vec4, g: &GuildSnap, target: &Target, len: usize) -> Vec<Vec4> {
        match self.mention_gradient(g, target) {
            Some(gradient) => (0..len).map(|k| Vec4::from(gradient.letter(k, len, self.anim_clock))).collect(),
            None => vec![self.mention_color(link, g, target); len],
        }
    }

    /// The color a mention is drawn in.
    pub(super) fn mention_color(&self, link: Vec4, g: &GuildSnap, target: &Target) -> Vec4 {
        match target {
            Target::Account(a) => super::profile::rgb_vec(self.person_color_in(&g.id, members::current_account(&g.moved, a))),
            Target::Role(id) => g.roles.iter().find(|r| r.id == *id && r.color != 0).map_or(link, |r| super::profile::rgb_vec(super::profile::rgb(r.color))),
            Target::Everyone | Target::Online => link,
        }
    }

    /// Draws `text` (a message, or a run of it) with its mentions colored, if it is the kind that can be drawn here. False when it is not,
    /// and nothing was drawn.
    pub(super) fn mention_message(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, key: &str, text: &str) -> bool {
        self.mention_message_for(ui, t, g, key, text, None)
    }

    /// Like [`mention_message`](Self::mention_message), but with `only` the mentions it accepts are drawn as mentions (colored, underlined, as a name plate when they have a look)
    /// and the rest are left as plain text: for a message shown because of the mentions that name you, where only those are to stand out.
    pub(super) fn mention_message_for(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, key: &str, text: &str, only: Option<&dyn Fn(&Target) -> bool>) -> bool {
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
        let id = format!("{key}.rich");
        // Where the text block was last drawn and how wide: the places found for the mentions are good for this width and this text.
        let before = ui.element_bounds(&id);
        let sig = (text_sig(&inline.text), before.map_or(0, |(_, size)| size.x.round() as u32));
        let found = self.mention_plates.get(key).filter(|f| f.sig == sig && sig.1 > 0);
        // A mention of someone with a gradient or a glow is drawn as a name plate laid over its place in the text, which is left empty (transparent) but takes its room; until its
        // place is known (and for one that wraps over two rows) it is colored a letter at a time instead.
        let wanted: Vec<bool> = tokens.iter().map(|tok| only.is_none_or(|f| f(&tok.target))).collect();
        let looks: Vec<Option<super::nameplate::NameLook>> = tokens.iter().zip(&wanted).map(|(tok, w)| w.then(|| self.mention_look(g, &tok.target, [style.link.x, style.link.y, style.link.z, 1.0])).flatten()).collect();
        let plated: Vec<bool> = looks.iter().enumerate().map(|(k, l)| l.is_some() && found.is_some_and(|f| f.spots.get(k).is_some_and(Option::is_some))).collect();
        let mut colored: Vec<(usize, usize, Vec4)> = Vec::new();
        let mut moving: Option<std::time::Duration> = None;
        for (k, ((from, len), tok)) in runs.iter().zip(&tokens).enumerate() {
            if !wanted[k] {
                continue;
            }
            if plated[k] {
                colored.push((*from, from + len, Vec4::ZERO));
            } else {
                for (n, color) in self.mention_letters(style.link, g, &tok.target, *len).into_iter().enumerate() {
                    colored.push((from + n, from + n + 1, color));
                }
                if let Some(gradient) = self.mention_gradient(g, &tok.target).filter(|gr| gr.motion != cryptiom_client_model::app::Motion::Still) {
                    let wait = super::nameplate::move_interval(&gradient);
                    moving = Some(moving.map_or(wait, |w| w.min(wait)));
                }
            }
        }
        // A gradient that moves means the window is drawn again soon.
        if let Some(wait) = moving {
            ui.engine().request_redraw_after(wait);
        }
        let mut spans = super::composer::color_ranges(super::composer::cover(inline.spans.clone(), total), &colored);
        // When only some mentions stand out, they are underlined too (not a plate: its place is transparent text).
        if only.is_some() {
            for span in &mut spans {
                if runs.iter().enumerate().any(|(k, (from, len))| wanted[k] && !plated[k] && span.start >= *from && span.start + span.len <= from + len) {
                    span.underline = true;
                }
            }
        }

        if self.rich_msgs.len() > KEEP {
            self.rich_msgs.clear();
        }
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
        let desc = ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fit);
        let result = ui.rich_text_wrapping(&desc, &look, &ScrollbarStyle { visibility: ScrollbarVisibility::AlwaysHidden, ..ScrollbarStyle::default() }, state, scroll, &spans);
        // The name plates, over their places in the text.
        if let Some(found) = self.mention_plates.get(key).filter(|f| f.sig == sig && sig.1 > 0) {
            let (spots, row_h) = (found.spots.clone(), found.row_h);
            for (k, look_of) in looks.iter().enumerate() {
                let (Some(spot), Some(name_look), true) = (spots.get(k).copied().flatten(), look_of, plated[k]) else { continue };
                let label: String = inline.text.chars().skip(runs[k].0).take(runs[k].1).collect();
                let mut at = Floating::new(FloatTarget::Element(id.clone()));
                at.element_attach_point = AttachPoint::LeftTop;
                at.parent_attach_point = AttachPoint::LeftTop;
                at.offset = spot;
                at.z_index = UiLayer::Base.z(8);
                at.capture_pointer = false;
                at.clip_to_target = true;
                let plate = format!("{key}.plate.{k}");
                let _plate = ui.element(&ElementDesc::new().id(plate.clone()).width(Sizing::Fit).height(Sizing::Fixed(row_h)).direction(Direction::LeftToRight).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).floating(Some(at)));
                self.name_text(ui, &plate, &label, style.font_size, Some(style.regular_font), name_look);
            }
        } else if looks.iter().any(Option::is_some) && sig.1 > 0 {
            // Not found for this text and width yet: ask the engine where the mentions are, from the text as it was just drawn.
            if let (Some(bounds), Some((state, _))) = (ui.element_bounds(&id), self.rich_msgs.get(key)) {
                let starts: Vec<usize> = runs.iter().map(|(from, _)| *from).collect();
                let ends: Vec<usize> = runs.iter().map(|(from, len)| from + len.saturating_sub(1)).collect();
                let (spots, row_h) = find_spots(ui, &id, &look, state, &spans, bounds, &starts, &ends);
                if self.mention_plates.len() > KEEP {
                    self.mention_plates.clear();
                }
                self.mention_plates.insert(key.to_owned(), PlateSpots { sig, spots, row_h });
                ui.engine().request_redraw();
            }
        }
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

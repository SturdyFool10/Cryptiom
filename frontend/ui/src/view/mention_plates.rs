//! Mentions that need an element of their own: a person or role whose look has a moving gradient or a glow, which only an element can have, inside text that the engine draws
//! as one block (a message, or what is being typed in the message box).
//!
//! The mention's characters stay in the text, transparent, so the block wraps around them exactly, and the name is drawn as a floating element over their place. The place is
//! found by asking the engine which character is under points of the block, once for each text and width (not every frame), and kept. Until it is known, and for a mention that
//! wraps over two rows, the mention is colored a letter at a time instead. Both the sent message and the message box use this: they say what the block was drawn with
//! ([`PlateBlock`]) and this does the rest.

use client_model::app::{GuildSnap, Motion};
use client_model::members::{self, Target};
use sturdy::widgets::{RichSpan, TextEditState, TextInputStyle};

use super::nameplate::{NameLook, move_interval};
use super::*;

use constants::frontend::ui::view::mentionrich::KEEP;

/// A mention in a text: where it is, in characters, and whom it names.
pub(super) struct MentionAt {
    pub from: usize,
    pub to: usize,
    pub target: Target,
}

impl MentionAt {
    fn len(&self) -> usize {
        self.to - self.from
    }
}

/// Where each plated mention of a block is: how far from the top left of the text, and how tall a row is; for the text and the width of the block they were found for.
pub(super) struct PlateSpots {
    sig: (u64, u32),
    /// For each mention, the place of its first character; `None` for one that does not sit on one row.
    spots: Vec<Option<Vec2>>,
    row_h: f32,
}

/// What is decided about the mentions of a block before it is drawn: how each is drawn now.
pub(super) struct MentionPlan {
    /// Each mention's look, when it has a gradient or a glow (and is to stand out at all).
    pub looks: Vec<Option<NameLook>>,
    /// Which of them are drawn as a plate now (their place is known).
    pub plated: Vec<bool>,
    /// The ranges of the text to color, in characters: a plate's place transparent, the others a letter at a time or in one color.
    pub colored: Vec<(usize, usize, Vec4)>,
    /// The text and the width of the block the places are good for.
    pub sig: (u64, u32),
}

/// What a block was drawn with: enough to find the mentions in it and to draw their plates over it.
pub(super) struct PlateBlock<'a> {
    /// Where the places are kept, and the start of the ids of the plates.
    pub key: &'a str,
    /// The id of the element that draws the block.
    pub element: &'a str,
    pub mentions: &'a [MentionAt],
    /// The text of mention `k`, as it is drawn in the plate.
    pub label: &'a dyn Fn(usize) -> String,
    pub style: &'a TextInputStyle,
    pub spans: &'a [RichSpan],
    /// The element's padding: the text starts this far in.
    pub pad: Vec2,
    /// A block with more rows than this scrolls, and places found for it would not follow: none are kept for it.
    pub most_rows: Option<usize>,
}

/// A hash of the text, for noticing that it changed.
fn text_sig(text: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    text.hash(&mut h);
    h.finish()
}

/// The row each character of a block is on, as the first character of every row (found by asking which character is at the left edge of each).
fn row_starts(ui: &Ui<'_>, element: &str, style: &TextInputStyle, state: &TextEditState, spans: &[RichSpan], pos: Vec2, row_h: f32, rows: usize) -> Vec<Option<usize>> {
    (0..rows).map(|r| ui.rich_text_char_at(element, style, state, spans, Vec2::new(pos.x + 0.5, pos.y + (r as f32 + 0.5) * row_h), false)).collect()
}

/// The left edge of character `start` on the row at height `y`: the smallest x at which the character under the point is that one or a later one. `None` if no point of the
/// row reaches it.
fn left_edge_of(at: &dyn Fn(f32, f32) -> Option<usize>, start: usize, from: f32, to: f32, y: f32) -> Option<f32> {
    if at(to - 0.5, y)? < start {
        return None;
    }
    let (mut lo, mut hi) = (from, to);
    for _ in 0..14 {
        let mid = (lo + hi) / 2.0;
        if at(mid, y).is_some_and(|c| c >= start) {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    Some(hi)
}

/// Finds the place of each mention in the block: the row it is on (both its first and its last character must be on the same one) and how far along the row it starts.
fn find_spots(ui: &Ui<'_>, block: &PlateBlock<'_>, state: &TextEditState, origin: Vec2, size: Vec2) -> (Vec<Option<Vec2>>, f32, usize) {
    let rows = ui.rich_text_row_counts(state).iter().sum::<u32>().max(1) as usize;
    let row_h = size.y / rows as f32;
    let starts = row_starts(ui, block.element, block.style, state, block.spans, origin, row_h, rows);
    let row_of = |c: usize| (0..rows).rev().find(|r| starts.get(*r).copied().flatten().is_some_and(|s| s <= c));
    let at = |x: f32, y: f32| ui.rich_text_char_at(block.element, block.style, state, block.spans, Vec2::new(x, y), false);
    let spots = block
        .mentions
        .iter()
        .map(|m| {
            let r = row_of(m.from)?;
            if row_of(m.to.saturating_sub(1))? != r {
                return None;
            }
            let x = left_edge_of(&at, m.from, origin.x, origin.x + size.x, origin.y + (r as f32 + 0.5) * row_h)?;
            Some(Vec2::new(x - origin.x, r as f32 * row_h))
        })
        .collect();
    (spots, row_h, rows)
}

impl ClientView {
    /// How a mention is drawn as a name plate (a gradient or a glow): the look of the person or role it names, or `None` for a plain color.
    pub(super) fn mention_look(&self, g: &GuildSnap, target: &Target, base: Rgba) -> Option<NameLook> {
        let look = match target {
            Target::Account(a) => {
                let account = members::current_account(&g.moved, a);
                g.members.iter().find(|m| m.account == account).map(|_| self.name_look(account, &g.id, base))?
            }
            Target::Role(id) => {
                let r = g.roles.iter().find(|r| r.id == *id)?;
                NameLook { color: if r.color != 0 { super::profile::rgb(r.color) } else { base }, gradient: r.gradient.clone(), bloom: r.bloom, icon: String::new(), clan: String::new() }
            }
            Target::Everyone | Target::Online => return None,
        };
        (look.gradient.is_set() || look.bloom != 0).then_some(look)
    }

    /// The gradient a mention is drawn in, when the person's highest colored role (or the role mentioned) has one.
    pub(super) fn mention_gradient(&self, g: &GuildSnap, target: &Target) -> Option<client_model::app::NameGradient> {
        let gradient = match target {
            Target::Account(a) => g.members.iter().find(|m| m.account == members::current_account(&g.moved, a)).map(|m| m.gradient.clone()),
            Target::Role(id) => g.roles.iter().find(|r| r.id == *id).map(|r| r.gradient.clone()),
            Target::Everyone | Target::Online => None,
        };
        gradient.filter(client_model::app::NameGradient::is_set)
    }

    /// The color of each of the `len` characters of a mention: one color, or for a person or role with a gradient the color the gradient has at that letter now (a mention sits
    /// inside a line of text drawn as one block, so it takes its color a letter at a time until it is a plate).
    pub(super) fn mention_letters(&self, link: Vec4, g: &GuildSnap, target: &Target, len: usize) -> Vec<Vec4> {
        match self.mention_gradient(g, target) {
            Some(gradient) => (0..len).map(|k| Vec4::from(gradient.letter(k, len, self.anim.clock))).collect(),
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

    /// The places kept for this block, if they were found for this text and width.
    fn known_places(&self, key: &str, sig: (u64, u32)) -> Option<&PlateSpots> {
        self.text.mention_plates.get(key).filter(|f| f.sig == sig && sig.1 > 0)
    }

    /// Decides how each mention of a block is drawn now (those in `wanted`; the rest are left as plain text): as a plate when it has a look and its place is known, else colored.
    /// Asks for the window to be drawn again soon when a color moves.
    #[allow(clippy::too_many_arguments)] // the block, its text and the mentions in it
    pub(super) fn plan_mentions(&mut self, ui: &mut Ui<'_>, g: &GuildSnap, key: &str, element: &str, text: &str, link: Vec4, mentions: &[MentionAt], wanted: &[bool]) -> MentionPlan {
        let sig = (text_sig(text), ui.element_bounds(element).map_or(0, |(_, size)| size.x.round() as u32));
        let known = self.known_places(key, sig);
        let looks: Vec<Option<NameLook>> = mentions.iter().zip(wanted).map(|(m, w)| w.then(|| self.mention_look(g, &m.target, [link.x, link.y, link.z, 1.0])).flatten()).collect();
        let plated: Vec<bool> = looks.iter().enumerate().map(|(k, l)| l.is_some() && known.is_some_and(|f| f.spots.get(k).is_some_and(Option::is_some))).collect();
        let (colored, moving) = self.color_mentions(g, link, mentions, wanted, &plated);
        if let Some(wait) = moving {
            ui.engine().request_redraw_after(wait);
        }
        MentionPlan { looks, plated, colored, sig }
    }

    /// The ranges to color, and how soon the colors move on if any does: a plate's place transparent, the others a letter at a time.
    fn color_mentions(&self, g: &GuildSnap, link: Vec4, mentions: &[MentionAt], wanted: &[bool], plated: &[bool]) -> (Vec<(usize, usize, Vec4)>, Option<std::time::Duration>) {
        let mut colored = Vec::new();
        let mut moving: Option<std::time::Duration> = None;
        for (k, m) in mentions.iter().enumerate().filter(|(k, _)| wanted[*k]) {
            if plated[k] {
                colored.push((m.from, m.to, Vec4::ZERO));
                continue;
            }
            for (n, color) in self.mention_letters(link, g, &m.target, m.len()).into_iter().enumerate() {
                colored.push((m.from + n, m.from + n + 1, color));
            }
            if let Some(gradient) = self.mention_gradient(g, &m.target).filter(|gr| gr.motion != Motion::Still) {
                let wait = move_interval(&gradient);
                moving = Some(moving.map_or(wait, |w| w.min(wait)));
            }
        }
        (colored, moving)
    }

    /// Draws one plate: the name, in the font of the text, in a floating element at `spot` of the block, taking no clicks.
    fn draw_plate(&mut self, ui: &mut Ui<'_>, block: &PlateBlock<'_>, k: usize, spot: Vec2, row_h: f32, look: &NameLook) {
        let mut at = overlay(FloatTarget::Element(block.element.to_owned()), AttachPoint::LeftTop, spot + block.pad, UiLayer::Base.z(8));
        at.clip_to_target = true;
        let id = format!("{}.plate.{k}", block.key);
        let _plate = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Fit).height(Sizing::Fixed(row_h)).direction(Direction::LeftToRight).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).floating(Some(at)));
        self.name_text(ui, &id, &(block.label)(k), block.style.font_size, Some(block.style.font_id), look);
    }

    /// Draws the plates of a block over their places, if the places are known for this text and width. Returns whether they were (when not, ask [`locate_plates`] and keep what
    /// it finds with [`keep_places`](Self::keep_places)).
    pub(super) fn show_known_plates(&mut self, ui: &mut Ui<'_>, plan: &MentionPlan, block: &PlateBlock<'_>) -> bool {
        let Some(found) = self.known_places(block.key, plan.sig) else { return false };
        let (spots, row_h) = (found.spots.clone(), found.row_h);
        for (k, look) in plan.looks.iter().enumerate() {
            if let (Some(spot), Some(look), true) = (spots.get(k).copied().flatten(), look, plan.plated.get(k).copied().unwrap_or(false)) {
                self.draw_plate(ui, block, k, spot, row_h, look);
            }
        }
        true
    }

    /// Keeps where the plates of a block go, and asks for the window to be drawn again so they are used.
    pub(super) fn keep_places(&mut self, ui: &mut Ui<'_>, key: &str, places: PlateSpots) {
        if self.text.mention_plates.len() > KEEP {
            self.text.mention_plates.clear();
        }
        self.text.mention_plates.insert(key.to_owned(), places);
        ui.engine().request_redraw();
    }
}

/// Asks the engine where the mentions of a block are (from the block as it was just drawn), if any of them needs a plate. `state` is the text state of the block.
pub(super) fn locate_plates(ui: &Ui<'_>, plan: &MentionPlan, block: &PlateBlock<'_>, state: &TextEditState) -> Option<PlateSpots> {
    if plan.sig.1 == 0 || !plan.looks.iter().any(Option::is_some) {
        return None;
    }
    let (pos, size) = ui.element_bounds(block.element)?;
    let (mut spots, row_h, rows) = find_spots(ui, block, state, pos + block.pad, size - block.pad * 2.0);
    if block.most_rows.is_some_and(|most| rows > most) {
        spots.iter_mut().for_each(|s| *s = None);
    }
    Some(PlateSpots { sig: plan.sig, spots, row_h })
}

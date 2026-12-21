//! The mentions in the text being typed in the message box: which they are, how they are colored (a gradient or a glow as a name plate over them, see `mention_plates.rs`),
//! and the plates once the box is drawn.

use client_model::app::{GuildSnap, perm};
use client_model::members;
use sturdy::widgets::{RichSpan, TextInputStyle};

use super::mention_plates::{MentionAt, MentionPlan, PlateBlock, locate_plates};
use super::*;

use constants::frontend::ui::view::composer::{MAX_LINES, PAD_X, PAD_Y};

/// The mentions in `text`, in characters: each in the roster of `g` (a name two people share is not a mention until it names a single person).
pub(super) fn typed_mentions(g: &GuildSnap, text: &str) -> Vec<MentionAt> {
    let roster = super::mentions::roster(g);
    members::find_mentions(text, &roster, &super::mentions::roles(g), g.can(perm::MENTION_EVERYONE))
        .iter()
        .filter(|f| !matches!(f.target, members::Target::Account(_)) || members::accounts_named(&roster, &f.label).len() == 1)
        .filter_map(|f| Some(MentionAt { from: text.get(..f.start)?.chars().count(), to: text.get(..f.end)?.chars().count(), target: f.target.clone() }))
        .collect()
}

/// What the box needs of its mentions between deciding how to color them and drawing the plates.
pub(super) struct TypedMentions {
    pub mentions: Vec<MentionAt>,
    pub plan: MentionPlan,
}

impl ClientView {
    /// Finds the mentions in `text`, the box `id` of server `guild`, and decides how each is drawn now. `None` for a box with no server (a direct message).
    pub(super) fn plan_typed_mentions(&mut self, ui: &mut Ui<'_>, guild: Option<&str>, id: &str, text: &str, link: Vec4) -> Option<TypedMentions> {
        let guild = self.snapshot.guild_arc(guild?)?;
        let mentions = typed_mentions(&guild, text);
        let wanted = vec![true; mentions.len()];
        let plan = self.plan_mentions(ui, &guild, &format!("{id}.mentions"), id, text, link, &mentions, &wanted);
        Some(TypedMentions { mentions, plan })
    }

    /// Draws the plates of the box's mentions over their places, or finds the places for the next frame. A box that has grown past its rows scrolls and is not given any.
    pub(super) fn finish_typed_mentions(&mut self, ui: &mut Ui<'_>, id: &str, typed: &TypedMentions, text: &str, style: &TextInputStyle, spans: &[RichSpan]) {
        let chars: Vec<char> = text.chars().collect();
        let label = |k: usize| typed.mentions.get(k).map(|m| chars.get(m.from..m.to.min(chars.len())).unwrap_or_default().iter().collect::<String>()).unwrap_or_default();
        let key = format!("{id}.mentions");
        let block = PlateBlock { key: &key, element: id, mentions: &typed.mentions, label: &label, style, spans, pad: Vec2::new(PAD_X as f32, PAD_Y as f32), most_rows: Some(MAX_LINES as usize) };
        if !self.show_known_plates(ui, &typed.plan, &block) {
            let found = self.inputs.fields.get(id).and_then(|state| locate_plates(ui, &typed.plan, &block, state));
            if let Some(places) = found {
                self.keep_places(ui, &key, places);
            }
        }
    }
}

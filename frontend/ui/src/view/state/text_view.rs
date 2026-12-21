//! How text is drawn: the Markdown views, links, spoilers, the rich blocks of messages and what the text input last said.

use super::super::*;

/// How text is drawn: the Markdown views, links, spoilers, the rich blocks of messages and what the text input last said.
pub(in crate::view) struct TextViewState {
    pub(in crate::view) md_views: sturdy::markdown::MarkdownViews,
    /// The link the pointer is on in a message, shown in the corner.
    pub(in crate::view) hovered_link: Option<String>,
    /// Spoilers opened in this window: the message's markdown key and the spoiler's number.
    pub(in crate::view) spoilers_open: HashSet<(String, usize)>,
    pub(in crate::view) md_sample: sturdy::markdown::MarkdownView,
    pub(in crate::view) font_picker: Option<typography::FontPicker>,
    pub(in crate::view) link_pending: Option<String>,
    pub(in crate::view) fonts_dirty: bool,
    pub(in crate::view) rich_msgs: HashMap<String, (TextEditState, ScrollAreaState)>,
    /// Messages drawn with colored mentions (see `mentionrich`).
    /// Where the mentions that are drawn as name plates sit in each message's text (see `mentionrich.rs`).
    pub(in crate::view) mention_plates: HashMap<String, crate::view::mention_plates::PlateSpots>,
    /// The last damaged composition cleared, and the last text event logged (each is logged once, not on every frame).
    pub(in crate::view) last_bad_composition: String,
    pub(in crate::view) last_text_event: String,
}

impl TextViewState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            md_views: sturdy::markdown::MarkdownViews::new(600),
            hovered_link: None,
            spoilers_open: HashSet::new(),
            md_sample: sturdy::markdown::MarkdownView::with_style(typography::SAMPLE, &sturdy::markdown::MarkdownStyle::chat()),
            font_picker: None,
            link_pending: None,
            fonts_dirty: true,
            rich_msgs: HashMap::new(),
            mention_plates: HashMap::new(),
            last_bad_composition: String::new(),
            last_text_event: String::new(),
        }
    }
}

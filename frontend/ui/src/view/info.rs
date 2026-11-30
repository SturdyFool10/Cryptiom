//! The little (i) beside a setting's name: resting the pointer on it explains what the setting does. The explanations used to sit under the names as
//! small text, which made every page long and crowded.

use sturdy::ui_kit::{self, TooltipStyle};

use super::*;

/// The widest an explanation grows before it wraps.
const TIP_WIDTH: f32 = 340.0;

impl ClientView {
    /// A (i) that shows `words` after the pointer rests on it a moment. `id` names the setting; the icon is `{id}.info`.
    pub(super) fn info_icon(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, words: &str) {
        let anchor = format!("{id}.info");
        let hot = ui.hovered(&anchor);
        {
            let _icon = ui.element(&ElementDesc::new().id(anchor.clone()).width(Sizing::Fixed(18.0)).height(Sizing::Fixed(18.0)).align(ChildAlignment::center()).cursor(sturdy::ui::Cursor::Default));
            self.icons.draw(ui, &format!("{anchor}.icon"), Icon::InfoCircle, if hot { t.accent } else { t.text_muted }, 16.0);
        }
        let seconds = self.frame_seconds;
        let text_style = TextStyle { color: c(t.text), font_size: 13, ..TextStyle::default() };
        let style = TooltipStyle { background: c(t.raised), text: text_style, padding: Padding::symmetric(10, 8), corner_radius: 6.0, delay_seconds: 0.2, max_width: TIP_WIDTH };
        let state = self.info_tips.entry(anchor.clone()).or_default();
        let wait = ui_kit::tooltip(ui, &anchor, state, &style, seconds, |ui| {
            // As wide as the words, up to the limit, so a short one is not a wide box and a long one wraps.
            let width = ui.measure_text(&text_style, words).x.ceil().min(TIP_WIDTH) + 2.0;
            let _body = ui.element(&ElementDesc::new().id(format!("{anchor}.body")).width(Sizing::Fixed(width)).height(Sizing::Fit));
            ui.text(words, &text_style);
        });
        // The app draws only when something changes: ask for the frame that shows the tip once the pointer has rested long enough.
        if let Some(wait) = wait {
            ui.engine().request_redraw_after(wait);
        }
    }

    /// Says what the next setting drawn with a name (a dropdown from `choice`) does: it gets a (i) beside its name.
    pub(super) fn describe(&mut self, words: &str) {
        self.info_next = Some(words.to_owned());
    }
}

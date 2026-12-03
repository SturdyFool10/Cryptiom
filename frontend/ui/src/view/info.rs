//! The little (i) beside a setting's name: resting the pointer on it explains what the setting does. The explanations used to sit under the names as
//! small text, which made every page long and crowded.

use super::*;

/// How long the pointer rests on the (i) before it explains.
const INFO_DELAY: f32 = 0.2;

impl ClientView {
    /// A (i) that shows `words` after the pointer rests on it a moment. `id` names the setting; the icon is `{id}.info`.
    pub(super) fn info_icon(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, words: &str) {
        let anchor = format!("{id}.info");
        let hot = ui.hovered(&anchor);
        {
            let _icon = ui.element(&ElementDesc::new().id(anchor.clone()).width(Sizing::Fixed(18.0)).height(Sizing::Fixed(18.0)).align(ChildAlignment::center()).cursor(sturdy::ui::Cursor::Default));
            self.icons.draw(ui, &format!("{anchor}.icon"), Icon::InfoCircle, if hot { t.accent } else { t.text_muted }, 16.0);
        }
        // The hover box is the app's own (`layout::tooltip`), so it is drawn above every panel and kept inside the window like the others; this only waits out the delay.
        let waited = self.info_tips.entry(anchor.clone()).or_insert(0.0);
        if !hot {
            *waited = 0.0;
            return;
        }
        *waited += self.frame_seconds;
        if *waited < INFO_DELAY {
            // The app draws only when something changes: ask for the frame that shows the tip once the pointer has rested long enough.
            ui.engine().request_redraw_after(std::time::Duration::from_secs_f32((INFO_DELAY - *waited).max(0.016)));
            return;
        }
        layout::tooltip(ui, t, &anchor, words, "");
    }

    /// Says what the next setting drawn with a name (a dropdown from `choice`) does: it gets a (i) beside its name.
    pub(super) fn describe(&mut self, words: &str) {
        self.info_next = Some(words.to_owned());
    }
}

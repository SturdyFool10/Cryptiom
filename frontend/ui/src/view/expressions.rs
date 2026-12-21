//! A server's custom emoji and soundboard sounds: the list to manage, how an emoji is drawn in a message, and playing a sound into a call.
//!
//! A guild may have as many as it likes, so the list is searched and shown a page at a time.

use client_model::app::{ExpressionSnap, FileSnap, GuildSnap, perm};

use super::*;

use constants::frontend::ui::view::expressions::PAGE;
use constants::frontend::ui::view::expressions::SMALL;
use constants::frontend::ui::view::expressions::JUMBO;

/// The names of the custom emoji written in `text` as `:name:`, in order, each once.
pub(super) fn emoji_names(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (n, part) in text.split(':').enumerate() {
        // Between two colons only: a name has letters, digits and underscores.
        if n % 2 == 1 && (2..=32).contains(&part.chars().count()) && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && part.chars().any(|c| !c.is_ascii_digit()) && !out.iter().any(|o| o == part) {
            out.push(part.to_owned());
        }
    }
    out
}

/// Which of a server's expressions a page lists and adds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Show {
    Both,
    Emoji,
    Sounds,
}

impl ClientView {
    /// The picture of a custom emoji, if it has arrived and this device's settings do not hide it. Asks for it the first time. Hidden or
    /// still being checked gives `None`, and the name is shown as text instead.
    pub(super) fn emoji_picture(&mut self, gid: &str, e: &ExpressionSnap) -> Option<(RendererTextureHandle, f32, f32)> {
        let id = format!("expr.{}", e.hash);
        let Some(img) = self.media.images.get(&id) else {
            if self.history.requested.insert(id.clone()) {
                self.cmd(Command::FetchExpression { guild: gid.to_owned(), hash: e.hash.clone() });
            }
            return None;
        };
        let (w, h) = img.size();
        let texture = img.texture();
        self.anim.seen.insert(id.clone());
        let file = FileSnap { id: id.clone(), media_type: e.media_type.clone(), ..Default::default() };
        match self.image_reason(&file) {
            Ok(None) => Some((texture, w as f32, h as f32)),
            // A picture shown before checking was switched on has no verdict: fetch it once more so that it gets one.
            Err(()) => {
                if self.censor.scan_asked.insert(id) {
                    self.cmd(Command::FetchExpression { guild: gid.to_owned(), hash: e.hash.clone() });
                }
                None
            }
            Ok(Some(_)) => None,
        }
    }

    /// Draws a custom emoji `size` tall (as wide as its shape says). False if it cannot be shown, so the caller writes its name instead.
    pub(super) fn draw_emoji(&mut self, ui: &mut Ui<'_>, id: &str, gid: &str, e: &ExpressionSnap, size: f32) -> bool {
        let Some((texture, w, h)) = self.emoji_picture(gid, e) else { return false };
        let width = (size * w / h.max(1.0)).clamp(size / 2.0, size * 3.0);
        ui.image(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fixed(width)).height(Sizing::Fixed(size)), texture);
        true
    }

    /// The custom emoji of this guild named in a message, shown in a row under its text (bigger when the message is only emoji).
    pub(super) fn emoji_row(&mut self, ui: &mut Ui<'_>, i: usize, m: &MessageSnap, gid: &str) {
        if m.text.is_empty() || m.deleted || !m.readable {
            return;
        }
        let names = emoji_names(&m.text);
        if names.is_empty() {
            return;
        }
        let found: Vec<ExpressionSnap> = names.iter().filter_map(|n| self.snapshot.guild(gid).and_then(|g| g.expressions.iter().find(|e| !e.sound && e.name.eq_ignore_ascii_case(n)).cloned())).collect();
        if found.is_empty() {
            return;
        }
        // Only emoji: the words around them are nothing but colons and spaces.
        let bare: String = m.text.chars().filter(|c| !c.is_whitespace()).collect();
        let only = found.iter().all(|e| bare.contains(&format!(":{}:", e.name))) && bare.replace(':', "").chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').count() == found.iter().map(|e| e.name.chars().count()).sum::<usize>();
        let _row = ui.element(&ElementDesc::new().id(format!("msg.{i}.emoji")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6));
        let t = self.theme.clone();
        for (k, e) in found.iter().enumerate() {
            let pic = format!("msg.{i}.emoji.{k}");
            if self.draw_emoji(ui, &pic, gid, e, if only { JUMBO } else { SMALL }) && ui.hovered(&pic) {
                layout::tooltip_at(ui, &t, &pic, &format!(":{}:", e.name), "", false);
            }
        }
    }

    /// A strip of this server's emoji in the picker, to insert (`:name:`) or react with. Returns the one chosen.
    pub(super) fn custom_emoji_strip(&mut self, ui: &mut Ui<'_>, t: &Theme, gid: &str) -> Option<String> {
        let all: Vec<ExpressionSnap> = self.snapshot.guild(gid).map(|g| g.expressions.iter().filter(|e| !e.sound).cloned().collect()).unwrap_or_default();
        if all.is_empty() {
            return None;
        }
        let query = self.value("emoji.search").trim().trim_matches(':').to_lowercase();
        let shown: Vec<&ExpressionSnap> = all.iter().filter(|e| query.is_empty() || e.name.to_lowercase().contains(&query)).take(180).collect();
        if shown.is_empty() {
            return None;
        }
        ui.text("This server", &text(t, 12, true));
        let mut chosen = None;
        let _grid = ui.element(&ElementDesc::new().id("emoji.custom".into()).width(Sizing::Grow).height(Sizing::Fixed(72.0)).direction(Direction::TopToBottom).clip(Clip::vertical()));
        for (r, row) in shown.chunks(9).enumerate() {
            let _line = ui.element(&ElementDesc::new().id(format!("emoji.custom.row.{r}")).width(Sizing::Grow).height(Sizing::Fixed(36.0)).direction(Direction::LeftToRight));
            for (k, e) in row.iter().enumerate() {
                let id = format!("emoji.custom.{r}.{k}");
                let hot = ui.hovered(&id);
                {
                    let _cell = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Fixed(36.0)).height(Sizing::Fixed(36.0)).background(c(if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
                    if !self.draw_emoji(ui, &format!("{id}.pic"), gid, e, 26.0) {
                        ui.text(&format!(":{}:", e.name.chars().take(4).collect::<String>()), &text(t, 10, true));
                    }
                }
                if hot {
                    layout::tooltip_at(ui, t, &id, &format!(":{}:", e.name), "", true);
                }
                if ui.clicked(&id) {
                    chosen = Some(format!(":{}:", e.name));
                }
            }
        }
        chosen
    }

    /// The dialog: every emoji and sound of the server, to add, rename, remove, and (for a sound) play into the call you are in.
    pub(super) fn expressions_body(&mut self, ui: &mut Ui<'_>, t: &Theme, g: &GuildSnap, show: Show) {
        let may_add = g.can(perm::CREATE_EXPRESSIONS) || g.can(perm::MANAGE_EXPRESSIONS);
        let in_call_here = self.calls.call.as_ref().is_some_and(|c| c.guild == g.id);
        ui.text("Emoji are written :name: in a message. Sounds are played into the call you are in. There is no limit to how many a server has. The server stores the files, and every member may see them (they are not encrypted).", &text(t, 12, true));
        match show {
            Show::Emoji => self.forms.expr_sound = false,
            Show::Sounds => self.forms.expr_sound = true,
            Show::Both => {}
        }
        if may_add {
            let editing = self.forms.expr_edit.clone();
            ui.text(if editing.is_some() { "Rename" } else { "Add one" }, &text(t, 15, false));
            if editing.is_none() && show == Show::Both {
                let _row = ui.element(&ElementDesc::new().id("expr.kind".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
                if button(ui, t, "expr.kind.emoji", "Emoji (a picture)", !self.forms.expr_sound) {
                    self.forms.expr_sound = false;
                }
                if button(ui, t, "expr.kind.sound", "Sound", self.forms.expr_sound) {
                    self.forms.expr_sound = true;
                }
            }
            if editing.is_none() {
                self.field(ui, t, "form.expr.path", if self.forms.expr_sound { "Path to a sound file (MP3, Ogg, Opus, FLAC, WAV...), or drop one here" } else { "Path to a picture (PNG, JPEG, GIF, WebP), or drop one here" }, false);
            }
            self.field(ui, t, "form.expr.name", "Name: letters, digits, underscores (empty uses the file's name)", false);
            let _row = ui.element(&ElementDesc::new().id("expr.add.row".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
            if button(ui, t, "expr.add", if editing.is_some() { "Save name" } else { "Add" }, true) && self.busy.is_none() {
                let name = self.value("form.expr.name");
                match editing {
                    Some(id) => {
                        self.cmd(Command::RenameExpression { guild: g.id.clone(), id, name });
                        self.forms.expr_edit = None;
                        self.clear("form.expr.name");
                    }
                    None => {
                        let path = self.value("form.expr.path");
                        if path.trim().is_empty() {
                            self.error = Some("Give the path of a file, or drop one on this window.".into());
                        } else {
                            self.cmd(Command::AddExpression { guild: g.id.clone(), sound: self.forms.expr_sound, name, path });
                            self.clear("form.expr.path");
                            self.clear("form.expr.name");
                        }
                    }
                }
            }
            if self.forms.expr_edit.is_some() && button(ui, t, "expr.stop", "Stop", false) {
                self.forms.expr_edit = None;
                self.clear("form.expr.name");
            }
        }
        self.field(ui, t, "form.expr.search", "Search by name", false);
        let query = self.value("form.expr.search").trim().trim_matches(':').to_lowercase();
        for sound in [false, true].into_iter().filter(|s| match show { Show::Both => true, Show::Emoji => !*s, Show::Sounds => *s }) {
            let all: Vec<&ExpressionSnap> = g.expressions.iter().filter(|e| e.sound == sound && (query.is_empty() || e.name.to_lowercase().contains(&query))).collect();
            ui.text(&format!("{} ({})", if sound { "Sounds" } else { "Emoji" }, all.len()), &text(t, 15, false));
            let pages = all.len().div_ceil(PAGE).max(1);
            let page = (if sound { self.forms.expr_page.1 } else { self.forms.expr_page.0 }).min(pages - 1);
            if pages > 1 {
                let _nav = ui.element(&ElementDesc::new().id(format!("expr.nav.{sound}")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                let mut next = page;
                if page > 0 && button(ui, t, &format!("expr.prev.{sound}"), "Previous", false) {
                    next = page - 1;
                }
                ui.text(&format!("{} of {pages}", page + 1), &text(t, 13, true));
                if page + 1 < pages && button(ui, t, &format!("expr.next.{sound}"), "Next", false) {
                    next = page + 1;
                }
                *(if sound { &mut self.forms.expr_page.1 } else { &mut self.forms.expr_page.0 }) = next;
            }
            for e in all.iter().skip(page * PAGE).take(PAGE) {
                let _row = ui.element(&ElementDesc::new().id(format!("expr.row.{}", e.id)).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                if !sound {
                    let shown = self.draw_emoji(ui, &format!("expr.pic.{}", e.id), &g.id, e, 28.0);
                    if !shown {
                        let _blank = ui.element(&ElementDesc::new().id(format!("expr.blank.{}", e.id)).width(Sizing::Fixed(28.0)).height(Sizing::Fixed(28.0)).background(c(t.raised)).corner_radius(CornerRadius::all(6.0)));
                    }
                }
                {
                    let _name = ui.element(&ElementDesc::new().id(format!("expr.name.{}", e.id)).width(Sizing::Grow).height(Sizing::Fit).clip(Clip::horizontal()));
                    ui.text(&format!(":{}:   {}  -  {}", e.name, human_size(e.size), e.creator), &TextStyle { wrap: sturdy::ui::TextWrap::None, ..text(t, 13, false) });
                }
                if sound && in_call_here && g.can(perm::USE_SOUNDBOARD) && button(ui, t, &format!("expr.play.{}", e.id), "Play", true) {
                    self.cmd(Command::PlaySound { guild: g.id.clone(), hash: Some(e.hash.clone()) });
                }
                if e.can_edit {
                    if button(ui, t, &format!("expr.rename.{}", e.id), "Rename", false) {
                        self.forms.expr_edit = Some(e.id.clone());
                        self.set_field("form.expr.name", &e.name);
                    }
                    if button(ui, t, &format!("expr.delete.{}", e.id), "Delete", false) {
                        self.cmd(Command::DeleteExpression { guild: g.id.clone(), id: e.id.clone() });
                    }
                }
            }
        }
        if in_call_here && button(ui, t, "expr.stopsound", "Stop the sound", false) {
            self.cmd(Command::PlaySound { guild: g.id.clone(), hash: None });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::emoji_names;

    #[test]
    fn emoji_are_found_between_colons_once_each() {
        assert_eq!(emoji_names("hi :party: and :party: and :wave_2:!"), vec!["party", "wave_2"]);
        assert_eq!(emoji_names("a time 12:30:45 is not one"), Vec::<String>::new());
        assert_eq!(emoji_names(":x: :ok_hand_:"), vec!["ok_hand_"], "too short is not a name");
        assert_eq!(emoji_names("no colons"), Vec::<String>::new());
        assert_eq!(emoji_names("::"), Vec::<String>::new());
    }
}

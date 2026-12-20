//! The message box: a text area that grows to three lines and then scrolls, with Markdown shown as it will look and mentions in blue.
//!
//! Enter sends and Shift+Enter starts a new line. The text stays the source (`**bold**` is still those characters, so copy, undo and the
//! caret all work on it); the box only draws it styled, hiding the markup characters. The element the caret is in (the `**bold**` it is
//! inside, a link, a code span) is shown as plain source so it can be edited without it changing shape under the caret.

use cryptiom_client_model::app::perm;
use sturdy::glam::Vec4;
use sturdy::markdown::live_spans;
use sturdy::widgets::{RichSpan, ScrollbarStyle};

use super::*;

pub(super) use cryptiom_constants::frontend::ui::view::composer::MAX_PENDING;

/// A file waiting to be sent with the next message.
pub(super) struct PendingFile {
    pub(super) path: std::path::PathBuf,
    pub(super) name: String,
    pub(super) size: u64,
    /// Marked as a spoiler: it will be shown hidden until the reader chooses to see it.
    pub(super) spoiler: bool,
    /// A picture pasted from the clipboard: it exists only here, in memory, and is never written to disk. `path` is empty for it.
    pub(super) bytes: Option<Vec<u8>>,
    /// Names this file for the preview picture and the name field, whatever it is renamed to.
    pub(super) key: String,
    /// Looking up the file's size (off the window thread); until it is done `size` is 0 and `settle` says so.
    stat: Option<crate::exec::Job<u64>>,
}

/// What a waiting file is, from its name: a picture or video gets a preview above its buttons, anything else a line with its name and size.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Picture,
    Video,
    Other,
}

fn kind_of(name: &str) -> Kind {
    match name.rsplit('.').next().map(str::to_ascii_lowercase).as_deref() {
        Some("png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp") => Kind::Picture,
        Some("mp4" | "m4v" | "webm" | "mov" | "mkv" | "avi") => Kind::Video,
        _ => Kind::Other,
    }
}

use cryptiom_constants::frontend::ui::view::composer::PREVIEW_READ_MAX;
use cryptiom_constants::frontend::ui::view::composer::PREVIEW_W;
use cryptiom_constants::frontend::ui::view::composer::PREVIEW_H;

fn next_key() -> String {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    format!("pending.file.{}", N.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
}

/// What the person asked of a waiting file this frame.
enum Ask {
    Remove(usize),
    Spoiler(usize),
    Rename(usize),
}

/// A name the person typed for a file: no folders, no control characters, at most 120 characters. `None` when nothing is left.
fn clean_name(typed: &str) -> Option<String> {
    let last = typed.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = last.chars().filter(|c| !c.is_control()).take(120).collect();
    let cleaned = cleaned.trim().to_owned();
    (!cleaned.is_empty()).then_some(cleaned)
}

impl PendingFile {
    pub(super) fn new(path: std::path::PathBuf) -> Self {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_owned();
        // The disk is asked off the window thread.
        let looked_at = path.clone();
        let stat = Some(crate::exec::job(move || std::fs::metadata(&looked_at).map_or(0, |m| m.len())));
        Self { path, name, size: 0, spoiler: false, bytes: None, key: next_key(), stat }
    }

    /// Takes the size if the disk has answered. True while it has not (the size is 0 until then).
    pub(super) fn settle(&mut self) -> bool {
        let Some(job) = &self.stat else { return false };
        match job.poll() {
            Some(size) => {
                self.size = size;
                self.stat = None;
                false
            }
            None => true,
        }
    }

    /// A picture that is only in memory.
    pub(super) fn in_memory(name: String, bytes: Vec<u8>) -> Self {
        Self { path: std::path::PathBuf::new(), name, size: bytes.len() as u64, spoiler: false, bytes: Some(bytes), key: next_key(), stat: None }
    }
}

use cryptiom_constants::frontend::ui::view::composer::MAX_LINES;
use cryptiom_constants::frontend::ui::view::composer::PAD_X;
use cryptiom_constants::frontend::ui::view::composer::PAD_Y;

/// A span of `len` characters with nothing special about it.
fn plain(start: usize, len: usize) -> RichSpan {
    RichSpan { start, len, ..RichSpan::default() }
}

/// Whether a span draws the characters just as the box's own text style would.
fn is_plain(s: &RichSpan) -> bool {
    s.color.is_none() && s.font_id.is_none() && (s.size_scale == 0.0 || s.size_scale == 1.0) && !s.underline && !s.strikethrough && s.baseline_shift == 0.0 && !s.hidden
}

/// Spans that cover all `total` characters in order, with plain spans in any gap, and no resizing (a heading must not change the height
/// of a line in a box that is at most three lines tall).
pub(super) fn cover(spans: Vec<RichSpan>, total: usize) -> Vec<RichSpan> {
    let mut out = Vec::with_capacity(spans.len() + 2);
    let mut at = 0usize;
    for mut s in spans {
        if s.len == 0 || s.start < at || s.start >= total {
            continue;
        }
        s.len = s.len.min(total - s.start);
        if s.start > at {
            out.push(plain(at, s.start - at));
        }
        s.size_scale = 0.0;
        at = s.start + s.len;
        out.push(s);
    }
    if at < total {
        out.push(plain(at, total - at));
    }
    out
}

/// Shows the source of the Markdown element the caret is in: the run of styled and hidden spans (the `**`, the bold text, the `**`) that
/// touches the caret becomes plain text, so its markup is visible and it is not styled while it is being edited. Code keeps its look: the
/// code font and the colors of the highlighting stay on while the backticks around it are shown (and the backticks are in the code font too), so a
/// code block can be read and edited with its highlighting. `code_font` is the font id of code.
pub(super) fn raw_at_caret(spans: Vec<RichSpan>, caret: usize, code_font: u16) -> Vec<RichSpan> {
    let touches = |s: &RichSpan| !is_plain(s) && s.start <= caret && caret <= s.start + s.len;
    let Some(first) = spans.iter().position(touches) else { return spans };
    let (mut lo, mut hi) = (first, first);
    let joined = |a: &RichSpan, b: &RichSpan| a.start + a.len == b.start && !is_plain(a) && !is_plain(b);
    while lo > 0 && spans.get(lo - 1).zip(spans.get(lo)).is_some_and(|(a, b)| joined(a, b)) {
        lo -= 1;
    }
    while spans.get(hi).zip(spans.get(hi + 1)).is_some_and(|(a, b)| joined(a, b)) {
        hi += 1;
    }
    let run = &spans[lo..=hi];
    let has_code = run.iter().any(|s| s.font_id == Some(code_font));
    // What the run becomes: code as it was but with nothing hidden, everything else plain (in the code font where there is code, for the backticks).
    let mut shown: Vec<RichSpan> = Vec::with_capacity(run.len());
    for s in run {
        let next = if s.font_id == Some(code_font) { RichSpan { hidden: false, ..*s } } else { RichSpan { start: s.start, len: s.len, font_id: has_code.then_some(code_font), ..RichSpan::default() } };
        match shown.last_mut() {
            Some(last) if last.start + last.len == next.start && (RichSpan { start: next.start, len: next.len, ..*last }) == next => last.len += next.len,
            _ => shown.push(next),
        }
    }
    let mut out: Vec<RichSpan> = spans.iter().take(lo).copied().collect();
    out.extend(shown);
    out.extend(spans.iter().skip(hi + 1).copied());
    out
}

/// Colors the given character ranges (the mentions), each in its own color, keeping every other attribute of the spans they fall in.
pub(super) fn color_ranges(spans: Vec<RichSpan>, ranges: &[(usize, usize, Vec4)]) -> Vec<RichSpan> {
    if ranges.is_empty() {
        return spans;
    }
    let mut out = Vec::with_capacity(spans.len() + ranges.len() * 2);
    for s in spans {
        let end = s.start + s.len;
        let mut at = s.start;
        for &(from, to, color) in ranges {
            let (from, to) = (from.max(at), to.min(end));
            if from >= to {
                continue;
            }
            if from > at {
                out.push(RichSpan { start: at, len: from - at, ..s });
            }
            out.push(RichSpan { start: from, len: to - from, color: Some(color), ..s });
            at = to;
        }
        if at < end {
            out.push(RichSpan { start: at, len: end - at, ..s });
        }
    }
    out
}

impl ClientView {
    /// The files waiting to go with the next message. A picture, GIF or video is a card: its preview, and under it the name and three icon
    /// buttons (rename, spoiler, remove). Any other file is a line, its name and size, with the buttons on the right. Files belong to the
    /// channel they were added in; in another channel they are gone.
    pub(super) fn pending_row(&mut self, ui: &mut Ui<'_>, t: &Theme, gid: &str, channel: &str) {
        if self.pending_for.as_ref() != Some(&(gid.to_owned(), channel.to_owned())) {
            self.outgoing_files.clear();
            self.pending_for = None;
        }
        // Previews of files that are gone are dropped (and a rename in progress for a file that is gone ends).
        let live: HashSet<&str> = self.outgoing_files.iter().map(|f| f.key.as_str()).collect();
        self.pending_previews.retain(|k, _| live.contains(k.as_str()));
        self.pending_tried.retain(|k| live.contains(k.as_str()));
        if self.pending_renaming.is_some_and(|i| i >= self.outgoing_files.len()) {
            self.pending_renaming = None;
        }
        if self.outgoing_files.is_empty() {
            return;
        }
        let mut ask = None;
        let _row = ui.element(&ElementDesc::new().id("pending.row".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::symmetric(0, 4)).child_gap(8).clip(Clip::horizontal()).align(ChildAlignment::new(AlignX::Left, AlignY::Top)));
        for i in 0..self.outgoing_files.len() {
            self.load_pending_preview(ui, i);
            let Some(f) = self.outgoing_files.get(i) else { continue };
            let (name, size, spoiler, key) = (f.name.clone(), f.size, f.spoiler, f.key.clone());
            let kind = kind_of(&name);
            let renaming = self.pending_renaming == Some(i);
            if kind == Kind::Other {
                let _line = ui.element(&ElementDesc::new().id(format!("pending.{i}")).width(Sizing::Fixed(380.0)).height(Sizing::Fixed(40.0)).direction(Direction::LeftToRight).padding(Padding::symmetric(10, 0)).child_gap(8).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                self.icons.draw(ui, &format!("pending.{i}.kind"), Icon::Folder, t.text_muted, 18.0);
                if renaming {
                    if self.field(ui, t, &format!("pending.{i}.name"), "File name", false) {
                        ask = Some(Ask::Rename(i));
                    }
                } else {
                    let shown: String = if name.chars().count() > 34 { name.chars().take(33).chain(std::iter::once('\u{2026}')).collect() } else { name.clone() };
                    ui.text(&format!("{shown} \u{b7} {}", cryptiom_client_model::app::human_size(size)), &text(t, 13, false));
                }
                // The buttons go to the right.
                {
                    let _push = ui.element(&ElementDesc::new().id(format!("pending.{i}.push")).width(Sizing::Grow).height(Sizing::Fixed(1.0)));
                }
                if let Some(a) = self.pending_buttons(ui, t, i, spoiler, renaming) {
                    ask = Some(a);
                }
                continue;
            }
            let picture = self.pending_previews.get(&key).map(|img| {
                let (w, h) = img.size();
                let k = (PREVIEW_W / w.max(1) as f32).min(PREVIEW_H / h.max(1) as f32).min(1.0);
                (img.texture(), (w as f32 * k).round().max(1.0), (h as f32 * k).round().max(1.0))
            });
            let (mw, mh) = picture.map_or((PREVIEW_W, if kind == Kind::Video { 100.0 } else { 80.0 }), |(_, w, h)| (w, h));
            let _card = ui.element(&ElementDesc::new().id(format!("pending.{i}")).width(Sizing::Fixed(PREVIEW_W + 12.0)).height(Sizing::Fit).direction(Direction::TopToBottom).padding(Padding::all(6)).child_gap(6).background(c(t.raised)).corner_radius(CornerRadius::all(10.0)).align(ChildAlignment::new(AlignX::Center, AlignY::Top)));
            {
                // The preview. A video has no picture to show here yet, so it is a tile with a play sign. A picture marked as a spoiler is
                // blurred, as the readers will see it.
                let _media = ui.element(&ElementDesc::new().id(format!("pending.{i}.media")).width(Sizing::Fixed(mw)).height(Sizing::Fixed(mh)).corner_radius(CornerRadius::all(8.0)).background(c(t.sidebar)).clip(Clip::both()).align(ChildAlignment::center()));
                match picture {
                    Some((texture, w, h)) if spoiler => self.blurred_picture(ui, &format!("pending.{i}"), texture, w, h),
                    Some((texture, w, h)) => ui.image(&ElementDesc::new().id(format!("pending.{i}.image")).width(Sizing::Fixed(w)).height(Sizing::Fixed(h)), texture),
                    None => {
                        self.icons.draw(ui, &format!("pending.{i}.kind"), if kind == Kind::Video { Icon::PlayerPlay } else { Icon::Folder }, t.text_muted, 30.0);
                    }
                }
            }
            if renaming {
                if self.field(ui, t, &format!("pending.{i}.name"), "File name", false) {
                    ask = Some(Ask::Rename(i));
                }
            } else {
                let shown: String = if name.chars().count() > 24 { name.chars().take(23).chain(std::iter::once('\u{2026}')).collect() } else { name.clone() };
                ui.text(&shown, &text(t, 12, false));
            }
            let _buttons = ui.element(&ElementDesc::new().id(format!("pending.{i}.buttons")).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).align(ChildAlignment::new(AlignX::Center, AlignY::Center)));
            if let Some(a) = self.pending_buttons(ui, t, i, spoiler, renaming) {
                ask = Some(a);
            }
        }
        match ask {
            Some(Ask::Spoiler(i)) => {
                if let Some(f) = self.outgoing_files.get_mut(i) {
                    f.spoiler = !f.spoiler;
                }
            }
            Some(Ask::Remove(i)) => {
                self.outgoing_files.remove(i);
                self.pending_renaming = None;
            }
            Some(Ask::Rename(i)) => {
                if self.pending_renaming == Some(i) {
                    // Done: the typed name is kept if anything usable is left of it.
                    let typed = self.value(&format!("pending.{i}.name"));
                    if let (Some(name), Some(f)) = (clean_name(&typed), self.outgoing_files.get_mut(i)) {
                        f.name = name;
                    }
                    self.pending_renaming = None;
                } else if let Some(name) = self.outgoing_files.get(i).map(|f| f.name.clone()) {
                    self.set_field(&format!("pending.{i}.name"), &name);
                    self.pending_renaming = Some(i);
                }
            }
            None => {}
        }
    }

    /// The three icon buttons of a waiting file: rename (a check mark while renaming), mark as a spoiler, remove.
    fn pending_buttons(&mut self, ui: &mut Ui<'_>, t: &Theme, i: usize, spoiler: bool, renaming: bool) -> Option<Ask> {
        let mut ask = None;
        let edit = format!("pending.{i}.rename");
        if tool_button(ui, t, &mut self.icons, &edit, if renaming { Icon::Check } else { Icon::Edit }, false) {
            ask = Some(Ask::Rename(i));
        }
        if ui.hovered(&edit) {
            layout::tooltip_at(ui, t, &edit, if renaming { "Keep this name" } else { "Rename" }, "Changes the name the file is sent under.", true);
        }
        let eye = format!("pending.{i}.spoiler");
        let hot = ui.hovered(&eye);
        {
            let bg = if spoiler { t.accent } else if hot { t.hover } else { Rgba::default() };
            let _b = ui.element(&ElementDesc::new().id(eye.clone()).width(Sizing::Fixed(26.0)).height(Sizing::Fixed(26.0)).background(c(bg)).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
            self.icons.draw(ui, &format!("{eye}.icon"), if spoiler { Icon::EyeOff } else { Icon::Eye }, if spoiler { t.accent_text } else { t.text_muted }, 16.0);
        }
        if hot {
            layout::tooltip_at(ui, t, &eye, if spoiler { "Marked as a spoiler" } else { "Mark as a spoiler" }, "A spoiler is hidden until the reader chooses to see it.", true);
        }
        if ui.clicked(&eye) {
            ask = Some(Ask::Spoiler(i));
        }
        if tool_button(ui, t, &mut self.icons, &format!("pending.{i}.remove"), Icon::TrashX, true) {
            ask = Some(Ask::Remove(i));
        }
        ask
    }

    /// Makes the preview picture of a waiting picture, once: from the bytes in memory, or from the file if it is not big (read off the window thread: a frame
    /// that finds the read still going leaves it and tries again later).
    fn load_pending_preview(&mut self, ui: &mut Ui<'_>, i: usize) {
        let Some(f) = self.outgoing_files.get(i) else { return };
        if kind_of(&f.name) != Kind::Picture || self.pending_previews.contains_key(&f.key) || self.pending_tried.contains(&f.key) {
            return;
        }
        let (key, size, path, in_memory, sized) = (f.key.clone(), f.size, f.path.clone(), f.bytes.clone(), f.stat.is_none());
        let bytes = match in_memory {
            Some(b) => b,
            // The size is not known yet.
            None if !sized => return,
            None if size <= PREVIEW_READ_MAX => match self.pending_reads.remove(&key) {
                None => {
                    self.pending_reads.insert(key, crate::exec::job(move || std::fs::read(&path).ok()));
                    return;
                }
                Some(job) => match job.poll() {
                    Some(Some(b)) => b,
                    Some(None) => {
                        self.pending_tried.insert(key);
                        return;
                    }
                    None => {
                        self.pending_reads.insert(key, job);
                        return;
                    }
                },
            },
            None => return,
        };
        self.pending_tried.insert(key.clone());
        match AnimatedImage::new(&mut ui.engine(), &bytes, &key) {
            Ok(img) => {
                self.pending_previews.insert(key, img);
            }
            Err(e) => tracing::debug!(error = %e, "no preview for a waiting picture"),
        }
    }

    /// Draws the message box under `id` and says whether Enter was pressed to send (without Shift, and not to finish an input-method
    /// composition). `guild` is the server it is for, so its mentions can be colored; `None` for a direct message.
    pub(super) fn composer_box(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, placeholder: &str, guild: Option<&str>) -> bool {
        // Behind a modal nothing takes typing: a box that is not part of the modal gives up the focus before it can read keys.
        let blocked = !self.in_modal && self.modal_open();
        if blocked {
            ui.clear_focus(id);
        }
        let md = self.markdown_style(t);
        let (text_before, caret_before, was_focused) = {
            let state = self.fields.entry(id.to_owned()).or_default();
            if blocked {
                state.set_focused(false);
            }
            (state.text(), state.caret(), state.focused())
        };
        let composing = ui.text_input().composing;

        // How it is drawn: Markdown styled when the setting is on, the element being edited as source, mentions in the link color.
        let total = text_before.chars().count();
        let mut spans = if self.settings.markdown && !text_before.is_empty() { live_spans(&text_before, &md, &[], false) } else { Vec::new() };
        spans = cover(spans, total);
        if was_focused {
            spans = raw_at_caret(spans, caret_before, md.mono_font);
        }
        let mut edit_mentions: Vec<super::mentionrich::EditMention> = Vec::new();
        let mut edit_state = None;
        if let Some(g) = guild.and_then(|g| self.snapshot.guild(g)) {
            let roster = super::mentions::roster(g);
            // Each mention in the color the person has in the chat; the roster is told apart, so a name two people share is not a mention until
            // it is the one that names a single person.
            let found = cryptiom_client_model::members::find_mentions(&text_before, &roster, &super::mentions::roles(g), g.can(perm::MENTION_EVERYONE));
            let g = g.clone();
            edit_mentions = found
                .iter()
                .filter(|f| !matches!(f.target, cryptiom_client_model::members::Target::Account(_)) || cryptiom_client_model::members::accounts_named(&roster, &f.label).len() == 1)
                .filter_map(|f| Some(super::mentionrich::EditMention { from: text_before.get(..f.start)?.chars().count(), to: text_before.get(..f.end)?.chars().count(), target: f.target.clone() }))
                .collect();
            // A gradient or a glow is drawn as a name plate laid over the mention once its place is known, a letter at a time until then.
            let (ranges, looks, plated, sig) = self.edit_mention_colors(ui, &g, &format!("{id}.mentions"), id, &text_before, md.link, &edit_mentions);
            spans = color_ranges(spans, &ranges);
            edit_state = Some((g, looks, plated, sig));
        }

        let line = if md.line_height > 0 { md.line_height } else { (f32::from(md.font_size) * 1.4).round() as u16 };
        let style = TextInputStyle {
            idle: Vec4::ZERO,
            hovered: Vec4::ZERO,
            focused: Vec4::ZERO,
            disabled: Vec4::ZERO,
            border_idle: Vec4::ZERO,
            border_focused: Vec4::ZERO,
            text_color: c(t.text),
            placeholder_color: c(t.text_muted),
            caret_color: c(t.text),
            corner_radius: 0.0,
            font_id: md.regular_font,
            font_size: md.font_size,
            line_height: line,
            letter_spacing: md.letter_spacing,
            wrap_lines: true,
            min_lines: 1,
            max_lines: MAX_LINES as u16,
            ..TextInputStyle::default()
        };
        // One to three rows by what the text needs this very frame, then it scrolls inside (the engine sizes it, see `min_lines`).
        let desc = ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fit).padding(Padding::symmetric(PAD_X as u16, PAD_Y as u16));
        let scroll = self.scrolls.entry(id.to_owned()).or_default();
        let state = self.fields.entry(id.to_owned()).or_default();
        let result = ui.rich_text_edit(&desc, &style, &ScrollbarStyle::default(), state, scroll, &spans, placeholder, true);
        if let Some((g, looks, plated, sig)) = edit_state {
            let chars: Vec<char> = text_before.chars().collect();
            let label = |k: usize| edit_mentions.get(k).map(|m| chars[m.from.min(chars.len())..m.to.min(chars.len())].iter().collect::<String>()).unwrap_or_default();
            let _ = &g;
            self.edit_mention_plates(ui, &format!("{id}.mentions"), id, sig, &edit_mentions, &looks, &plated, &label, &style, &spans, Vec2::new(PAD_X as f32, PAD_Y as f32));
        }

        // Enter sends; Shift+Enter is a new line. The area has already put its own new line in; that is taken out again.
        let (enter, shift) = {
            let engine = ui.engine();
            let input = engine.input();
            (input.key_just_pressed(Key::Enter) || input.key_just_pressed(Key::NumpadEnter), input.key_down(Key::LeftShift) || input.key_down(Key::RightShift))
        };
        let send = was_focused && result.focused && enter && !shift && !composing && !blocked;
        let state = self.fields.entry(id.to_owned()).or_default();
        if send && state.text() != text_before {
            state.set_text(&text_before);
            state.set_caret(caret_before, false);
        }
        send
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bold(start: usize, len: usize) -> RichSpan {
        RichSpan { start, len, font_id: Some(1), ..RichSpan::default() }
    }

    /// The font id code is drawn in, in these tests.
    const CODE: u16 = 7;

    fn hidden(start: usize, len: usize) -> RichSpan {
        RichSpan { start, len, hidden: true, ..RichSpan::default() }
    }

    fn shape(spans: &[RichSpan]) -> Vec<(usize, usize, bool, bool)> {
        spans.iter().map(|s| (s.start, s.len, s.hidden, s.font_id.is_some())).collect()
    }

    #[test]
    fn spans_are_made_to_cover_the_text_and_never_resize_it() {
        let covered = cover(vec![RichSpan { start: 2, len: 3, size_scale: 2.0, ..RichSpan::default() }], 8);
        assert_eq!(covered.iter().map(|s| (s.start, s.len)).collect::<Vec<_>>(), [(0, 2), (2, 3), (5, 3)]);
        assert!(covered.iter().all(|s| s.size_scale == 0.0));
        assert_eq!(cover(vec![], 0), vec![]);
        assert_eq!(cover(vec![], 3).len(), 1, "no spans at all is one plain run");
    }

    #[test]
    fn the_element_under_the_caret_is_plain_source_and_the_rest_stays_rendered() {
        // "a **b** c": a, hidden "**", bold b, hidden "**", c.
        let spans = cover(vec![hidden(2, 2), bold(4, 1), hidden(5, 2)], 9);
        // The caret inside the bold word: the whole of **b** becomes one plain run, nothing else changes.
        let editing = raw_at_caret(spans.clone(), 4, CODE);
        assert_eq!(shape(&editing), [(0, 2, false, false), (2, 5, false, false), (7, 2, false, false)]);
        // Touching the opening markup counts as editing it; far away from it does not.
        assert_eq!(shape(&raw_at_caret(spans.clone(), 2, CODE))[1], (2, 5, false, false));
        assert_eq!(raw_at_caret(spans.clone(), 8, CODE), spans, "the caret in plain text changes nothing");
        assert_eq!(raw_at_caret(spans.clone(), 0, CODE), spans);
    }

    #[test]
    fn code_keeps_its_highlighting_while_its_backticks_are_shown() {
        // "```rs\nlet x\n```": the fence hidden, `let` in a keyword color, ` x` plain code, the closing fence hidden.
        let green = Vec4::new(0.0, 1.0, 0.0, 1.0);
        let code = |start, len, color| RichSpan { start, len, font_id: Some(CODE), color, ..RichSpan::default() };
        let spans = vec![hidden(0, 6), code(6, 3, Some(green)), code(9, 2, None), hidden(11, 4)];
        // The caret in the code: the backticks show (in the code font), the code is just as it was.
        let editing = raw_at_caret(spans.clone(), 7, CODE);
        assert!(editing.iter().all(|s| !s.hidden && s.font_id == Some(CODE)));
        assert_eq!(editing.iter().map(|s| s.start + s.len).max(), Some(15));
        assert!(editing.iter().any(|s| s.color == Some(green) && (s.start, s.len) == (6, 3)), "the highlighting is still there");
        assert_eq!(editing[0].color, None, "the opening backticks are plain code text");
    }

    #[test]
    fn mentions_are_colored_inside_whatever_style_they_fall_in() {
        let blue = Vec4::new(0.0, 0.0, 1.0, 1.0);
        let spans = cover(vec![bold(2, 6)], 10);
        let out = color_ranges(spans, &[(1, 4, blue)]);
        assert_eq!(out.iter().map(|s| (s.start, s.len, s.color.is_some(), s.font_id.is_some())).collect::<Vec<_>>(), [(0, 1, false, false), (1, 1, true, false), (2, 2, true, true), (4, 4, false, true), (8, 2, false, false)]);
        assert_eq!(out.iter().map(|s| s.len).sum::<usize>(), 10, "still covers every character exactly once");
    }
}

#[cfg(test)]
mod pending_tests {
    use super::*;

    #[test]
    fn a_waiting_file_is_shown_by_what_it_is_and_a_new_name_is_only_a_name() {
        assert!(kind_of("photo.PNG") == Kind::Picture && kind_of("anim.gif") == Kind::Picture);
        assert!(kind_of("clip.mp4") == Kind::Video && kind_of("clip.webm") == Kind::Video);
        assert!(kind_of("notes.txt") == Kind::Other && kind_of("noextension") == Kind::Other);
        assert_eq!(clean_name("  holiday.mp4 ").as_deref(), Some("holiday.mp4"));
        assert_eq!(clean_name("../../etc/passwd").as_deref(), Some("passwd"), "no folders");
        assert_eq!(clean_name("C:\\x\\evil.exe").as_deref(), Some("evil.exe"));
        assert_eq!(clean_name("a\nb\u{7}.txt").as_deref(), Some("ab.txt"), "no control characters");
        assert_eq!(clean_name("   "), None);
        assert_eq!(clean_name(&"x".repeat(300)).map(|n| n.len()), Some(120));
        assert_ne!(next_key(), next_key());
    }
}

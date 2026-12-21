//! The search drop-over: what is found as someone types.

use super::*;

/// The panel is twice as solid as the others when the interface is made see-through (it has text to read over whatever is behind it).
fn more_opaque(mut color: Rgba) -> Rgba {
    color[3] = (color[3] * 2.0).min(1.0);
    color
}

impl ClientView {
    /// The one-stop search. It covers the rail and the sidebar below its own box, hiding them.
    pub(super) fn search_dropover(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let mut floating = Floating::new(FloatTarget::Element("left".into()));
        floating.element_attach_point = AttachPoint::LeftTop;
        floating.parent_attach_point = AttachPoint::LeftTop;
        floating.z_index = UiLayer::Dropdown.z(100);
        let _panel = ui.element(
            &ElementDesc::new()
                .id("search.panel".into())
                .width(Sizing::Fixed(RAIL_W + SIDEBAR_W))
                .height(Sizing::Grow)
                .direction(Direction::TopToBottom)
                .background(c(more_opaque(t.sidebar)))
                .padding(Padding::all(12))
                .child_gap(8)
                .floating(Some(floating)),
        );
        let (tags, suggestions, results, cursor) = {
            let Some(s) = self.shell.search.as_ref() else { return };
            (s.composer.tags.clone(), s.suggestions.clone(), s.results.clone(), s.cursor)
        };
        // One line: the way out at the top left (Escape and a click elsewhere also close it), the chips, then the field.
        let top = ui.element(&ElementDesc::new().id("search.top".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
        {
            let hot = ui.hovered("search.close");
            {
                let _close = ui.element(&ElementDesc::new().id("search.close".into()).width(Sizing::Fixed(28.0)).height(Sizing::Fixed(28.0)).background(c(if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(14.0)).align(ChildAlignment::center()).cursor(HAND));
                self.icons.draw(ui, "search.close.icon", Icon::X, t.text, 16.0);
            }
            if ui.clicked("search.close") {
                self.act(Action::CloseSearch);
                return;
            }
        }
        for (i, tag) in tags.iter().enumerate() {
            let id = format!("search.chip.{i}");
            {
                let _chip = ui.element(&ElementDesc::new().id(id.clone()).height(Sizing::Fixed(24.0)).padding(Padding::symmetric(8, 0)).background(c(t.accent)).corner_radius(CornerRadius::all(12.0)).align(ChildAlignment::center()));
                ui.text(&format!("{}  x", tag.label()), &TextStyle { color: c(t.accent_text), font_size: 13, ..TextStyle::default() });
            }
            if ui.clicked(&id) {
                self.act(Action::SearchRemoveChip(i));
                return;
            }
        }
        let input = self.inputs.input.get_or_insert_with(|| {
            let mut s = TextEditState::new();
            s.set_focused(true);
            s
        });
        let style = TextInputStyle { idle: c(t.raised), hovered: c(t.raised), focused: c(t.raised), text_color: c(t.text), placeholder_color: c(t.text_muted), border_idle: c(t.divider), border_focused: c(t.accent), caret_color: c(t.text), ..TextInputStyle::default() };
        let res = ui.text_field(&ElementDesc::new().id("search.input".into()).width(Sizing::Grow).height(Sizing::Fixed(36.0)).padding(Padding::symmetric(10, 8)), &style, input, "Search messages and servers   (# channels, @ people)", true);
        drop(top);
        let typed = input.text();
        let empty_before = typed.is_empty();
        if res.changed {
            self.act(Action::SearchSetText(typed.clone()));
            // The model may have turned the text into a chip; mirror what it kept.
            let kept = self.shell.search.as_ref().map(|s| s.composer.text.clone()).unwrap_or_default();
            if kept != typed
                && let Some(i) = self.inputs.input.as_mut()
            {
                i.set_text(&kept);
            }
        }
        let (up, down, back) = {
            let engine = ui.engine();
            let keys = engine.input();
            (keys.key_just_pressed(Key::Up), keys.key_just_pressed(Key::Down), keys.key_just_pressed(Key::Backspace))
        };
        let enter = res.submitted;
        if up {
            self.act(Action::SearchMove(-1));
        }
        if down {
            self.act(Action::SearchMove(1));
        }
        if enter {
            self.act(Action::SearchCommit);
            let kept = self.shell.search.as_ref().map(|s| s.composer.text.clone()).unwrap_or_default();
            if let Some(i) = self.inputs.input.as_mut() {
                i.set_text(&kept);
            }
            return;
        }
        if back && empty_before && !tags.is_empty() {
            self.act(Action::SearchBackspace);
        }
        // Suggestions, then results, one list; `cursor` runs across both.
        let _list = ui.element(&ElementDesc::new().id("search.list".into()).width(Sizing::Grow).height(Sizing::Grow).direction(Direction::TopToBottom).child_gap(2).clip(Clip::vertical()));
        for (i, s) in suggestions.iter().enumerate() {
            let label = match s {
                Suggestion::TagKey { label, .. } => format!("{label}..."),
                Suggestion::TagValue(tag) => tag.label(),
            };
            if list_row(ui, t, &format!("search.sug.{i}"), &label, cursor == i) {
                self.act(Action::SearchAccept(i));
                return;
            }
        }
        let mut last: Option<HitKind> = None;
        for (i, h) in results.iter().enumerate() {
            if last != Some(h.kind) {
                last = Some(h.kind);
                ui.text(kind_heading(h.kind), &text(t, 12, true));
            }
            let sel = cursor == suggestions.len() + i;
            if hit_row(ui, t, &format!("search.hit.{i}"), h, sel) {
                self.act(Action::SearchPick(i));
                return;
            }
        }
        let typed = self.shell.search.as_ref().map(|s| s.composer.text.trim().to_owned()).unwrap_or_default();
        // `@name` can also start a conversation with someone not in the list yet.
        if let Some(name) = typed.strip_prefix('@').map(str::trim).filter(|n| !n.is_empty() && !n.contains(':'))
            && list_row(ui, t, "search.start-dm", &format!("Message @{name}"), false)
        {
            self.cmd(Command::StartDm { handle: name.to_owned() });
            return;
        }
        if results.is_empty() && suggestions.is_empty() {
            if typed.is_empty() {
                ui.text("Type to search the messages you have and servers by name.", &text(t, 13, true));
                ui.text("# finds a channel, @ finds a person. server:, user: and in: narrow messages down.", &text(t, 12, true));
            } else {
                ui.text(&format!("No messages or servers match \"{typed}\"."), &text(t, 13, true));
            }
        }
    }
}

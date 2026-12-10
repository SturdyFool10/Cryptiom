//! The notification cards: top right of the window under the title bar, newest on top, each with a strip down its left edge in the color of its severity, its
//! heading (with a count when identical ones were folded together), a close button, the message, a bar for progress or a spinner, buttons, and a thin bar along the
//! bottom that runs down with its time. What is shown comes from [`cryptiom_notify`] (see its docs for posting and stacking); this only draws it.
//!
//! The old line of text that sat in whatever page was open (and said what the last thing done said) is gone: [`ClientView::notify`] posts there instead.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use cryptiom_notify::{Display, Severity};

use cryptiom_constants::frontend::ui::view::toasts::{FADE_OUT, MARGIN, PADDING, WIDTH};

use super::*;

/// A color with its own opacity multiplied by `fade`.
fn faded(color: Rgba, fade: f32) -> Vec4 {
    Vec4::new(color[0], color[1], color[2], color[3] * fade)
}

fn severity_color(t: &Theme, severity: Severity) -> Rgba {
    match severity {
        Severity::Log => t.text_muted,
        Severity::Info => t.info,
        Severity::Warn => t.warning,
        Severity::Error => t.danger,
    }
}

/// Seconds since the first card was drawn, for the spinner's movement.
fn clock() -> f32 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs_f32()
}

/// How serious a line that was written as plain words is, by what it says: a failure says so, the rest is information. For the places that have only a text.
pub(super) fn classify(text: &str) -> Severity {
    let lower = text.to_lowercase();
    if ["could not", "cannot", "can't", "couldn't", "failed", "refused", "unable", "no longer", "not allowed", "error"].iter().any(|w| lower.contains(w)) { Severity::Error } else { Severity::Info }
}

impl ClientView {
    /// Posts a notification from the interface: it shows as a card top right, and is also in the log.
    pub(super) fn notify(&mut self, severity: Severity, text: impl Into<String>) {
        cryptiom_notify::emit(severity, "app", text);
    }

    /// Posts a line of plain words, its severity judged by [`classify`].
    pub(super) fn say(&mut self, text: impl Into<String>) {
        let text = text.into();
        let severity = classify(&text);
        self.notify(severity, text);
    }

    /// Draws the cards. Call it last in a frame, so they are over everything else.
    pub(super) fn toasts(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        let cards = cryptiom_notify::visible(&Display { fade_out: FADE_OUT });
        if cards.is_empty() {
            return;
        }
        // The expiry bars, fades and spinners move: frames keep coming while any card is up.
        ui.engine().request_redraw_after(Duration::from_millis(33));
        let mut at = Floating::new(FloatTarget::Root);
        at.element_attach_point = AttachPoint::RightTop;
        at.parent_attach_point = AttachPoint::RightTop;
        at.offset = Vec2::new(-MARGIN, chrome::BAR_HEIGHT + MARGIN * 0.5);
        at.z_index = UiLayer::Modal.z(100);
        let _stack = ui.element(&ElementDesc::new().id("toasts".into()).width(Sizing::Fixed(WIDTH)).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(8).floating(Some(at)));
        let mut dismissed = Vec::new();
        for card in &cards {
            let accent = severity_color(t, card.severity);
            let fade = card.opacity.clamp(0.0, 1.0);
            let id = format!("toast.{}", card.id);
            let _card = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).background(faded(t.raised, 0.97 * fade)).corner_radius(CornerRadius::all(10.0)).border(Border::all(faded(t.divider, fade), 1)));
            // The severity strip, inset so it never touches the card's rounded corners or border.
            {
                let _gutter = ui.element(&ElementDesc::new().width(Sizing::Fit).height(Sizing::Grow).padding(Padding { left: 7, right: 0, top: 9, bottom: 9 }));
                drop(ui.element(&ElementDesc::new().width(Sizing::Fixed(3.0)).height(Sizing::Grow).background(faded(accent, fade)).corner_radius(CornerRadius::all(1.5))));
            }
            let _content = ui.element(&ElementDesc::new().width(Sizing::Grow).height(Sizing::Fit).direction(Direction::TopToBottom).child_gap(6).padding(Padding::all(PADDING)));
            {
                let _header = ui.element(&ElementDesc::new().width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
                let heading = if card.count > 1 { format!("{} ×{}", card.severity.name(), card.count) } else { card.severity.name().to_owned() };
                ui.text(&heading, &TextStyle { color: faded(accent, fade), font_size: 12, ..TextStyle::default() });
                {
                    let _fill = ui.element(&ElementDesc::new().width(Sizing::Grow).height(Sizing::Fixed(1.0)));
                }
                let close = format!("{id}.close");
                let hot = ui.hovered(&close);
                {
                    let _close = ui.element(&ElementDesc::new().id(close.clone()).width(Sizing::Fixed(22.0)).height(Sizing::Fixed(22.0)).background(faded(t.hover, if hot { fade } else { 0.0 })).corner_radius(CornerRadius::all(6.0)).align(ChildAlignment::center()).cursor(HAND));
                    self.icons.draw(ui, &format!("{close}.icon"), Icon::X, [t.text_muted[0], t.text_muted[1], t.text_muted[2], t.text_muted[3] * fade], 14.0);
                }
                if ui.clicked(&close) {
                    dismissed.push(card.id);
                }
            }
            ui.text(&card.message, &TextStyle { color: faded(t.text, fade), font_size: 14, ..TextStyle::default() });
            // A bar for progress, or a moving piece for work with no end in sight.
            if card.progress.is_some() || card.spinner {
                let _track = ui.element(&ElementDesc::new().id(format!("{id}.progress")).width(Sizing::Grow).height(Sizing::Fixed(4.0)).direction(Direction::LeftToRight).background(faded(t.divider, fade)).corner_radius(CornerRadius::all(2.0)));
                match card.progress {
                    Some(done) => drop(ui.element(&ElementDesc::new().width(Sizing::Percent(done.clamp(0.0, 1.0))).height(Sizing::Grow).background(faded(accent, fade)).corner_radius(CornerRadius::all(2.0)))),
                    None => {
                        let lead = (clock() * 0.9).fract() * 0.7;
                        drop(ui.element(&ElementDesc::new().width(Sizing::Percent(lead)).height(Sizing::Grow)));
                        drop(ui.element(&ElementDesc::new().width(Sizing::Percent(0.3)).height(Sizing::Grow).background(faded(accent, fade)).corner_radius(CornerRadius::all(2.0))));
                    }
                }
            }
            if !card.actions.is_empty() {
                let _actions = ui.element(&ElementDesc::new().width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(8));
                for (n, action) in card.actions.iter().enumerate() {
                    if button(ui, t, &format!("{id}.act.{n}"), &action.label, !action.danger) {
                        (action.callback)();
                        dismissed.push(card.id);
                    }
                }
            }
            // The time left, running down along the bottom.
            {
                let _track = ui.element(&ElementDesc::new().width(Sizing::Grow).height(Sizing::Fixed(3.0)).direction(Direction::LeftToRight).background(faded(t.divider, 0.5 * fade)).corner_radius(CornerRadius::all(1.5)));
                drop(ui.element(&ElementDesc::new().width(Sizing::Percent(card.remaining.clamp(0.0, 1.0))).height(Sizing::Grow).background(faded(accent, 0.8 * fade)).corner_radius(CornerRadius::all(1.5))));
            }
        }
        for id in dismissed {
            cryptiom_notify::dismiss(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_words_are_judged_by_what_they_say() {
        assert_eq!(classify("Could not open the file chooser: no portal"), Severity::Error);
        assert_eq!(classify("That message is no longer here."), Severity::Error);
        assert_eq!(classify("Server profile saved."), Severity::Info);
        assert_eq!(classify("Saved the theme to /home/x/themes/a.json"), Severity::Info);
    }
}

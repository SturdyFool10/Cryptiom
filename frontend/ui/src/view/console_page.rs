//! Settings > Console: what the program has logged, stacked like a browser's console (see `cryptiom-console`).

use cryptiom_console::{Level, Row};

use super::*;

/// The newest this many rows are drawn; the rest are kept but not laid out.
const DRAWN_ROWS: usize = 400;

fn level_color(level: Level) -> Rgba {
    match level {
        Level::Trace => [0.70, 0.45, 0.85, 1.0],
        Level::Debug => [0.40, 0.60, 0.95, 1.0],
        Level::Info => [0.30, 0.75, 0.45, 1.0],
        Level::Warn => [0.95, 0.75, 0.20, 1.0],
        Level::Error => [0.95, 0.30, 0.30, 1.0],
    }
}

impl ClientView {
    pub(super) fn console_page(&mut self, ui: &mut Ui<'_>, t: &Theme) {
        ui.text("Console", &text(t, 26, false));
        ui.text("What Cryptiom has logged since it started. Lines that are the same place, message and level are stacked with a count; so is a run of up to ten lines that repeats.", &text(t, 13, true));
        {
            let _bar = ui.element(&ElementDesc::new().id("console.bar".into()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).child_gap(6).align(ChildAlignment::new(AlignX::Left, AlignY::Center)));
            for (i, level) in Level::ALL.into_iter().enumerate() {
                if button(ui, t, &format!("console.level.{i}"), level.name(), self.console_levels[i]) {
                    self.console_levels[i] = !self.console_levels[i];
                }
            }
            if button(ui, t, "console.clear", "Clear", false) {
                cryptiom_console::console().clear();
                self.console_open.clear();
            }
        }
        let shown: Vec<Row> = {
            let console = cryptiom_console::console();
            let rows = console.rows();
            let keep: Vec<&Row> = rows.iter().filter(|r| r.pattern.iter().any(|l| self.console_levels[Level::ALL.iter().position(|x| *x == l.level).unwrap_or(2)])).collect();
            keep[keep.len().saturating_sub(DRAWN_ROWS)..].iter().map(|r| (*r).clone()).collect()
        };
        // A scrolling list that follows the newest line until it is scrolled away from.
        ui.set_scroll_follow_end("console.list", true);
        let _list = ui.element(&ElementDesc::new().id("console.list".into()).width(Sizing::Grow).height(Sizing::Fixed((ui.viewport_size().y - 220.0).max(160.0))).direction(Direction::TopToBottom).padding(Padding::all(8)).child_gap(2).background(c(t.raised)).corner_radius(CornerRadius::all(8.0)).clip(Clip::vertical()));
        if shown.is_empty() {
            ui.text("Nothing logged at the levels chosen.", &text(t, 13, true));
        }
        for row in &shown {
            self.console_row(ui, t, row);
        }
        // New lines arrive on their own: the page is looked at again soon.
        ui.engine().request_redraw_after(std::time::Duration::from_millis(250));
    }

    fn console_row(&mut self, ui: &mut Ui<'_>, t: &Theme, row: &Row) {
        let id = format!("console.row.{}", row.first().id);
        if row.pattern.len() == 1 {
            self.console_line(ui, t, &id, row.first(), row.count, 0);
            return;
        }
        // A group: its header says how many lines repeat and how many times; opened, it shows the lines.
        let open = self.console_open.contains(&row.first().id);
        let hot = ui.hovered(&id);
        {
            let _h = ui.element(&ElementDesc::new().id(id.clone()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding::symmetric(4, 2)).child_gap(8).background(c(if hot { t.hover } else { Rgba::default() })).corner_radius(CornerRadius::all(4.0)).align(ChildAlignment::new(AlignX::Left, AlignY::Center)).cursor(HAND));
            self.icons.draw(ui, &format!("{id}.chevron"), if open { Icon::ChevronDown } else { Icon::ChevronRight }, t.text_muted, 14.0);
            ui.text(&format!("{} lines, repeated", row.pattern.len()), &TextStyle { color: c(level_color(row.level())), font_size: 13, ..TextStyle::default() });
            self.console_badge(ui, t, &format!("{id}.count"), row.count);
        }
        if ui.clicked(&id) && !self.console_open.remove(&row.first().id) {
            self.console_open.insert(row.first().id);
        }
        if open {
            for line in &row.pattern {
                self.console_line(ui, t, &format!("{id}.{}", line.id), line, 1, 22);
            }
        }
    }

    /// One line: its level in color, where it came from, what it said, and how many times if more than once.
    fn console_line(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, line: &cryptiom_console::Line, count: u32, indent: u16) {
        let _row = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Grow).height(Sizing::Fit).direction(Direction::LeftToRight).padding(Padding { left: indent + 4, right: 4, top: 2, bottom: 2 }).child_gap(8).align(ChildAlignment::new(AlignX::Left, AlignY::Top)));
        if count > 1 {
            self.console_badge(ui, t, &format!("{id}.count"), count);
        }
        ui.text(line.level.name(), &TextStyle { color: c(level_color(line.level)), font_size: 12, ..TextStyle::default() });
        ui.text(&format!("[{}]", line.place), &text(t, 12, true));
        {
            let _msg = ui.element(&ElementDesc::new().id(format!("{id}.message")).width(Sizing::Grow).height(Sizing::Fit));
            ui.text(&line.message, &text(t, 12, false));
        }
    }

    fn console_badge(&mut self, ui: &mut Ui<'_>, t: &Theme, id: &str, count: u32) {
        let _b = ui.element(&ElementDesc::new().id(id.to_owned()).width(Sizing::Fit).height(Sizing::Fixed(16.0)).padding(Padding::symmetric(6, 0)).background(c(t.accent)).corner_radius(CornerRadius::all(8.0)).align(ChildAlignment::center()));
        ui.text(&count.to_string(), &TextStyle { color: c(t.accent_text), font_size: 11, ..TextStyle::default() });
    }
}

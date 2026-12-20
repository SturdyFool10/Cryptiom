//! The console: what the program has logged, kept in memory for the settings page that shows it, and stacked the way a browser's console does it.
//!
//! Stacking looks at three things of a line: where it came from, what it said and how serious it was. When the time is the only thing that differs, two lines are the
//! same line. Unlike a browser, which stacks only a line that repeats at once, a run of up to [`LONGEST_PATTERN`] different lines that repeats (A B C A B C A B C) is
//! stacked too, as one group with a count.
//!
//! Lines are stacked as they arrive, a few comparisons each, so the console costs nothing to keep up and nothing to draw beyond the rows that are on screen.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::SystemTime;

/// The longest run of lines that is stacked as one repeating group.
pub const LONGEST_PATTERN: usize = 10;

/// How many rows are kept; the oldest go first.
pub const KEEP_ROWS: usize = 4000;

/// How serious a line is, the least first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    pub const ALL: [Level; 5] = [Level::Trace, Level::Debug, Level::Info, Level::Warn, Level::Error];

    pub fn name(self) -> &'static str {
        match self {
            Level::Trace => "TRACE",
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        }
    }
}

/// One line that was logged.
#[derive(Clone, Debug)]
pub struct Line {
    /// Counts up from 1 over the whole run of the program.
    pub id: u64,
    pub level: Level,
    /// Where it came from: the file and line.
    pub place: String,
    pub message: String,
    pub time: SystemTime,
}

impl Line {
    /// Whether two lines are the same line for stacking: the time and the number do not count.
    fn same(&self, other: &Line) -> bool {
        self.level == other.level && self.place == other.place && self.message == other.message
    }
}

/// A stack of lines: a run of one to [`LONGEST_PATTERN`] lines (`pattern`, as first logged) repeated `count` times. A line that came once is a stack of one line, once.
#[derive(Clone, Debug)]
pub struct Row {
    pub pattern: Vec<Line>,
    pub count: u32,
    /// The time of the newest line in the stack.
    pub last: SystemTime,
    /// Lines of the next repetition that have arrived so far (fewer than the pattern's length); they are part of the stack once the repetition is whole.
    partial: Vec<Line>,
}

impl Row {
    fn single(line: Line) -> Self {
        let last = line.time;
        Self { pattern: vec![line], count: 1, last, partial: Vec::new() }
    }

    /// The first line of the stack: the one its row is known by.
    pub fn first(&self) -> &Line {
        &self.pattern[0]
    }

    /// Whether this is one line, once.
    fn is_plain(&self) -> bool {
        self.count == 1 && self.pattern.len() == 1
    }

    /// The most serious level in the stack.
    pub fn level(&self) -> Level {
        self.pattern.iter().map(|l| l.level).max().unwrap_or(Level::Info)
    }
}

/// Lines being stacked as they arrive.
#[derive(Default)]
pub struct Stack {
    rows: VecDeque<Row>,
    next_id: u64,
    /// Changes whenever the rows do.
    version: u64,
}

impl Stack {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn rows(&self) -> &VecDeque<Row> {
        &self.rows
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn clear(&mut self) {
        self.rows.clear();
        self.version += 1;
    }

    /// Adds a line and stacks it.
    pub fn push(&mut self, level: Level, place: String, message: String, time: SystemTime) {
        self.next_id += 1;
        self.version += 1;
        let line = Line { id: self.next_id, level, place, message, time };
        // The stack being written to takes the line if it is the next one of its pattern.
        if let Some(last) = self.rows.back_mut() {
            let n = last.pattern.len();
            if last.count > 1 || n > 1 {
                let at = last.partial.len();
                if last.pattern[at].same(&line) {
                    last.last = line.time;
                    last.partial.push(line);
                    if last.partial.len() == n {
                        last.partial.clear();
                        last.count += 1;
                    }
                    return;
                }
                // The pattern broke part of the way through a repetition: the lines of that repetition stand alone from here.
                let loose = std::mem::take(&mut last.partial);
                for l in loose {
                    self.rows.push_back(Row::single(l));
                }
            }
        }
        self.rows.push_back(Row::single(line));
        self.stack_the_tail();
        while self.rows.len() > KEEP_ROWS {
            self.rows.pop_front();
        }
    }

    /// Looks at the lines at the end that are not in a stack yet: if they end with the same run of lines twice over, the two are made one stack of two, and a run that
    /// repeats the stack just before it joins that stack.
    fn stack_the_tail(&mut self) {
        let plain = self.rows.iter().rev().take_while(|r| r.is_plain()).count();
        let total = self.rows.len();
        // A run that repeats the stack before the plain lines.
        if plain < total {
            let before = &self.rows[total - plain - 1];
            let n = before.pattern.len();
            if before.partial.is_empty() && n > 1 && plain == n && (0..n).all(|i| before.pattern[i].same(&self.rows[total - n + i].pattern[0])) {
                let last = self.rows[total - 1].first().time;
                self.rows.truncate(total - n);
                if let Some(before) = self.rows.back_mut() {
                    before.count += 1;
                    before.last = last;
                }
                return;
            }
        }
        for m in 1..=LONGEST_PATTERN.min(plain / 2) {
            let (a, b) = (total - 2 * m, total - m);
            if (0..m).all(|i| self.rows[a + i].first().same(self.rows[b + i].first())) {
                let last = self.rows[total - 1].first().time;
                let pattern: Vec<Line> = (0..m).map(|i| self.rows[a + i].first().clone()).collect();
                self.rows.truncate(a);
                self.rows.push_back(Row { pattern, count: 2, last, partial: Vec::new() });
                return;
            }
        }
    }
}

static CONSOLE: OnceLock<Mutex<Stack>> = OnceLock::new();

/// The program's console. (A poisoned lock is carried on with: a console that stops would hide the very thing that went wrong.)
pub fn console() -> MutexGuard<'static, Stack> {
    CONSOLE.get_or_init(|| Mutex::new(Stack::new())).lock().unwrap_or_else(|e| e.into_inner())
}

/// Logs a line to the program's console.
pub fn log(level: Level, place: String, message: String) {
    console().push(level, place, message, SystemTime::now());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(stack: &mut Stack, lines: &[&str]) {
        for l in lines {
            stack.push(Level::Info, "a.rs:1".into(), (*l).into(), SystemTime::now());
        }
    }

    fn shape(stack: &Stack) -> Vec<(String, u32)> {
        stack.rows().iter().map(|r| (r.pattern.iter().map(|l| l.message.as_str()).collect::<Vec<_>>().join(""), r.count)).collect()
    }

    #[test]
    fn one_line_repeated_is_stacked_as_a_browser_does() {
        let mut s = Stack::new();
        feed(&mut s, &["a", "a", "a", "b", "a"]);
        assert_eq!(shape(&s), [("a".into(), 3), ("b".into(), 1), ("a".into(), 1)]);
    }

    #[test]
    fn a_run_of_different_lines_that_repeats_is_one_stack() {
        let mut s = Stack::new();
        feed(&mut s, &["a", "b", "c", "a", "b", "c", "a", "b", "c", "x"]);
        assert_eq!(shape(&s), [("abc".into(), 3), ("x".into(), 1)]);
    }

    #[test]
    fn a_repetition_cut_short_stands_alone_and_the_stack_keeps_its_count() {
        let mut s = Stack::new();
        feed(&mut s, &["a", "b", "a", "b", "a", "x"]);
        assert_eq!(shape(&s), [("ab".into(), 2), ("a".into(), 1), ("x".into(), 1)]);
    }

    #[test]
    fn a_stack_that_starts_again_after_a_break_joins_the_stack_before() {
        let mut s = Stack::new();
        feed(&mut s, &["a", "b", "a", "b", "x", "a", "b"]);
        // The second run is not next to the stack (x is between), so it stands alone until it is twice.
        assert_eq!(shape(&s), [("ab".into(), 2), ("x".into(), 1), ("a".into(), 1), ("b".into(), 1)]);
        let mut s = Stack::new();
        feed(&mut s, &["a", "b", "a", "b"]);
        feed(&mut s, &["a", "b"]);
        assert_eq!(shape(&s), [("ab".into(), 3)]);
    }

    #[test]
    fn patterns_up_to_ten_lines_long_are_found_and_longer_ones_are_not() {
        let ten: Vec<String> = (0..10).map(|i| format!("l{i}")).collect();
        let mut s = Stack::new();
        for _ in 0..3 {
            for l in &ten {
                s.push(Level::Info, "a.rs:1".into(), l.clone(), SystemTime::now());
            }
        }
        assert_eq!(s.rows().len(), 1);
        assert_eq!((s.rows()[0].pattern.len(), s.rows()[0].count), (10, 3));
        let eleven: Vec<String> = (0..11).map(|i| format!("l{i}")).collect();
        let mut s = Stack::new();
        for _ in 0..2 {
            for l in &eleven {
                s.push(Level::Info, "a.rs:1".into(), l.clone(), SystemTime::now());
            }
        }
        assert_eq!(s.rows().len(), 22);
    }

    #[test]
    fn only_the_place_the_message_and_the_level_make_lines_the_same() {
        let mut s = Stack::new();
        let t = SystemTime::now();
        s.push(Level::Info, "a.rs:1".into(), "m".into(), t);
        s.push(Level::Info, "a.rs:1".into(), "m".into(), t + std::time::Duration::from_secs(9));
        s.push(Level::Warn, "a.rs:1".into(), "m".into(), t);
        s.push(Level::Warn, "b.rs:2".into(), "m".into(), t);
        assert_eq!(s.rows().len(), 3);
        assert_eq!(s.rows()[0].count, 2);
    }

    #[test]
    fn the_oldest_rows_are_let_go_of() {
        let mut s = Stack::new();
        for i in 0..KEEP_ROWS + 50 {
            s.push(Level::Info, "a.rs:1".into(), format!("line {i}"), SystemTime::now());
        }
        assert_eq!(s.rows().len(), KEEP_ROWS);
        assert_eq!(s.rows()[0].first().message, "line 50");
    }
}

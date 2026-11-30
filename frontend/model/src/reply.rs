//! The line a reply shows of the message it answers.
//!
//! One line, of inline formatting only: links, bold, italic, strikethrough and the like stay formatted, but nothing that would put
//! content on a line of its own is shown (headings, lists, quotes, code blocks, tables, pictures and other media), and a spoiler stays
//! hidden. What it shows is the message's own first line, never more than [`MAX_CHARS`] characters of it.

use crate::spoiler;

/// The most characters of the answered message that a reply shows.
pub const MAX_CHARS: usize = 120;

/// What is left of `text` to show in a reply: its first line with the markers of block content taken off, pictures and spoilers removed,
/// and cut to [`MAX_CHARS`]. The result is Markdown for inline parsing. Empty when nothing of it can be shown (a picture alone).
pub fn snippet(text: &str) -> String {
    let hidden = spoiler::hide(text);
    // The first line that says anything, skipping the lines of a code block's fence.
    let mut line = hidden.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with("```") && !l.starts_with("~~~")).unwrap_or_default().to_owned();
    line = strip_block_marker(&line).to_owned();
    line = without_pictures(&line);
    let line = line.trim();
    if line.chars().count() > MAX_CHARS {
        let cut: String = line.chars().take(MAX_CHARS).collect();
        // Never end in the middle of a marker, which would leave `**` or `[` open.
        format!("{}\u{2026}", cut.trim_end_matches(['*', '_', '~', '`', '[', '!', '\\']).trim_end())
    } else {
        line.to_owned()
    }
}

/// `line` without a heading's `#`s, a quote's `>`, a list's bullet or number, or a task's box.
fn strip_block_marker(line: &str) -> &str {
    let mut rest = line;
    loop {
        let t = rest.trim_start();
        let next = if let Some(r) = t.strip_prefix('>') {
            r
        } else if t.starts_with('#') {
            t.trim_start_matches('#')
        } else if let Some(r) = t.strip_prefix("- ").or_else(|| t.strip_prefix("* ")).or_else(|| t.strip_prefix("+ ")) {
            r
        } else if let Some((digits, after)) = t.split_once(". ").filter(|(d, _)| !d.is_empty() && d.len() <= 9 && d.bytes().all(|b| b.is_ascii_digit())) {
            let _ = digits;
            after
        } else if let Some(r) = t.strip_prefix("[ ] ").or_else(|| t.strip_prefix("[x] ")).or_else(|| t.strip_prefix("[X] ")) {
            r
        } else {
            return t;
        };
        rest = next;
    }
}

/// `line` with each `![alt](address)` taken out: media is not shown in a reply.
fn without_pictures(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(at) = rest.find("![") {
        out.push_str(rest.get(..at).unwrap_or_default());
        let after = rest.get(at + 2..).unwrap_or_default();
        // `![alt](address)`: skip to the closing parenthesis of the address, if the shape is right.
        let skip = after.find("](").and_then(|close| after.get(close + 2..).and_then(|address| address.find(')')).map(|end| close + 2 + end + 1));
        match skip {
            Some(skip) => rest = after.get(skip..).unwrap_or_default(),
            None => {
                out.push_str("![");
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_formatting_and_links_are_kept() {
        assert_eq!(snippet("**bold** and *italic* and ~~gone~~ and [a link](https://example.com)"), "**bold** and *italic* and ~~gone~~ and [a link](https://example.com)");
        assert_eq!(snippet("plain"), "plain");
    }

    #[test]
    fn only_the_first_line_is_shown_and_block_markers_come_off() {
        assert_eq!(snippet("first\nsecond"), "first");
        assert_eq!(snippet("# A heading\nbody"), "A heading");
        assert_eq!(snippet("> quoted *text*"), "quoted *text*");
        assert_eq!(snippet("- an item"), "an item");
        assert_eq!(snippet("12. numbered"), "numbered");
        assert_eq!(snippet("- [x] done thing"), "done thing");
        assert_eq!(snippet("> - nested"), "nested");
    }

    #[test]
    fn code_blocks_and_pictures_are_not_shown() {
        assert_eq!(snippet("```rust\nfn main() {}\n```"), "fn main() {}", "the fence line is skipped, not the code");
        assert_eq!(snippet("![a cat](https://example.com/cat.png)"), "");
        assert_eq!(snippet("look ![a cat](https://example.com/cat.png) at this"), "look  at this");
        assert_eq!(snippet("broken ![ not a picture"), "broken ![ not a picture");
    }

    #[test]
    fn a_spoiler_stays_hidden_in_a_reply() {
        let s = snippet("the answer is ||forty-two||");
        assert!(s.starts_with("the answer is ") && !s.contains("forty") && !s.contains("||"), "{s}");
    }

    #[test]
    fn a_long_line_is_cut_without_leaving_a_marker_open() {
        let long = format!("{} **bold**", "word ".repeat(40));
        let s = snippet(&long);
        assert!(s.chars().count() <= MAX_CHARS + 1 && s.ends_with('\u{2026}'));
        let tail = snippet(&format!("{}**", "x".repeat(MAX_CHARS)));
        assert!(!tail.trim_end_matches('\u{2026}').ends_with('*'), "{tail}");
        assert_eq!(snippet(""), "");
        assert_eq!(snippet("\n\n   \n"), "");
    }
}

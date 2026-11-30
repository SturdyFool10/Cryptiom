//! Spoilers: `||text||` hides `text` until it is clicked, the way chat apps do it. Markdown has no such thing, so a message is rewritten
//! before it is drawn: each spoiler becomes a link whose text is a bar of blocks while hidden (and the text itself once opened, so it
//! can be hidden again), pointing at [`SCHEME`] plus the spoiler's number. The window turns a click on such a link into a toggle.
//!
//! Spoilers are not looked for inside code (inline or fenced), a spoiler does not cross a blank line, and `\||` is a literal pair of bars.

use std::collections::HashSet;

/// What the link of spoiler number `n` points at: `cryptiom-spoiler:n`.
pub const SCHEME: &str = "cryptiom-spoiler:";

/// The longest bar drawn for a hidden spoiler, so a long secret does not give away its length or fill the screen.
const BAR_MAX: usize = 14;
const HIDDEN_GLYPH: char = '\u{2592}';

/// A message ready to draw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rewritten {
    pub text: String,
    /// How many spoilers it holds.
    pub count: usize,
}

/// The number in a spoiler link, if `url` is one.
pub fn spoiler_number(url: &str) -> Option<usize> {
    url.strip_prefix(SCHEME)?.parse().ok()
}

/// `source` with every spoiler rewritten: hidden unless its number (counting from 0 in the order they appear) is in `opened`.
pub fn rewrite(source: &str, opened: &HashSet<usize>) -> Rewritten {
    render(source, opened, true)
}

/// One piece of a message: ordinary text, or the secret inside a `||` pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Segment {
    Text(String),
    /// A spoiler: its number (counting from 0 in the order they appear) and the text it hides.
    Spoiler { number: usize, text: String },
}

/// `source` cut into ordinary text and spoilers, by the same rules everywhere: not inside code, a pair does not cross a blank line, and
/// `\||` is a literal pair of bars.
pub fn segments(source: &str) -> Vec<Segment> {
    let chars: Vec<char> = source.chars().collect();
    let mut out: Vec<Segment> = Vec::new();
    let mut text = String::with_capacity(source.len());
    let mut count = 0;
    let mut i = 0;
    let mut fenced = false;
    let mut line_start = true;
    while let Some(&ch) = chars.get(i) {
        // A fenced code block: nothing inside is a spoiler.
        if line_start {
            let rest: String = chars.get(i..).unwrap_or_default().iter().take_while(|c| **c != '\n').collect();
            let trimmed = rest.trim_start();
            if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                fenced = !fenced;
            }
        }
        line_start = ch == '\n';
        if fenced {
            text.push(ch);
            i += 1;
            continue;
        }
        match ch {
            '\\' if chars.get(i + 1) == Some(&'|') => {
                // `\|` keeps its bar and is not part of a pair.
                text.push_str("\\|");
                i += 2;
            }
            '`' => {
                // Inline code runs to the same number of backticks; if there is no end, the backticks are just text.
                let run = chars.get(i..).unwrap_or_default().iter().take_while(|c| **c == '`').count();
                let end = (i + run..chars.len()).find(|&j| chars.get(j) == Some(&'`') && chars.get(j..).unwrap_or_default().iter().take_while(|c| **c == '`').count() == run);
                let stop = end.map_or(i + run, |j| j + run);
                text.extend(chars.get(i..stop).unwrap_or_default());
                i = stop;
            }
            '|' if chars.get(i + 1) == Some(&'|') => match closing(&chars, i + 2) {
                Some(end) => {
                    if !text.is_empty() {
                        out.push(Segment::Text(std::mem::take(&mut text)));
                    }
                    out.push(Segment::Spoiler { number: count, text: chars.get(i + 2..end).unwrap_or_default().iter().collect() });
                    count += 1;
                    i = end + 2;
                }
                None => {
                    text.push_str("||");
                    i += 2;
                }
            },
            _ => {
                text.push(ch);
                i += 1;
            }
        }
    }
    if !text.is_empty() {
        out.push(Segment::Text(text));
    }
    out
}

fn render(source: &str, opened: &HashSet<usize>, links: bool) -> Rewritten {
    let mut out = String::with_capacity(source.len() + 32);
    let mut count = 0;
    for piece in segments(source) {
        match piece {
            Segment::Text(t) => out.push_str(&t),
            Segment::Spoiler { number, text: inner } => {
                let shown = if opened.contains(&number) { inner.clone() } else { HIDDEN_GLYPH.to_string().repeat(inner.chars().filter(|c| !c.is_whitespace()).count().clamp(3, BAR_MAX)) };
                if links {
                    out.push_str(&format!("[{}]({SCHEME}{number} \"Spoiler: click to {}\")", escape_link_text(&shown), if opened.contains(&number) { "hide" } else { "show" }));
                } else {
                    out.push_str(&shown);
                }
                count += 1;
            }
        }
    }
    Rewritten { text: out, count }
}

/// Where the `||` that closes a spoiler opened just before `from` is, if there is one in the same paragraph and something lies between.
fn closing(chars: &[char], from: usize) -> Option<usize> {
    let mut j = from;
    while let Some(&c) = chars.get(j) {
        if c == '\n' && chars.get(j + 1) == Some(&'\n') {
            return None;
        }
        if c == '\\' && chars.get(j + 1) == Some(&'|') {
            j += 2;
            continue;
        }
        if c == '|' && chars.get(j + 1) == Some(&'|') {
            let inner = chars.get(from..j).unwrap_or_default();
            return (!inner.is_empty() && inner.iter().any(|c| !c.is_whitespace())).then_some(j);
        }
        j += 1;
    }
    None
}

/// Link text can hold anything but unbalanced brackets; the spoiler's own text may contain them.
fn escape_link_text(text: &str) -> String {
    text.replace('[', "\\[").replace(']', "\\]")
}

/// `source` with every spoiler replaced by a bar and no way to open it: for the places that quote a message (replies, search results).
pub fn hide(source: &str) -> String {
    render(source, &HashSet::new(), false).text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hidden(s: &str) -> String {
        rewrite(s, &HashSet::new()).text
    }

    #[test]
    fn a_message_is_cut_into_text_and_spoilers() {
        assert_eq!(segments("a ||b|| c ||d||"), vec![Segment::Text("a ".into()), Segment::Spoiler { number: 0, text: "b".into() }, Segment::Text(" c ".into()), Segment::Spoiler { number: 1, text: "d".into() }]);
        assert_eq!(segments("plain"), vec![Segment::Text("plain".into())]);
        assert_eq!(segments(""), vec![]);
        // The same rules as the link rewrite: code, escapes and unfinished pairs are text.
        assert_eq!(segments("`||x||` \\||y\\|| ||z"), vec![Segment::Text("`||x||` \\||y\\|| ||z".into())]);
        assert_eq!(segments("||only||"), vec![Segment::Spoiler { number: 0, text: "only".into() }]);
    }

    #[test]
    fn a_spoiler_becomes_a_bar_link_until_opened() {
        let r = rewrite("the butler did it: ||the butler|| really", &HashSet::new());
        assert_eq!(r.count, 1);
        assert!(r.text.starts_with(&format!("the butler did it: [{HIDDEN_GLYPH}")) && r.text.contains("(cryptiom-spoiler:0 \"Spoiler: click to show\")") && r.text.ends_with(" really"), "{}", r.text);
        assert!(!r.text.contains("the butler |") && !r.text.contains("by the butler"), "only the secret is hidden");
        assert!(!r.text.contains("||"));
        let open = rewrite("a ||secret|| b", &HashSet::from([0]));
        assert_eq!(open.text, "a [secret](cryptiom-spoiler:0 \"Spoiler: click to hide\") b");
    }

    #[test]
    fn spoilers_are_numbered_in_order_and_opened_one_at_a_time() {
        let text = "||one|| and ||two|| and ||three||";
        let r = rewrite(text, &HashSet::from([1]));
        assert_eq!(r.count, 3);
        assert!(r.text.contains("[two](cryptiom-spoiler:1") && !r.text.contains("[one]") && !r.text.contains("[three]"));
        assert_eq!(spoiler_number("cryptiom-spoiler:12"), Some(12));
        assert_eq!(spoiler_number("https://example.com"), None);
        assert_eq!(spoiler_number("cryptiom-spoiler:x"), None);
    }

    #[test]
    fn the_bar_does_not_give_the_length_away_and_never_leaks_the_text() {
        let long = hidden(&format!("||{}||", "secret ".repeat(40)));
        assert!(long.matches(HIDDEN_GLYPH).count() <= BAR_MAX && !long.contains("secret"));
        assert_eq!(hidden("||ab||").matches(HIDDEN_GLYPH).count(), 3, "a short one still shows a bar");
    }

    #[test]
    fn code_escapes_and_unfinished_pairs_are_left_alone() {
        assert_eq!(hidden("`||not||` and ``||also `x` not||``"), "`||not||` and ``||also `x` not||``");
        assert_eq!(hidden("```\n||fenced||\n```\nafter ||real||").matches("fenced").count(), 1, "fenced code keeps its bars");
        assert!(hidden("```\n||fenced||\n```\nafter ||real||").contains(&format!("[{HIDDEN_GLYPH}")));
        assert_eq!(hidden("a \\||b\\|| c"), "a \\||b\\|| c");
        assert_eq!(hidden("only an opener || here"), "only an opener || here");
        assert_eq!(hidden("empty |||| pair"), "empty |||| pair");
        assert_eq!(hidden("   ||   ||   "), "   ||   ||   ", "a pair around only spaces hides nothing");
        assert_eq!(hidden("one ||two\n\nthree|| four"), "one ||two\n\nthree|| four", "not across a blank line");
        assert_eq!(rewrite("no spoilers here", &HashSet::new()).count, 0);
        assert_eq!(rewrite("", &HashSet::new()).text, "");
    }

    #[test]
    fn brackets_and_other_markup_inside_a_spoiler_survive_opening() {
        let r = rewrite("||a [b] **c**||", &HashSet::from([0]));
        assert_eq!(r.text, "[a \\[b\\] **c**](cryptiom-spoiler:0 \"Spoiler: click to hide\")");
        let multi = rewrite("||two\nlines||", &HashSet::new());
        assert_eq!(multi.count, 1);
    }

    #[test]
    fn quoting_a_message_hides_what_it_hides() {
        assert_eq!(hide("no secret"), "no secret");
        let h = hide("who did it? ||it was me|| ok");
        assert!(h.starts_with(&format!("who did it? {HIDDEN_GLYPH}")) && h.ends_with(" ok") && !h.contains("it was me") && !h.contains("cryptiom-spoiler"), "{h}");
        let two = hide("||a|| ||b||");
        assert!(!two.contains('|') && !two.contains("spoiler") && two.matches(HIDDEN_GLYPH).count() >= 6, "{two}");
        assert!(!hide("unicode 日本 ||秘密|| 😀").contains("秘密"));
    }
}

//! Wording for lists: "A", "A and B", "A, B, and C". Ported from Vertex Launcher's `natural_language` module
//! (`launcher_ui/src/notification/natural_language.rs`), English only; Vertex looks the joining words up per language, and Cryptiom has
//! no translation layer yet.

/// How a list is worded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListStyle {
    pub conjunction: &'static str,
    /// A comma before the conjunction in lists of three or more: "A, B, and C".
    pub oxford_comma: bool,
    /// Shows at most this many items and folds the rest into "and N more".
    pub max_items: Option<usize>,
    /// What the folded items are called: "others" gives "and 4 others".
    pub remainder_label: &'static str,
}

impl ListStyle {
    /// "A, B, and C".
    pub const AND: Self = Self { conjunction: "and", oxford_comma: true, max_items: None, remainder_label: "more" };
    /// "A, B, or C".
    pub const OR: Self = Self { conjunction: "or", ..Self::AND };

    /// Shows at most `max` items.
    pub const fn limited(self, max: usize) -> Self {
        Self { max_items: Some(max), ..self }
    }

    /// Drops the comma before the conjunction: "A, B and C".
    pub const fn without_oxford_comma(self) -> Self {
        Self { oxford_comma: false, ..self }
    }

    /// Names the hidden items.
    pub const fn remainder(self, label: &'static str) -> Self {
        Self { remainder_label: label, ..self }
    }
}

impl Default for ListStyle {
    fn default() -> Self {
        Self::AND
    }
}

/// Items as a list, worded by `style`. Empty input gives an empty string.
pub fn join<S: AsRef<str>>(items: &[S], style: ListStyle) -> String {
    let mut parts: Vec<String> = items.iter().map(|item| item.as_ref().to_owned()).collect();
    if let Some(max) = style.max_items
        && parts.len() > max.saturating_add(1)
    {
        let hidden = parts.len() - max;
        parts.truncate(max);
        parts.push(format!("{hidden} {}", style.remainder_label));
    }
    match parts.as_slice() {
        [] => String::new(),
        [only] => only.clone(),
        [first, second] => format!("{first} {} {second}", style.conjunction),
        [init @ .., last] => {
            let comma = if style.oxford_comma { "," } else { "" };
            format!("{}{comma} {} {last}", init.join(", "), style.conjunction)
        }
    }
}

/// Items as a list: "A", "A and B", "A, B, and C".
pub fn join_natural<S: AsRef<str>>(items: &[S]) -> String {
    join(items, ListStyle::AND)
}

/// Items as an either/or list: "A", "A or B", "A, B, or C".
pub fn join_or<S: AsRef<str>>(items: &[S]) -> String {
    join(items, ListStyle::OR)
}

/// Distinct items, in order of first appearance.
pub fn dedupe<S: AsRef<str>>(items: &[S]) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    for item in items {
        if !seen.iter().any(|s| s == item.as_ref()) {
            seen.push(item.as_ref().to_owned());
        }
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_read_naturally() {
        assert_eq!(join_natural::<&str>(&[]), "");
        assert_eq!(join_natural(&["a"]), "a");
        assert_eq!(join_natural(&["a", "b"]), "a and b");
        assert_eq!(join_natural(&["a", "b", "c"]), "a, b, and c");
        assert_eq!(join_or(&["a", "b", "c"]), "a, b, or c");
        assert_eq!(join(&["a", "b", "c"], ListStyle::AND.without_oxford_comma()), "a, b and c");
    }

    #[test]
    fn long_lists_can_be_folded_and_repeats_dropped() {
        assert_eq!(join(&["a", "b", "c", "d", "e"], ListStyle::AND.limited(2).remainder("others")), "a, b, and 3 others");
        assert_eq!(join(&["a", "b", "c"], ListStyle::AND.limited(2)), "a, b, and c", "folding one item would not save anything");
        assert_eq!(dedupe(&["a", "b", "a", "c", "b"]), ["a", "b", "c"]);
    }
}

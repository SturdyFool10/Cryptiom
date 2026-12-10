//! Wording helpers for notifications that describe a changing set of things ("two new servers: A and B"), so every stacked notification reads the same way.
//!
//! Pure functions over plain strings and numbers, with no interface or notification state. They are English: the grammar that belongs to the words themselves (plurals,
//! articles, verb agreement) cannot be derived by rule for every language.
//!
//! - **Counts**: [`count_word`], [`count_or_digits`], [`thousands`], [`ordinal_number`], [`times_word`], [`vague_quantity`].
//! - **Nouns**: [`pluralize`], [`pluralize_for`], [`counted`], [`counted_digits`], [`a_or_count`], [`article_for`], [`with_article`], [`possessive`].
//! - **Verb agreement**: [`is_or_are`], [`was_or_were`], [`has_or_have`], [`does_or_do`], [`this_or_these`], [`it_or_they`].
//! - **Lists**: [`join`] with a [`ListStyle`], [`join_natural`], [`join_or`], [`join_limited`], [`join_with_repeats`], [`group_repeats`], [`dedupe`].
//! - **Text**: [`capitalize_first`], [`lowercase_first`], [`sentence`], [`quoted`], [`quoted_all`].
//! - **Time and size**: [`duration_words`], [`duration_approx`], [`time_ago`], [`bytes_words`].

use std::time::Duration;

const COUNT_WORDS: [&str; 11] = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"];

/// A count as a word: "one" through "ten", then "several" so a big number never reads as a precise claim.
pub fn count_word(count: usize) -> String {
    COUNT_WORDS.get(count).map_or("several", |w| *w).to_owned()
}

/// A count as a word up to ten, and as exact digits (with thousands separators) above that.
pub fn count_or_digits(count: usize) -> String {
    if count <= 10 { count_word(count) } else { thousands(count as u64) }
}

/// Digits grouped in threes: `12345` becomes "12,345".
pub fn thousands(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// An ordinal in digits: "1st", "2nd", "3rd", "4th", "11th", "22nd", "113th".
pub fn ordinal_number(value: u64) -> String {
    let suffix = match (value % 100, value % 10) {
        (11..=13, _) => "th",
        (_, 1) => "st",
        (_, 2) => "nd",
        (_, 3) => "rd",
        _ => "th",
    };
    format!("{value}{suffix}")
}

/// How many times something happened: "never", "once", "twice", "three times", ... "several times".
pub fn times_word(count: usize) -> String {
    match count {
        0 => "never".to_owned(),
        1 => "once".to_owned(),
        2 => "twice".to_owned(),
        n => format!("{} times", count_word(n)),
    }
}

/// A rough way to say a quantity, for when the exact number is noise: "no", "one", "a couple of", "a few", "several", "many", "dozens of", "hundreds of", "thousands of".
pub fn vague_quantity(count: usize) -> String {
    match count {
        0 => "no",
        1 => "one",
        2 => "a couple of",
        3..=5 => "a few",
        6..=20 => "several",
        21..=35 => "many",
        36..=99 => "dozens of",
        100..=999 => "hundreds of",
        _ => "thousands of",
    }
    .to_owned()
}

const UNCHANGING_NOUNS: [&str; 18] = ["sheep", "fish", "deer", "series", "species", "news", "moose", "aircraft", "offspring", "information", "equipment", "software", "hardware", "feedback", "progress", "music", "data", "metadata"];

const IRREGULAR_PLURALS: [(&str, &str); 28] = [
    ("man", "men"), ("woman", "women"), ("child", "children"), ("person", "people"), ("foot", "feet"), ("tooth", "teeth"), ("mouse", "mice"), ("goose", "geese"), ("ox", "oxen"),
    ("leaf", "leaves"), ("life", "lives"), ("knife", "knives"), ("wife", "wives"), ("half", "halves"), ("calf", "calves"), ("wolf", "wolves"), ("shelf", "shelves"), ("thief", "thieves"),
    ("loaf", "loaves"), ("self", "selves"), ("elf", "elves"), ("index", "indices"), ("matrix", "matrices"), ("vertex", "vertices"), ("analysis", "analyses"), ("criterion", "criteria"),
    ("phenomenon", "phenomena"), ("quiz", "quizzes"),
];

/// Nouns ending in a consonant plus "o" that take "es" (most others, like "photo", take "s").
const O_TAKES_ES: [&str; 6] = ["hero", "potato", "tomato", "echo", "veto", "torpedo"];

/// The plural of an English noun: the regular rules (-s/-x/-z/-ch/-sh take "es", consonant plus "y" becomes "ies"), common irregulars ("child" to "children"), nouns that do
/// not change ("sheep", "data"), acronyms ("URL" to "URLs") and capitalization. For a phrase only the last word is pluralized: "new server" becomes "new servers".
pub fn pluralize(noun: &str) -> String {
    let trimmed = noun.trim_end();
    if trimmed.is_empty() {
        return noun.to_owned();
    }
    match trimmed.rfind(char::is_whitespace) {
        Some(split) => {
            let (head, tail) = trimmed.split_at(split + 1);
            format!("{head}{}", pluralize_word(tail))
        }
        None => pluralize_word(trimmed),
    }
}

fn pluralize_word(word: &str) -> String {
    let lower = word.to_lowercase();
    if UNCHANGING_NOUNS.contains(&lower.as_str()) {
        return word.to_owned();
    }
    if let Some((_, plural)) = IRREGULAR_PLURALS.iter().find(|(singular, _)| *singular == lower) {
        return if word.chars().next().is_some_and(char::is_uppercase) { capitalize_first(plural) } else { (*plural).to_owned() };
    }
    let letters: Vec<char> = word.chars().filter(|c| c.is_alphabetic()).collect();
    if letters.len() >= 2 && letters.iter().all(|c| c.is_uppercase()) {
        return format!("{word}s");
    }
    let after_consonant = lower.chars().rev().nth(1).is_some_and(|c| !"aeiou".contains(c));
    if ["s", "x", "z", "ch", "sh"].iter().any(|e| lower.ends_with(e)) {
        format!("{word}es")
    } else if lower.ends_with('y') && after_consonant {
        format!("{}ies", word.strip_suffix(['y', 'Y']).unwrap_or(word))
    } else if lower.ends_with('o') && after_consonant && O_TAKES_ES.contains(&lower.as_str()) {
        format!("{word}es")
    } else {
        format!("{word}s")
    }
}

/// `noun` when `count` is exactly one, otherwise its plural.
pub fn pluralize_for(count: usize, noun: &str) -> String {
    if count == 1 { noun.to_owned() } else { pluralize(noun) }
}

/// A counted noun with the count spelled out: "no servers", "one server", "three servers", "several servers".
pub fn counted(count: usize, noun: &str) -> String {
    match count {
        0 => format!("no {}", pluralize(noun)),
        n => format!("{} {}", count_word(n), pluralize_for(n, noun)),
    }
}

/// A counted noun with the exact count in digits: "0 servers", "1 server", "1,200 servers".
pub fn counted_digits(count: usize, noun: &str) -> String {
    format!("{} {}", thousands(count as u64), pluralize_for(count, noun))
}

/// "a server" for exactly one, otherwise [`counted`]: `a_or_count(3, "new server")` is "three new servers", `a_or_count(1, "new server")` is "a new server".
pub fn a_or_count(count: usize, noun: &str) -> String {
    if count == 1 { with_article(noun) } else { counted(count, noun) }
}

/// The indefinite article ("a" or "an") that reads right before `phrase`, by sound and not spelling: "an hour", "a unicorn", "an unimportant detail", "an FAQ", "an 8", "a URL".
pub fn article_for(phrase: &str) -> &'static str {
    let first_word = phrase.trim_start_matches(|c: char| !c.is_alphanumeric()).split(char::is_whitespace).next().unwrap_or("");
    if first_word.is_empty() {
        return "a";
    }
    if first_word.starts_with(|c: char| c.is_ascii_digit()) {
        let digits: String = first_word.chars().take_while(char::is_ascii_digit).collect();
        return if digits.starts_with('8') || digits == "11" || digits == "18" { "an" } else { "a" };
    }
    let letters: Vec<char> = first_word.chars().filter(|c| c.is_alphabetic()).collect();
    if (2..=5).contains(&letters.len()) && letters.iter().all(|c| c.is_uppercase()) {
        return if letters.first().is_some_and(|c| "AEFHILMNORSX".contains(*c)) { "an" } else { "a" };
    }
    let lower = first_word.to_lowercase();
    if ["hour", "honest", "honor", "honour", "heir"].iter().any(|p| lower.starts_with(p)) {
        return "an";
    }
    if ["one", "once", "eu", "ewe", "use", "usu", "util", "uter", "ubiq", "usa", "ura"].iter().any(|p| lower.starts_with(p)) {
        return "a";
    }
    if lower.starts_with("uni") {
        return if ["unic", "unif", "unio", "unit", "univ", "uniq", "unix"].iter().any(|p| lower.starts_with(p)) { "a" } else { "an" };
    }
    if lower.starts_with(['a', 'e', 'i', 'o', 'u']) { "an" } else { "a" }
}

/// `phrase` with its indefinite article: "a server", "an hour", "an old server".
pub fn with_article(phrase: &str) -> String {
    format!("{} {phrase}", article_for(phrase))
}

/// The possessive of a name or noun: "Steve's", and just an apostrophe after an "s": "James'", "servers'".
pub fn possessive(name: &str) -> String {
    let name = name.trim_end();
    if name.ends_with(['s', 'S']) { format!("{name}'") } else { format!("{name}'s") }
}

/// "is" for one, "are" otherwise.
pub fn is_or_are(count: usize) -> &'static str {
    if count == 1 { "is" } else { "are" }
}

/// "was" for one, "were" otherwise.
pub fn was_or_were(count: usize) -> &'static str {
    if count == 1 { "was" } else { "were" }
}

/// "has" for one, "have" otherwise.
pub fn has_or_have(count: usize) -> &'static str {
    if count == 1 { "has" } else { "have" }
}

/// "does" for one, "do" otherwise.
pub fn does_or_do(count: usize) -> &'static str {
    if count == 1 { "does" } else { "do" }
}

/// "this" for one, "these" otherwise.
pub fn this_or_these(count: usize) -> &'static str {
    if count == 1 { "this" } else { "these" }
}

/// "it" for one, "they" otherwise.
pub fn it_or_they(count: usize) -> &'static str {
    if count == 1 { "it" } else { "they" }
}

/// How [`join`] words a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListStyle {
    /// The word before the last item: "and", "or", "plus".
    pub conjunction: &'static str,
    /// Whether three or more items get a comma before the conjunction: "A, B, and C".
    pub oxford_comma: bool,
    /// Show at most this many items, then summarize the rest as "and N more". A single leftover item is shown instead, since "and 1 more" is a worse way to say its name.
    pub max_items: Option<usize>,
    /// What the hidden items are called: "more" ("and 4 more") or "others" ("and 4 others").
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

    /// Names the hidden items: `"others"` gives "and 4 others".
    pub const fn remainder(self, label: &'static str) -> Self {
        Self { remainder_label: label, ..self }
    }
}

impl Default for ListStyle {
    fn default() -> Self {
        Self::AND
    }
}

/// Items as an English list, worded by `style`. Empty input gives an empty string.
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
        [init @ .., last] => format!("{}{} {} {last}", init.join(", "), if style.oxford_comma { "," } else { "" }, style.conjunction),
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

/// Like [`join_natural`], but shows at most `max` items and folds the rest into "and N more".
pub fn join_limited<S: AsRef<str>>(items: &[S], max: usize) -> String {
    join(items, ListStyle::AND.limited(max))
}

/// Each distinct item with how many times it appears, in order of first appearance.
pub fn group_repeats<S: AsRef<str>>(items: &[S]) -> Vec<(String, usize)> {
    let mut groups: Vec<(String, usize)> = Vec::new();
    for item in items {
        let item = item.as_ref();
        match groups.iter_mut().find(|(seen, _)| seen == item) {
            Some((_, count)) => *count += 1,
            None => groups.push((item.to_owned(), 1)),
        }
    }
    groups
}

/// Distinct items, in order of first appearance.
pub fn dedupe<S: AsRef<str>>(items: &[S]) -> Vec<String> {
    group_repeats(items).into_iter().map(|(item, _)| item).collect()
}

/// A list that notes repeats instead of listing them again: `["A", "B", "A", "A"]` becomes "A (three times) and B".
pub fn join_with_repeats<S: AsRef<str>>(items: &[S], style: ListStyle) -> String {
    let described: Vec<String> = group_repeats(items).into_iter().map(|(item, count)| if count == 1 { item } else { format!("{item} ({})", times_word(count)) }).collect();
    join(&described, style)
}

/// `text` with its first letter upper-cased.
pub fn capitalize_first(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// `text` with its first letter lower-cased, for dropping a sentence into the middle of another.
pub fn lowercase_first(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// `text` as a sentence: trimmed, capitalized, and ended with a period unless it already ends in punctuation.
pub fn sentence(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let capitalized = capitalize_first(trimmed);
    if capitalized.ends_with(['.', '!', '?', '…']) { capitalized } else { format!("{capitalized}.") }
}

/// `text` in typographic double quotes.
pub fn quoted(text: &str) -> String {
    format!("\u{201c}{text}\u{201d}")
}

/// Every item in typographic double quotes, ready for [`join`].
pub fn quoted_all<S: AsRef<str>>(items: &[S]) -> Vec<String> {
    items.iter().map(|item| quoted(item.as_ref())).collect()
}

const MINUTE: u64 = 60;
const HOUR: u64 = 3600;
const DAY: u64 = 86_400;

fn counted_unit(value: u64, unit: &str) -> String {
    format!("{value} {unit}{}", if value == 1 { "" } else { "s" })
}

/// A duration with its two largest non-zero units: "less than a second", "45 seconds", "2 minutes and 5 seconds", "1 hour and 30 minutes", "3 days and 4 hours".
pub fn duration_words(duration: Duration) -> String {
    let total = duration.as_secs();
    if total == 0 {
        return "less than a second".to_owned();
    }
    let units = [(total / DAY, "day"), (total % DAY / HOUR, "hour"), (total % HOUR / MINUTE, "minute"), (total % MINUTE, "second")];
    let parts: Vec<String> = units.into_iter().filter(|(value, _)| *value > 0).take(2).map(|(value, unit)| counted_unit(value, unit)).collect();
    join_natural(&parts)
}

/// A duration as one rounded unit, with "about" when rounding changed it: "less than a second", "45 seconds", "about 5 minutes", "2 hours", "about 3 days".
pub fn duration_approx(duration: Duration) -> String {
    let total = duration.as_secs();
    if total == 0 {
        return "less than a second".to_owned();
    }
    let (size, unit) = match total {
        0..MINUTE => (1, "second"),
        MINUTE..HOUR => (MINUTE, "minute"),
        HOUR..DAY => (HOUR, "hour"),
        _ => (DAY, "day"),
    };
    let amount = counted_unit((total + size / 2) / size, unit);
    if total % size == 0 { amount } else { format!("about {amount}") }
}

/// How long ago something happened: "just now" within five seconds, then "45 seconds ago", "about 5 minutes ago", "2 hours ago".
pub fn time_ago(elapsed: Duration) -> String {
    if elapsed < Duration::from_secs(5) { "just now".to_owned() } else { format!("{} ago", duration_approx(elapsed)) }
}

/// A byte count for people: "0 bytes", "1 byte", "512 bytes", "1.5 KB", "20 MB", "3.2 GB". Units step by 1024.
pub fn bytes_words(bytes: u64) -> String {
    if bytes < 1024 {
        return counted_unit(bytes, "byte");
    }
    const PREFIXES: [&str; 5] = ["KB", "MB", "GB", "TB", "PB"];
    let mut value = bytes as f64 / 1024.0;
    let mut index = 0;
    while index + 1 < PREFIXES.len() && value >= 1024.0 {
        value /= 1024.0;
        index += 1;
    }
    let number = if value < 10.0 { format!("{value:.1}").trim_end_matches(".0").to_owned() } else { format!("{value:.0}") };
    format!("{number} {}", PREFIXES.get(index).copied().unwrap_or("KB"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_numbers() {
        assert_eq!((count_word(2).as_str(), count_word(10).as_str(), count_word(11).as_str()), ("two", "ten", "several"));
        assert_eq!((count_or_digits(7).as_str(), count_or_digits(11).as_str(), count_or_digits(12_345).as_str()), ("seven", "11", "12,345"));
        assert_eq!((thousands(0).as_str(), thousands(999).as_str(), thousands(1_000).as_str(), thousands(1_234_567).as_str()), ("0", "999", "1,000", "1,234,567"));
        for (value, expected) in [(1, "1st"), (2, "2nd"), (3, "3rd"), (4, "4th"), (11, "11th"), (12, "12th"), (13, "13th"), (21, "21st"), (101, "101st"), (111, "111th")] {
            assert_eq!(ordinal_number(value), expected);
        }
        assert_eq!((times_word(0).as_str(), times_word(1).as_str(), times_word(2).as_str(), times_word(3).as_str()), ("never", "once", "twice", "three times"));
        assert_eq!((vague_quantity(2).as_str(), vague_quantity(40).as_str()), ("a couple of", "dozens of"));
    }

    #[test]
    fn nouns_agree_with_their_count() {
        for (noun, plural) in [("server", "servers"), ("box", "boxes"), ("city", "cities"), ("day", "days"), ("child", "children"), ("Child", "Children"), ("sheep", "sheep"), ("URL", "URLs"), ("new message", "new messages"), ("hero", "heroes"), ("photo", "photos")] {
            assert_eq!(pluralize(noun), plural, "{noun}");
        }
        assert_eq!((counted(0, "server").as_str(), counted(1, "server").as_str(), counted(3, "server").as_str(), counted(11, "server").as_str()), ("no servers", "one server", "three servers", "several servers"));
        assert_eq!((counted_digits(1, "file").as_str(), counted_digits(1200, "file").as_str()), ("1 file", "1,200 files"));
        assert_eq!((a_or_count(1, "new server").as_str(), a_or_count(3, "new server").as_str(), a_or_count(1, "invite").as_str()), ("a new server", "three new servers", "an invite"));
        for (phrase, article) in [("hour", "an"), ("unicorn", "a"), ("unimportant detail", "an"), ("FAQ", "an"), ("URL", "a"), ("8", "an"), ("110", "a"), ("one-off", "a"), ("old server", "an")] {
            assert_eq!(article_for(phrase), article, "{phrase}");
        }
        assert_eq!((possessive("Steve").as_str(), possessive("James").as_str()), ("Steve's", "James'"));
        assert_eq!((is_or_are(1), is_or_are(2), has_or_have(1), has_or_have(0), it_or_they(1), it_or_they(3), this_or_these(2)), ("is", "are", "has", "have", "it", "they", "these"));
    }

    #[test]
    fn lists_read_naturally() {
        let names = ["A", "B", "C", "D", "E"];
        assert_eq!(join_natural::<&str>(&[]), "");
        assert_eq!((join_natural(&names[..1]).as_str(), join_natural(&names[..2]).as_str(), join_natural(&names[..3]).as_str()), ("A", "A and B", "A, B, and C"));
        assert_eq!(join_or(&names[..3]), "A, B, or C");
        assert_eq!(join(&names[..3], ListStyle::AND.without_oxford_comma()), "A, B and C");
        assert_eq!(join_limited(&names, 3), "A, B, C, and 2 more");
        assert_eq!(join_limited(&names[..4], 3), "A, B, C, and D", "one leftover is named, not counted");
        assert_eq!(join(&names, ListStyle::AND.limited(2).remainder("others")), "A, B, and 3 others");
        assert_eq!(join_with_repeats(&["A", "B", "A", "A"], ListStyle::AND), "A (three times) and B");
        assert_eq!(dedupe(&["A", "B", "A"]), vec!["A", "B"]);
    }

    #[test]
    fn text_helpers() {
        assert_eq!((capitalize_first("hello").as_str(), lowercase_first("Hello").as_str(), capitalize_first("").as_str()), ("Hello", "hello", ""));
        assert_eq!((sentence(" saved ").as_str(), sentence("Saved!").as_str(), sentence("").as_str()), ("Saved.", "Saved!", ""));
        assert_eq!(quoted_all(&["a", "b"]), vec!["\u{201c}a\u{201d}", "\u{201c}b\u{201d}"]);
    }

    #[test]
    fn time_and_size() {
        assert_eq!(duration_words(Duration::ZERO), "less than a second");
        assert_eq!(duration_words(Duration::from_secs(45)), "45 seconds");
        assert_eq!(duration_words(Duration::from_secs(125)), "2 minutes and 5 seconds");
        assert_eq!(duration_words(Duration::from_secs(5400)), "1 hour and 30 minutes");
        assert_eq!(duration_words(Duration::from_secs(3 * DAY + 4 * HOUR + 9)), "3 days and 4 hours");
        assert_eq!((duration_approx(Duration::from_secs(300)).as_str(), duration_approx(Duration::from_secs(310)).as_str(), duration_approx(Duration::from_secs(2 * HOUR)).as_str()), ("5 minutes", "about 5 minutes", "2 hours"));
        assert_eq!((time_ago(Duration::from_secs(2)).as_str(), time_ago(Duration::from_secs(300)).as_str()), ("just now", "5 minutes ago"));
        assert_eq!((bytes_words(0).as_str(), bytes_words(1).as_str(), bytes_words(512).as_str(), bytes_words(1536).as_str(), bytes_words(20 * 1024 * 1024).as_str()), ("0 bytes", "1 byte", "512 bytes", "1.5 KB", "20 MB"));
    }
}

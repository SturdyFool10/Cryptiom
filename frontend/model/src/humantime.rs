//! Lengths of time as people write them: `10 Minutes`, `9min 5s`, `300ms`, `200 milliseconds`, `1.5h`, `1:30`, `PT1H30M`, `2 µs`, `5 nanos`.
//!
//! Any number of amounts can follow one another (`1 hour, 5 minutes and 3 seconds`), with or without spaces, in any case, with a decimal point or comma, with
//! digits of other scripts and full-width letters, and with the spelled-out names, the usual abbreviations and the symbols (`µs` and `μs` for microseconds, `′`
//! and `″` for minutes and seconds). A bare number is in the unit the caller asks for. Nothing negative, and nothing a [`Duration`] cannot hold, is accepted.

use std::fmt;
use std::time::Duration;

/// A unit of time, from a nanosecond to a month.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DurationUnit {
    Nanoseconds,
    Microseconds,
    Milliseconds,
    Seconds,
    Minutes,
    Hours,
    Days,
    Weeks,
    /// A month counted as 30 days.
    Months,
}

impl DurationUnit {
    const fn nanos(self) -> u128 {
        match self {
            Self::Nanoseconds => 1,
            Self::Microseconds => 1_000,
            Self::Milliseconds => 1_000_000,
            Self::Seconds => 1_000_000_000,
            Self::Minutes => 60 * 1_000_000_000,
            Self::Hours => 3_600 * 1_000_000_000,
            Self::Days => 86_400 * 1_000_000_000,
            Self::Weeks => 604_800 * 1_000_000_000,
            Self::Months => 30 * 86_400 * 1_000_000_000,
        }
    }

    /// The unit a name or abbreviation stands for, in any case (`ms`, `Millis`, `microseconds`, `µs`, `hrs`, `d`...).
    pub fn from_name(name: &str) -> Option<Self> {
        let lower = name.trim_end_matches('.').to_lowercase();
        Some(match lower.as_str() {
            "ns" | "nsec" | "nsecs" | "nano" | "nanos" | "nanosec" | "nanosecs" | "nanosecond" | "nanoseconds" => Self::Nanoseconds,
            // The micro sign (U+00B5) and the Greek letter mu (U+03BC) both turn up, and so do the plain-letter spellings.
            "us" | "µs" | "μs" | "usec" | "usecs" | "µsec" | "µsecs" | "μsec" | "μsecs" | "mic" | "mics" | "micro" | "micros" | "microsec" | "microsecs" | "microsecond" | "microseconds" | "mcs" | "mcsec" | "mcsecs" => Self::Microseconds,
            "ms" | "msec" | "msecs" | "milli" | "millis" | "millisec" | "millisecs" | "millisecond" | "milliseconds" => Self::Milliseconds,
            "s" | "sec" | "secs" | "second" | "seconds" | "″" | "\"" | "''" | "′′" => Self::Seconds,
            "m" | "min" | "mins" | "minute" | "minutes" | "′" | "'" => Self::Minutes,
            "h" | "hr" | "hrs" | "hour" | "hours" => Self::Hours,
            "d" | "day" | "days" => Self::Days,
            "w" | "wk" | "wks" | "week" | "weeks" => Self::Weeks,
            "mo" | "mos" | "mon" | "month" | "months" => Self::Months,
            _ => return None,
        })
    }
}

/// Why some words are not a length of time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TimeError {
    Empty,
    /// Something that is not a number or a unit, where one should be.
    Unexpected(String),
    /// A number with no unit after it, among others that have one.
    MissingUnit(String),
    UnknownUnit(String),
    /// More than a `Duration` holds.
    TooLong,
}

impl fmt::Display for TimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "type a length of time, like 300ms or 2 minutes"),
            Self::Unexpected(what) => write!(f, "\"{what}\" is not part of a length of time (try 300ms, 1.5 s or 2 minutes 30 seconds)"),
            Self::MissingUnit(n) => write!(f, "{n} needs a unit after it (ms, s, min, h, d...)"),
            Self::UnknownUnit(u) => write!(f, "\"{u}\" is not a unit of time (use ns, µs, ms, s, min, h, d or w, or their full names)"),
            Self::TooLong => write!(f, "that is longer than can be kept"),
        }
    }
}

impl std::error::Error for TimeError {}

/// Every kind of digit a number can be written in (the decimal digit blocks of Unicode are ten code points each); the value, or `None`.
fn digit(c: char) -> Option<u32> {
    const BLOCKS: [u32; 20] = [0x30, 0x660, 0x6F0, 0x7C0, 0x966, 0x9E6, 0xA66, 0xAE6, 0xB66, 0xBE6, 0xC66, 0xCE6, 0xD66, 0xE50, 0xED0, 0xF20, 0x1040, 0x17E0, 0x1810, 0xFF10];
    let at = u32::from(c);
    BLOCKS.iter().find(|start| (**start..**start + 10).contains(&at)).map(|start| at - start)
}

/// Full-width forms (`５ｍｉｎ`) as the plain characters they stand for.
fn fold(c: char) -> char {
    match u32::from(c) {
        0xFF01..=0xFF5E => char::from_u32(u32::from(c) - 0xFEE0).unwrap_or(c),
        0x3000 => ' ',
        _ => c,
    }
}

fn is_separator(c: char) -> bool {
    c.is_whitespace() || matches!(c, ',' | ';' | '&' | '+' | '،' | '、')
}

fn is_unit_char(c: char) -> bool {
    c.is_alphabetic() || matches!(c, 'µ' | 'μ' | '′' | '″' | '\'' | '"')
}

/// A number being read: its whole part, and its fraction as digits.
#[derive(Default)]
struct Number {
    whole: u128,
    fraction: Vec<u32>,
    text: String,
}

impl Number {
    /// This many `unit`s, in nanoseconds (rounded to the nearest).
    fn nanos(&self, unit: DurationUnit) -> Option<u128> {
        let per = unit.nanos();
        let mut total = self.whole.checked_mul(per)?;
        // At most 18 digits of fraction count: more is below a nanosecond for every unit.
        let digits = self.fraction.get(..self.fraction.len().min(18)).unwrap_or_default();
        if !digits.is_empty() {
            let num = digits.iter().fold(0u128, |n, d| n * 10 + u128::from(*d));
            let scale = 10u128.pow(u32::try_from(digits.len()).ok()?);
            total = total.checked_add((num * per + scale / 2) / scale)?;
        }
        Some(total)
    }
}

fn into_duration(nanos: u128) -> Result<Duration, TimeError> {
    let secs = u64::try_from(nanos / 1_000_000_000).map_err(|_| TimeError::TooLong)?;
    Ok(Duration::new(secs, u32::try_from(nanos % 1_000_000_000).unwrap_or(0)))
}

/// Reads `text` as a length of time. A number with no unit is in `bare` (but only when it stands alone: `5` is, `5 3s` is not).
pub fn parse_duration(text: &str, bare: DurationUnit) -> Result<Duration, TimeError> {
    let folded: String = text.chars().map(fold).collect();
    let trimmed: Vec<char> = folded.trim().chars().collect();
    if trimmed.is_empty() {
        return Err(TimeError::Empty);
    }
    if matches!(trimmed.first(), Some('p' | 'P')) && trimmed.get(1).is_some_and(|c| digit(*c).is_some() || matches!(c, 't' | 'T')) {
        return parse_iso(&trimmed);
    }
    if trimmed.contains(&':') {
        return parse_clock(&trimmed);
    }
    parse_amounts(&trimmed, bare)
}

/// `1h 5min`, `300 ms`, `an hour and 5 minutes`, `1,5 s`, `5′30″`.
fn parse_amounts(chars: &[char], bare: DurationUnit) -> Result<Duration, TimeError> {
    let (mut i, mut total, mut amounts) = (0usize, 0u128, 0usize);
    while i < chars.len() {
        while chars.get(i).is_some_and(|c| is_separator(*c)) {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        // The word "and" joins amounts.
        let word: String = chars.get(i..).unwrap_or_default().iter().take_while(|c| c.is_alphabetic()).collect();
        if word.eq_ignore_ascii_case("and") {
            i += 3;
            continue;
        }
        let (number, next) = read_number(chars, i)?;
        i = next;
        while chars.get(i).is_some_and(|c| c.is_whitespace()) {
            i += 1;
        }
        let name: String = chars.get(i..).unwrap_or_default().iter().take_while(|c| is_unit_char(**c)).collect();
        i += name.chars().count();
        // "sec." and "min.": the full stop belongs to the abbreviation.
        if chars.get(i) == Some(&'.') && !name.is_empty() && chars.get(i + 1).is_none_or(|c| !digit(*c).is_some()) {
            i += 1;
        }
        let unit = if name.is_empty() {
            if amounts == 0 && chars.get(i..).unwrap_or_default().iter().all(|c| is_separator(*c)) { bare } else { return Err(TimeError::MissingUnit(number.text)) }
        } else {
            DurationUnit::from_name(&name).ok_or(TimeError::UnknownUnit(name))?
        };
        total = total.checked_add(number.nanos(unit).ok_or(TimeError::TooLong)?).ok_or(TimeError::TooLong)?;
        amounts += 1;
    }
    if amounts == 0 {
        return Err(TimeError::Empty);
    }
    into_duration(total)
}

/// A number at `at`: digits of any script, a decimal point or comma (a comma followed by exactly three digits is a thousands mark), `_` between digits, a
/// vulgar fraction after it (`1½`), or the article "a" or "an" for one.
fn read_number(chars: &[char], at: usize) -> Result<(Number, usize), TimeError> {
    let mut n = Number::default();
    let mut i = at;
    let rest: String = chars.get(i..).unwrap_or_default().iter().take_while(|c| c.is_alphabetic()).collect();
    if (rest.eq_ignore_ascii_case("a") || rest.eq_ignore_ascii_case("an")) && chars.get(i + rest.chars().count()).is_some_and(|c| c.is_whitespace()) {
        n.whole = 1;
        i += rest.chars().count();
        n.text = rest;
        return Ok((n, i));
    }
    let mut seen = false;
    while let Some(c) = chars.get(i).copied() {
        if let Some(d) = digit(c) {
            n.whole = n.whole.checked_mul(10).and_then(|w| w.checked_add(u128::from(d))).ok_or(TimeError::TooLong)?;
            n.text.push(c);
            seen = true;
            i += 1;
        } else if c == '_' && seen {
            i += 1;
        } else {
            break;
        }
    }
    // A thousands comma: "1,500" (three digits, and not a fourth).
    while chars.get(i) == Some(&',') && (1..=3).all(|k| chars.get(i + k).is_some_and(|c| digit(*c).is_some())) && chars.get(i + 4).is_none_or(|c| digit(*c).is_none()) && seen {
        for k in 1..=3 {
            if let Some(d) = chars.get(i + k).copied().and_then(digit) {
                n.whole = n.whole.checked_mul(10).and_then(|w| w.checked_add(u128::from(d))).ok_or(TimeError::TooLong)?;
            }
        }
        i += 4;
    }
    if matches!(chars.get(i), Some('.' | ',' | '٫')) && chars.get(i + 1).is_some_and(|c| digit(*c).is_some()) {
        n.text.push('.');
        i += 1;
        while let Some(d) = chars.get(i).copied().and_then(digit) {
            n.fraction.push(d);
            n.text.push(char::from_digit(d, 10).unwrap_or('0'));
            seen = true;
            i += 1;
        }
    }
    if let Some((_, value)) = chars.get(i).and_then(|c| [('½', 0.5f64), ('¼', 0.25), ('¾', 0.75), ('⅓', 1.0 / 3.0), ('⅔', 2.0 / 3.0)].into_iter().find(|(f, _)| f == c)) {
        let extra = format!("{value:.6}");
        n.fraction = extra.trim_start_matches("0.").chars().filter_map(|c| c.to_digit(10)).collect();
        n.text.push(chars.get(i).copied().unwrap_or(' '));
        seen = true;
        i += 1;
    }
    if seen {
        Ok((n, i))
    } else {
        let bad: String = chars.get(at..).unwrap_or_default().iter().take(12).collect();
        Err(TimeError::Unexpected(bad))
    }
}

/// `1:30` (minutes and seconds), `1:02:03.5` (hours, minutes, seconds), `2:01:02:03` (days too).
fn parse_clock(chars: &[char]) -> Result<Duration, TimeError> {
    let text: String = chars.iter().collect();
    let parts: Vec<&str> = text.split(':').map(str::trim).collect();
    if !(2..=4).contains(&parts.len()) {
        return Err(TimeError::Unexpected(text));
    }
    let units = [DurationUnit::Days, DurationUnit::Hours, DurationUnit::Minutes, DurationUnit::Seconds];
    let skip = units.len() - parts.len();
    let mut total = 0u128;
    for (part, unit) in parts.iter().zip(units.iter().skip(skip)) {
        let chars: Vec<char> = part.chars().collect();
        let (number, end) = read_number(&chars, 0).map_err(|_| TimeError::Unexpected((*part).to_owned()))?;
        if end != chars.len() {
            return Err(TimeError::Unexpected((*part).to_owned()));
        }
        total = total.checked_add(number.nanos(*unit).ok_or(TimeError::TooLong)?).ok_or(TimeError::TooLong)?;
    }
    into_duration(total)
}

/// ISO 8601: `PT1H30M`, `P1DT2H`, `PT0.5S`, `P2W`.
fn parse_iso(chars: &[char]) -> Result<Duration, TimeError> {
    let (mut i, mut total, mut in_time) = (1usize, 0u128, false);
    while i < chars.len() {
        if matches!(chars.get(i), Some('t' | 'T')) {
            in_time = true;
            i += 1;
            continue;
        }
        let (number, next) = read_number(chars, i)?;
        i = next;
        let unit = match (chars.get(i).map(|c| c.to_ascii_uppercase()), in_time) {
            (Some('W'), false) => DurationUnit::Weeks,
            (Some('D'), false) => DurationUnit::Days,
            (Some('H'), true) => DurationUnit::Hours,
            (Some('M'), true) => DurationUnit::Minutes,
            (Some('S'), true) => DurationUnit::Seconds,
            (other, _) => return Err(TimeError::UnknownUnit(other.map(String::from).unwrap_or_default())),
        };
        i += 1;
        total = total.checked_add(number.nanos(unit).ok_or(TimeError::TooLong)?).ok_or(TimeError::TooLong)?;
    }
    into_duration(total)
}

/// A length of time in words a person would use, from the largest unit down: `1 h 5 min 3 s 200 ms`, `300 ms`, `2 µs`, `0 s`.
pub fn format_duration(d: Duration) -> String {
    let total = d.as_nanos();
    if total == 0 {
        return "0 s".to_owned();
    }
    let mut left = total;
    let mut out: Vec<String> = Vec::new();
    for (unit, label) in [(DurationUnit::Weeks, "w"), (DurationUnit::Days, "d"), (DurationUnit::Hours, "h"), (DurationUnit::Minutes, "min"), (DurationUnit::Seconds, "s"), (DurationUnit::Milliseconds, "ms"), (DurationUnit::Microseconds, "µs"), (DurationUnit::Nanoseconds, "ns")] {
        let count = left / unit.nanos();
        left %= unit.nanos();
        if count > 0 {
            out.push(format!("{count} {label}"));
        }
    }
    out.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(text: &str) -> Duration {
        parse_duration(text, DurationUnit::Seconds).unwrap_or_else(|e| panic!("{text:?}: {e}"))
    }

    #[test]
    fn the_ways_people_write_a_length_of_time() {
        assert_eq!(secs("10 Minutes"), Duration::from_secs(600));
        assert_eq!(secs("9min 5s"), Duration::from_secs(545));
        assert_eq!(secs("300ms"), Duration::from_millis(300));
        assert_eq!(secs("200 milliseconds"), Duration::from_millis(200));
        assert_eq!(secs("1.5h"), Duration::from_secs(5400));
        assert_eq!(secs("1,5 s"), Duration::from_millis(1500));
        assert_eq!(secs("1,500ms"), Duration::from_millis(1500));
        assert_eq!(secs("1 hour, 5 minutes and 3 seconds"), Duration::from_secs(3903));
        assert_eq!(secs("an hour and 5 minutes"), Duration::from_secs(3900));
        assert_eq!(secs("2 days"), Duration::from_secs(172_800));
        assert_eq!(secs("1 week"), Duration::from_secs(604_800));
        assert_eq!(secs("5 months"), Duration::from_secs(5 * 30 * 86_400), "a month is 30 days");
        assert_eq!(secs("1mo 2d"), Duration::from_secs(32 * 86_400));
        assert_eq!(secs("1 min"), Duration::from_secs(60), "min is still minutes");
        assert!(matches!(parse_duration("1h30", DurationUnit::Seconds), Err(TimeError::MissingUnit(_))), "a bare number after another amount has no unit to take");
    }

    #[test]
    fn the_small_units_and_their_spellings() {
        for text in ["2µs", "2 μs", "2 us", "2 usec", "2 mics", "2 micros", "2 microseconds", "2 MICROSECONDS"] {
            assert_eq!(secs(text), Duration::from_micros(2), "{text}");
        }
        for text in ["5ns", "5 nanos", "5 nanoseconds", "5 nsec"] {
            assert_eq!(secs(text), Duration::from_nanos(5), "{text}");
        }
        assert_eq!(secs("0.5 ms"), Duration::from_micros(500));
        assert_eq!(secs("1.5µs"), Duration::from_nanos(1500));
    }

    #[test]
    fn other_notations() {
        assert_eq!(secs("1:30"), Duration::from_secs(90));
        assert_eq!(secs("1:02:03.5"), Duration::from_millis(3_723_500));
        assert_eq!(secs("2:01:02:03"), Duration::from_secs(2 * 86_400 + 3723));
        assert_eq!(secs("PT1H30M"), Duration::from_secs(5400));
        assert_eq!(secs("P1DT2H"), Duration::from_secs(93_600));
        assert_eq!(secs("5′30″"), Duration::from_secs(330));
        assert_eq!(secs("５ｍｉｎ"), Duration::from_secs(300), "full-width");
        assert_eq!(secs("٣ s"), Duration::from_secs(3), "Arabic-Indic digits");
        assert_eq!(secs("1½ h"), Duration::from_secs(5400));
        assert_eq!(secs("5 min."), Duration::from_secs(300));
    }

    #[test]
    fn a_bare_number_uses_the_unit_asked_for_and_nonsense_is_refused() {
        assert_eq!(parse_duration("300", DurationUnit::Milliseconds), Ok(Duration::from_millis(300)));
        assert_eq!(parse_duration("2", DurationUnit::Minutes), Ok(Duration::from_secs(120)));
        assert!(matches!(parse_duration("5 3s", DurationUnit::Seconds), Err(TimeError::MissingUnit(_))));
        assert!(matches!(parse_duration("", DurationUnit::Seconds), Err(TimeError::Empty)));
        assert!(matches!(parse_duration("5 parsecs", DurationUnit::Seconds), Err(TimeError::UnknownUnit(_))));
        assert!(parse_duration("-5s", DurationUnit::Seconds).is_err(), "no negative times");
        assert!(parse_duration("soon", DurationUnit::Seconds).is_err());
        assert!(matches!(parse_duration("99999999999999999999999 weeks", DurationUnit::Seconds), Err(TimeError::TooLong)));
    }

    #[test]
    fn lengths_are_written_back_in_words() {
        assert_eq!(format_duration(Duration::from_millis(300)), "300 ms");
        assert_eq!(format_duration(Duration::from_millis(3_903_200)), "1 h 5 min 3 s 200 ms");
        assert_eq!(format_duration(Duration::from_micros(2)), "2 µs");
        assert_eq!(format_duration(Duration::ZERO), "0 s");
        let d = Duration::from_nanos(1_234_567_891_011);
        assert_eq!(secs(&format_duration(d)), d);
    }
}

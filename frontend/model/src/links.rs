//! Finding the address a message links to, for the preview under it.

/// The first web address in `text` that is safe to ask about: `http` or `https`, not inside a spoiler, with trailing punctuation left off.
pub fn first_url(text: &str) -> Option<String> {
    // Between pairs of `||` is a spoiler: every second piece. A hidden link is not looked at.
    for (n, piece) in text.split("||").enumerate() {
        if n % 2 == 1 {
            continue;
        }
        for word in piece.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | '[' | ']' | '<' | '>' | '"' | '|')) {
            let starts = word.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://")) || word.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://"));
            let url = word.trim_end_matches(['.', ',', ';', ':', '!', '?', '\'', '*', '_', '~']);
            if starts && url.len() > "https://".len() && url.len() <= 2000 {
                return Some(url.to_owned());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_address_is_found_and_cleaned() {
        assert_eq!(first_url("look https://example.com/a?b=1, nice"), Some("https://example.com/a?b=1".into()));
        assert_eq!(first_url("see [this](https://example.org/x) and https://later.example"), Some("https://example.org/x".into()));
        assert_eq!(first_url("HTTP://EXAMPLE.COM"), Some("HTTP://EXAMPLE.COM".into()));
        assert_eq!(first_url("(https://example.com)."), Some("https://example.com".into()));
    }

    #[test]
    fn what_is_not_an_address_to_look_up_is_skipped() {
        assert_eq!(first_url("no links here"), None);
        assert_eq!(first_url("ftp://example.com and mailto:a@b.c"), None);
        assert_eq!(first_url("nothttps://example.com"), None);
        assert_eq!(first_url("https://"), None);
        assert_eq!(first_url("a ||secret https://hidden.example|| then https://shown.example"), Some("https://shown.example".into()));
    }
}

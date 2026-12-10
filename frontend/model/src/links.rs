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

/// Whether `url` is a page of a video site whose videos the app can play as they arrive (YouTube and Vimeo by the program itself; Twitch and Kick through `yt-dlp`, when this computer has it).
pub fn video_site(url: &str) -> bool {
    let Some(host) = url.split("://").nth(1).and_then(|rest| rest.split(['/', '?', '#']).next()).and_then(|authority| authority.split('@').next_back()).and_then(|h| h.split(':').next()) else { return false };
    let host = host.to_ascii_lowercase();
    let on = |domain: &str| host == domain || host.ends_with(&format!(".{domain}"));
    ["youtube.com", "youtu.be", "vimeo.com", "twitch.tv", "kick.com"].iter().any(|d| on(d))
}

/// The host of `url`, in lower case, without a user name or port.
fn host_of(url: &str) -> String {
    url.split("://").nth(1).and_then(|rest| rest.split(['/', '?', '#']).next()).and_then(|authority| authority.split('@').next_back()).and_then(|h| h.split(':').next()).unwrap_or_default().to_ascii_lowercase()
}

fn on_domain(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

/// Whether `url` is a page of a music site whose songs play in full, as they arrive (SoundCloud, Bandcamp and YouTube Music by the program itself; Mixcloud and Audiomack
/// through `yt-dlp`, when this computer has it).
pub fn music_stream_site(url: &str) -> bool {
    let host = host_of(url);
    ["soundcloud.com", "bandcamp.com", "mixcloud.com", "audiomack.com", "music.youtube.com"].iter().any(|d| on_domain(&host, d))
}

/// Whether `url` is a page of a music site that gives only a short preview of its songs to anyone not signed in to it: Spotify, Deezer and Apple Music. The preview is the
/// sound the page itself names (`og:audio`), played in the same player.
pub fn music_preview_site(url: &str) -> bool {
    let host = host_of(url);
    ["open.spotify.com", "deezer.com", "music.apple.com"].iter().any(|d| on_domain(&host, d))
}

/// Whether the player can play anything of `url`: a whole song, or a preview.
pub fn audio_site(url: &str) -> bool {
    music_stream_site(url) || music_preview_site(url)
}

#[cfg(test)]
mod site_tests {
    use super::*;

    #[test]
    fn music_sites_are_told_apart() {
        assert!(music_stream_site("https://soundcloud.com/a/b") && music_stream_site("https://artist.bandcamp.com/track/x") && music_stream_site("https://music.youtube.com/watch?v=1"));
        assert!(music_preview_site("https://open.spotify.com/track/1") && music_preview_site("https://music.apple.com/us/album/x") && !music_preview_site("https://listen.tidal.com/track/1"));
        assert!(!audio_site("https://www.youtube.com/watch?v=1") && !audio_site("https://notsoundcloud.com/x"));
    }
}

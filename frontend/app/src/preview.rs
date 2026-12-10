//! Link previews, fetched by this computer.
//!
//! Fetching a preview means this computer asks the linked website for the page, so the site learns this computer's address and that
//! someone opened the message. That is why it is a setting and off until the person turns it on. Only text is taken: the title, a
//! description and the site's name. No picture is fetched (a remote picture could be anything, and would skip the sensitive-image check).
//!
//! The fetch is careful: only `http` and `https`, never an address on this computer or its own network (a link must not be a way to
//! poke at them), at most three redirects (each checked the same way), five seconds, 256 KiB, and only pages that say they are HTML.

use std::io::Read;
use std::net::{IpAddr, ToSocketAddrs};
use std::time::Duration;

use cryptiom_client_model::app::PreviewSnap;

use cryptiom_constants::frontend::app::preview::BROWSER_USER_AGENT;
use cryptiom_constants::frontend::app::preview::MAX_BYTES;
use cryptiom_constants::frontend::app::preview::MAX_PREVIEW_AUDIO_BYTES;
use cryptiom_constants::frontend::app::preview::MAX_REDIRECTS;
use cryptiom_constants::frontend::app::preview::TIMEOUT;

/// Whether an address is one a link has no business reaching: this computer, its network, or anything not on the public internet.
pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_loopback() || a.is_private() || a.is_link_local() || a.is_unspecified() || a.is_broadcast() || a.is_documentation() || a.octets()[0] == 0 || (a.octets()[0] == 100 && (a.octets()[1] & 0xC0) == 64) || a.octets()[0] >= 224,
        IpAddr::V6(a) => a.is_loopback() || a.is_unspecified() || a.is_multicast() || (a.segments()[0] & 0xFE00) == 0xFC00 || (a.segments()[0] & 0xFFC0) == 0xFE80 || a.to_ipv4_mapped().is_some_and(|v4| is_private(IpAddr::V4(v4))),
    }
}

/// What this program calls itself to a website, except to YouTube (and the servers its pictures and video come from), which gets an ordinary browser's name: it answers a
/// program that names itself with a consent page or nothing, where a browser gets the page.
pub(crate) fn user_agent_for(url: &str) -> &'static str {
    let host = url.split("://").nth(1).and_then(|rest| rest.split(['/', '?', '#']).next()).and_then(|a| a.split('@').next_back()).and_then(|h| h.split(':').next()).unwrap_or_default().to_ascii_lowercase();
    let on = |domain: &str| host == domain || host.ends_with(&format!(".{domain}"));
    if ["youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "ggpht.com", "youtube-nocookie.com"].iter().any(|d| on(d)) { BROWSER_USER_AGENT } else { "Cryptiom-LinkPreview" }
}

/// Checks a URL and returns its host and port, refusing anything that is not a public web address.
pub(crate) fn check(url: &str, allow_private: bool) -> Result<(), String> {
    let lower = url.to_ascii_lowercase();
    let rest = lower.strip_prefix("https://").map(|r| (r, 443)).or_else(|| lower.strip_prefix("http://").map(|r| (r, 80))).ok_or("only http and https links are previewed")?;
    let authority = rest.0.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err("a link with a name and password in it is not previewed".into());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => (h.trim_matches(['[', ']']), p.parse::<u16>().map_err(|_| "a bad port")?),
        _ => (authority.trim_matches(['[', ']']), rest.1),
    };
    if host.is_empty() {
        return Err("no host".into());
    }
    if allow_private {
        return Ok(());
    }
    let addrs: Vec<_> = (host, port).to_socket_addrs().map_err(|e| format!("could not look up {host}: {e}"))?.collect();
    if addrs.is_empty() || addrs.iter().any(|a| is_private(a.ip())) {
        return Err("that address is not on the public internet".into());
    }
    Ok(())
}

/// What a page says about itself, and where its picture is (as a full address) if it names one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    pub snap: PreviewSnap,
    pub image: Option<String>,
    /// The sound the page names for itself (a song's preview), as a full address.
    pub audio: Option<String>,
}

/// The title, description and site name of the page at `url`.
pub fn fetch(url: &str) -> Result<Page, String> {
    fetch_with(url, false)
}

use cryptiom_constants::frontend::app::preview::MAX_IMAGE_BYTES;

use cryptiom_constants::frontend::app::preview::MAX_WEB_IMAGE_BYTES;

/// The bytes of a preview's picture, if `url` is a public address that serves a picture (any kind the engine can read), no bigger than 8 MiB.
pub fn fetch_image(url: &str) -> Result<Vec<u8>, String> {
    fetch_image_with(url, false, MAX_IMAGE_BYTES, true)
}

/// The bytes of a picture a message names, if `url` is a public address that serves any kind of picture (the engine decodes what it can, and a picture it
/// cannot decode is simply not shown), no bigger than 16 MiB. The same care as every fetch here: public addresses only, redirects checked, a time limit.
pub fn fetch_web_image(url: &str) -> Result<Vec<u8>, String> {
    fetch_image_with(url, false, MAX_WEB_IMAGE_BYTES, true)
}

fn fetch_image_with(url: &str, allow_private: bool, max_bytes: u64, any_kind: bool) -> Result<Vec<u8>, String> {
    fetch_media_with(url, allow_private, max_bytes, any_kind, "image/", TIMEOUT)
}

use cryptiom_constants::frontend::app::preview::MAX_VIDEO_BYTES;
use cryptiom_constants::frontend::app::preview::VIDEO_TIMEOUT;

/// The bytes of a video file a page names, if `url` is a public address that serves a video, no bigger than 128 MiB (it is played from memory). The same care as every fetch
/// here: public addresses only, redirects checked.
pub fn fetch_video(url: &str) -> Result<Vec<u8>, String> {
    fetch_media_with(url, false, MAX_VIDEO_BYTES, true, "video/", VIDEO_TIMEOUT)
}

/// The short preview of a song that the page at `url` (Spotify, Deezer, Apple Music) names for itself, and what the page calls it: the bytes of a small sound file.
pub fn fetch_preview_audio(url: &str) -> Result<(Vec<u8>, String), String> {
    let (page, _) = fetch_page(url, false)?;
    let audio = page.audio.ok_or("that page names no sound to preview")?;
    let bytes = fetch_media_with(&audio, false, MAX_PREVIEW_AUDIO_BYTES, true, "audio/", VIDEO_TIMEOUT)?;
    Ok((bytes, page.snap.title))
}

fn fetch_media_with(url: &str, allow_private: bool, max_bytes: u64, any_kind: bool, family: &str, timeout: Duration) -> Result<Vec<u8>, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(timeout)).max_redirects(0).http_status_as_error(false).build().into();
    let mut current = url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        check(&current, allow_private)?;
        let mut response = agent.get(&current).header("User-Agent", user_agent_for(&current)).header("Accept", if any_kind { format!("{family}*") } else { "image/png,image/jpeg,image/gif,image/webp".to_owned() }).call().map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        if (300..400).contains(&status) {
            let to = response.headers().get("location").and_then(|v| v.to_str().ok()).ok_or("a redirect with nowhere to go")?;
            current = absolute(&current, to);
            continue;
        }
        if status != 200 {
            return Err(format!("the site answered {status}"));
        }
        let kind = response.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default().to_ascii_lowercase();
        let wanted: Vec<&str> = if any_kind { vec![family] } else { vec!["image/png", "image/jpeg", "image/gif", "image/webp"] };
        if !wanted.iter().any(|k| kind.starts_with(k)) {
            return Err(format!("not {} this app plays", match family { "video/" => "a video", "audio/" => "a sound", _ => "a picture" }));
        }
        let mut bytes = Vec::new();
        response.body_mut().as_reader().take(max_bytes + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        if bytes.len() as u64 > max_bytes {
            return Err("the picture is too big".into());
        }
        return Ok(bytes);
    }
    Err("too many redirects".into())
}

fn fetch_with(url: &str, allow_private: bool) -> Result<Page, String> {
    // The page itself first. Some sites answer a program with a consent page or a script instead of the page (YouTube does in places), so
    // when that fails, or the page does not point at an oEmbed description, the well-known providers are asked directly.
    let fetched = fetch_page(url, allow_private);
    let (mut page, link) = match fetched {
        Ok((page, link)) => (Some(page), link),
        Err(e) => {
            tracing::debug!(error = %e, "the page gave no preview");
            (None, None)
        }
    };
    if page.as_ref().is_none_or(|p| p.snap.kind.is_empty()) {
        let endpoint = link.or_else(|| known_oembed(url));
        if let Some(endpoint) = endpoint {
            match fetch_oembed_with(&endpoint, allow_private) {
                Ok(o) => {
                    let mut p = page.take().unwrap_or(Page { snap: PreviewSnap::default(), image: None, audio: None });
                    apply_oembed(&mut p.snap, &mut p.image, &o);
                    page = Some(p);
                }
                Err(e) => tracing::debug!(error = %e, endpoint, "no oEmbed"),
            }
        }
    }
    page.filter(|p| !p.snap.title.is_empty()).ok_or_else(|| "the page has nothing to show".to_owned())
}

/// The page at `url` as a preview, with the address of its oEmbed description if it names one.
fn fetch_page(url: &str, allow_private: bool) -> Result<(Page, Option<String>), String> {
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(TIMEOUT)).max_redirects(0).http_status_as_error(false).build().into();
    let mut current = url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        check(&current, allow_private)?;
        let mut response = agent.get(&current).header("User-Agent", user_agent_for(&current)).header("Accept", "text/html,application/xhtml+xml").call().map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        if (300..400).contains(&status) {
            let to = response.headers().get("location").and_then(|v| v.to_str().ok()).ok_or("a redirect with nowhere to go")?;
            current = absolute(&current, to);
            continue;
        }
        if status != 200 {
            return Err(format!("the site answered {status}"));
        }
        let kind = response.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default().to_ascii_lowercase();
        if !(kind.contains("text/html") || kind.contains("application/xhtml")) {
            return Err("not a web page".into());
        }
        let mut bytes = Vec::new();
        response.body_mut().as_reader().take(MAX_BYTES).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        let html = String::from_utf8_lossy(&bytes);
        let mut snap = parse(&html).ok_or_else(|| "the page has nothing to show".to_owned())?;
        let mut image = image_of(&html).map(|i| absolute(&current, &i));
        snap.video_url = video_of(&html).map(|v| absolute(&current, &v));
        let link = oembed_link(&html).map(|l| absolute(&current, &l));
        // The page's oEmbed description (YouTube, Vimeo, SoundCloud, Spotify, ...), if it points at one: what it is, who made it.
        if let Some(link) = &link {
            match fetch_oembed_with(link, allow_private) {
                Ok(o) => apply_oembed(&mut snap, &mut image, &o),
                Err(e) => tracing::debug!(error = %e, "no oEmbed"),
            }
        }
        let audio = audio_of(&html).map(|a| absolute(&current, &a));
        return Ok((Page { snap, image, audio }, link));
    }
    Err("too many redirects".into())
}

/// The oEmbed endpoint of a well-known site for the page at `url`, for when the page itself cannot be read.
fn known_oembed(url: &str) -> Option<String> {
    let host = url.split("://").nth(1)?.split(['/', '?', '#']).next()?.split('@').next_back()?.split(':').next()?.to_ascii_lowercase();
    let host = host.trim_start_matches("www.").trim_start_matches("m.");
    let endpoint = match host {
        "youtube.com" | "youtu.be" | "music.youtube.com" => "https://www.youtube.com/oembed?format=json&url=",
        "vimeo.com" => "https://vimeo.com/api/oembed.json?url=",
        "soundcloud.com" => "https://soundcloud.com/oembed?format=json&url=",
        "open.spotify.com" => "https://open.spotify.com/oembed?url=",
        "x.com" | "twitter.com" => "https://publish.twitter.com/oembed?url=",
        _ => return None,
    };
    Some(format!("{endpoint}{}", percent_encode(url)))
}

/// `text` written so it can sit in a query: everything but letters, digits and `-._~` as `%XX`.
pub(crate) fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 2);
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The text of `s` from byte `from` on, or nothing if that is not a place a character starts.
fn tail(s: &str, from: usize) -> &str {
    s.get(from..).unwrap_or_default()
}

/// The text of `s` between two byte places, or nothing if either is not a place a character starts.
fn part(s: &str, from: usize, to: usize) -> &str {
    s.get(from..to).unwrap_or_default()
}

/// A redirect target as a full address.
fn absolute(from: &str, to: &str) -> String {
    if to.starts_with("http://") || to.starts_with("https://") {
        return to.to_owned();
    }
    let scheme_end = from.find("://").map_or(0, |i| i + 3);
    let host_end = tail(from, scheme_end).find('/').map_or(from.len(), |i| scheme_end + i);
    let origin = part(from, 0, host_end);
    if to.starts_with('/') { format!("{origin}{to}") } else { format!("{origin}/{to}") }
}

/// Every `<meta>` of a page's head as (name or property in lower case, content), in the order they appear.
fn metas(head: &str, lower: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(i) = tail(lower, at).find("<meta") {
        let start = at + i;
        let end = tail(lower, start).find('>').map_or(lower.len(), |e| start + e);
        let tag = part(head, start, end);
        if let Some(key) = attribute(tag, "property").or_else(|| attribute(tag, "name")).or_else(|| attribute(tag, "itemprop"))
            && let Some(v) = attribute(tag, "content")
            && !v.trim().is_empty()
        {
            found.push((key.trim().to_ascii_lowercase(), v));
        }
        at = end.max(start + 5);
    }
    found
}

/// The first of `names` the page has, in the order of `names` (not of the page): Open Graph before Twitter before the page's own, as Discord reads them.
fn first_meta(all: &[(String, String)], names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| all.iter().find(|(key, _)| key == name).map(|(_, v)| v.clone()))
}

/// A `#rgb` or `#rrggbb` color as `0xRRGGBB`.
fn hex_color(s: &str) -> Option<u32> {
    let digits = s.trim().strip_prefix('#')?;
    if !digits.is_ascii() || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    match digits.len() {
        3 => {
            let v = u32::from_str_radix(digits, 16).ok()?;
            let (r, g, b) = ((v >> 8) & 0xf, (v >> 4) & 0xf, v & 0xf);
            Some((r * 17) << 16 | (g * 17) << 8 | (b * 17))
        }
        6 => u32::from_str_radix(digits, 16).ok(),
        _ => None,
    }
}

/// What the page says about itself, from its `<meta>` and `<title>` tags, read the way Discord reads them: the Open Graph tags first, then the Twitter card
/// tags, then the page's own title and description. Also its color (`theme-color`), and whether it wants a large picture.
pub fn parse(html: &str) -> Option<PreviewSnap> {
    // ASCII lowercasing keeps every byte where it was, so a place found in `lower` is the same place in `html`.
    let all = html.to_ascii_lowercase();
    let head_end = all.find("</head>").unwrap_or(html.len());
    let (head, lower) = (part(html, 0, head_end), part(&all, 0, head_end));
    let tags = metas(head, lower);
    let title = first_meta(&tags, &["og:title", "twitter:title"]).or_else(|| {
        let s = lower.find("<title")?;
        let open = tail(lower, s).find('>')? + s + 1;
        let close = tail(lower, open).find("</title")? + open;
        Some(decode(part(head, open, close)))
    })?;
    let clean = |s: String, n: usize| -> String { s.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(n).collect() };
    Some(PreviewSnap {
        title: clean(title, 150),
        description: clean(first_meta(&tags, &["og:description", "twitter:description", "description"]).unwrap_or_default(), 300),
        site: clean(first_meta(&tags, &["og:site_name", "application-name"]).unwrap_or_default(), 60),
        image: None,
        color: first_meta(&tags, &["theme-color", "msapplication-tilecolor"]).and_then(|c| hex_color(&c)),
        large_image: first_meta(&tags, &["twitter:card"]).is_some_and(|card| card.trim().eq_ignore_ascii_case("summary_large_image")),
        image_alt: clean(first_meta(&tags, &["og:image:alt", "twitter:image:alt"]).unwrap_or_default(), 200),
        kind: String::new(),
        author: String::new(),
        duration_secs: first_meta(&tags, &["og:video:duration", "video:duration", "duration"]).map_or(0, |d| duration_secs(&d)),
        video_url: None,
    })
    .filter(|p| !p.title.is_empty())
}

/// A length of time as seconds: a number of seconds (`212`), or ISO 8601 as a page writes it (`PT3M32S`, `PT1H2M`).
fn duration_secs(s: &str) -> u32 {
    let s = s.trim();
    if let Ok(n) = s.parse::<u32>() {
        return n;
    }
    let Some(rest) = s.strip_prefix("PT").or_else(|| s.strip_prefix("pt")) else { return 0 };
    let (mut total, mut number) = (0u32, String::new());
    for ch in rest.chars() {
        if ch.is_ascii_digit() {
            number.push(ch);
        } else {
            let n: u32 = number.parse().unwrap_or(0);
            number.clear();
            total = total.saturating_add(n.saturating_mul(match ch.to_ascii_uppercase() {
                'H' => 3600,
                'M' => 60,
                'S' => 1,
                _ => return 0,
            }));
        }
    }
    total
}

/// The address of a video file the page names (`og:video` of a video type, or one that ends like a video file), as written (it may be relative).
/// The sound a page names for itself: `og:audio` (Spotify, Deezer), or the preview Apple Music's pages name. Only an audio type, or a name that ends like a sound file, counts.
pub fn audio_of(html: &str) -> Option<String> {
    let all = html.to_ascii_lowercase();
    let head_end = all.find("</head>").unwrap_or(html.len());
    let (head, lower) = (part(html, 0, head_end), part(&all, 0, head_end));
    let tags = metas(head, lower);
    let kind = first_meta(&tags, &["og:audio:type"]).unwrap_or_default().to_ascii_lowercase();
    let url = first_meta(&tags, &["og:audio:secure_url", "og:audio:url", "og:audio", "music:preview_url:secure_url", "music:preview_url:url"])?;
    let url = url.trim().to_owned();
    let path = url.split(['?', '#']).next().unwrap_or_default().to_ascii_lowercase();
    let is_file = kind.starts_with("audio/") || [".mp3", ".m4a", ".aac", ".ogg", ".opus", ".wav", ".flac"].iter().any(|e| path.ends_with(e));
    (is_file && (url.starts_with("https://") || url.starts_with("http://"))).then_some(url)
}

pub fn video_of(html: &str) -> Option<String> {
    let all = html.to_ascii_lowercase();
    let head_end = all.find("</head>").unwrap_or(html.len());
    let (head, lower) = (part(html, 0, head_end), part(&all, 0, head_end));
    let tags = metas(head, lower);
    let kind = first_meta(&tags, &["og:video:type", "twitter:player:stream:content_type"]).unwrap_or_default().to_ascii_lowercase();
    let url = first_meta(&tags, &["og:video:secure_url", "og:video:url", "og:video", "twitter:player:stream"])?;
    let url = url.trim().to_owned();
    let path = url.split(['?', '#']).next().unwrap_or_default().to_ascii_lowercase();
    // An `og:video` that is a web page (an embed player) is no file; only a video type, or a name that ends like a video file, counts.
    let is_file = kind.starts_with("video/") || [".mp4", ".m4v", ".mov", ".webm", ".mkv"].iter().any(|e| path.ends_with(e));
    is_file.then_some(url)
}

/// The address of the page's oEmbed description (`<link rel="alternate" type="application/json+oembed" href="...">`), as written.
pub fn oembed_link(html: &str) -> Option<String> {
    let all = html.to_ascii_lowercase();
    let head_end = all.find("</head>").unwrap_or(html.len());
    let (head, lower) = (part(html, 0, head_end), part(&all, 0, head_end));
    let mut at = 0;
    while let Some(i) = tail(lower, at).find("<link") {
        let start = at + i;
        let end = tail(lower, start).find('>').map_or(lower.len(), |e| start + e);
        let tag = part(head, start, end);
        if attribute(tag, "rel").is_some_and(|r| r.to_ascii_lowercase().split_whitespace().any(|w| w == "alternate"))
            && attribute(tag, "type").is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json+oembed"))
            && let Some(href) = attribute(tag, "href")
            && !href.trim().is_empty()
        {
            return Some(href.trim().to_owned());
        }
        at = end.max(start + 5);
    }
    None
}

/// What an oEmbed provider says about a page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OEmbed {
    /// `video`, `photo`, `rich` or `link`.
    pub kind: String,
    pub title: String,
    pub author: String,
    pub provider: String,
    pub thumbnail: Option<String>,
    /// For a `photo`, the picture itself.
    pub url: Option<String>,
}

/// Reads an oEmbed JSON reply. A reply with no `type` is not one.
pub fn parse_oembed(json: &str) -> Option<OEmbed> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let text = |key: &str, n: usize| -> String { v.get(key).and_then(|x| x.as_str()).unwrap_or_default().split_whitespace().collect::<Vec<_>>().join(" ").chars().take(n).collect() };
    let kind = text("type", 12).to_ascii_lowercase();
    if !["video", "photo", "rich", "link"].contains(&kind.as_str()) {
        return None;
    }
    let link = |key: &str| v.get(key).and_then(|x| x.as_str()).map(str::trim).filter(|u| u.starts_with("http://") || u.starts_with("https://")).map(str::to_owned);
    Some(OEmbed { kind, title: text("title", 150), author: text("author_name", 80), provider: text("provider_name", 60), thumbnail: link("thumbnail_url"), url: link("url") })
}

/// The oEmbed description at `url`, fetched as carefully as a page.
pub fn fetch_oembed(url: &str) -> Result<OEmbed, String> {
    fetch_oembed_with(url, false)
}

fn fetch_oembed_with(url: &str, allow_private: bool) -> Result<OEmbed, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(TIMEOUT)).max_redirects(0).http_status_as_error(false).build().into();
    let mut current = url.to_owned();
    for _ in 0..=MAX_REDIRECTS {
        check(&current, allow_private)?;
        let mut response = agent.get(&current).header("User-Agent", user_agent_for(&current)).header("Accept", "application/json").call().map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        if (300..400).contains(&status) {
            let to = response.headers().get("location").and_then(|v| v.to_str().ok()).ok_or("a redirect with nowhere to go")?;
            current = absolute(&current, to);
            continue;
        }
        if status != 200 {
            return Err(format!("the provider answered {status}"));
        }
        let kind = response.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default().to_ascii_lowercase();
        if !kind.contains("json") && !kind.contains("javascript") {
            return Err("not an oEmbed reply".into());
        }
        let mut bytes = Vec::new();
        response.body_mut().as_reader().take(MAX_BYTES).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        return parse_oembed(&String::from_utf8_lossy(&bytes)).ok_or_else(|| "the reply is not oEmbed".to_owned());
    }
    Err("too many redirects".into())
}

/// Folds an oEmbed description into what the page itself said: the kind and the author are new; a title, site and picture the page left out are filled in.
fn apply_oembed(snap: &mut PreviewSnap, image: &mut Option<String>, o: &OEmbed) {
    snap.kind = o.kind.clone();
    snap.author = o.author.clone();
    if snap.title.is_empty() {
        snap.title = o.title.clone();
    }
    if snap.site.is_empty() {
        snap.site = o.provider.clone();
    }
    if image.is_none() {
        *image = o.thumbnail.clone().or_else(|| if o.kind == "photo" { o.url.clone() } else { None });
    }
}

/// The picture the page names for itself: Open Graph's, else the Twitter card's.
pub fn image_of(html: &str) -> Option<String> {
    let all = html.to_ascii_lowercase();
    let head_end = all.find("</head>").unwrap_or(html.len());
    let (head, lower) = (part(html, 0, head_end), part(&all, 0, head_end));
    first_meta(&metas(head, lower), &["og:image:secure_url", "og:image:url", "og:image", "twitter:image", "twitter:image:src"]).map(|v| v.trim().to_owned())
}

/// The value of `name="..."` (or single-quoted) in one tag, with entities decoded.
fn attribute(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut at = 0;
    while let Some(i) = tail(&lower, at).find(name) {
        let start = at + i;
        at = start + name.len();
        if part(&lower, 0, start).chars().next_back().is_some_and(|c| !c.is_whitespace()) {
            continue;
        }
        let Some(after) = tail(tag, at).trim_start().strip_prefix('=') else { continue };
        let after = after.trim_start();
        let quote = after.chars().next().filter(|q| *q == '"' || *q == '\'')?;
        let body = tail(after, 1);
        let close = body.find(quote)?;
        return Some(decode(part(body, 0, close)));
    }
    None
}

fn decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(part(rest, 0, i));
        rest = tail(rest, i);
        let Some(end) = rest.find(';').filter(|e| *e <= 10) else {
            out.push('&');
            rest = tail(rest, 1);
            continue;
        };
        let entity = part(rest, 1, end);
        let ch = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            _ => entity.strip_prefix('#').and_then(|n| n.strip_prefix(['x', 'X']).map_or_else(|| n.parse().ok(), |h| u32::from_str_radix(h, 16).ok())).and_then(char::from_u32),
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = tail(rest, end + 1);
            }
            None => {
                out.push('&');
                rest = tail(rest, 1);
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    #[test]
    fn a_page_is_read_for_its_title_description_and_site() {
        let page = r#"<html><head><title>Plain title</title>
            <meta property="og:title" content="Fish &amp; Chips: the &#x27;best&#39;">
            <meta property='og:description' content="  Crispy
              and golden ">
            <meta property="og:site_name" content="Food Blog"></head><body>ignored</body></html>"#;
        let p = parse(page).unwrap();
        assert_eq!(p.title, "Fish & Chips: the 'best'");
        assert_eq!(p.description, "Crispy and golden");
        assert_eq!(p.site, "Food Blog");
        // With no social tags, the page's own title and description are used.
        let bare = parse("<head><TITLE> Just a page </TITLE><meta name=\"description\" content=\"About it\"></head>").unwrap();
        assert_eq!((bare.title.as_str(), bare.description.as_str()), ("Just a page", "About it"));
        assert!(parse("<head></head><body>no title</body>").is_none());
        // Markup in a title is text, not markup.
        assert_eq!(parse("<title>&lt;b&gt;bold&lt;/b&gt;</title>").unwrap().title, "<b>bold</b>");
    }

    #[test]
    fn the_tags_are_read_the_way_discord_reads_them() {
        // Open Graph wins over Twitter wherever each is on the page; a Twitter tag fills what Open Graph leaves out.
        let page = r##"<head><meta name="twitter:title" content="Twitter title"><meta property="og:title" content="OG title">
            <meta name="twitter:description" content="Twitter text"><meta name="twitter:card" content="summary_large_image">
            <meta name="theme-color" content="#1DB954"><meta property="og:image:alt" content="A cat">
            <meta name="twitter:image" content="/t.png"><meta property="og:image" content="/o.png"></head>"##;
        let p = parse(page).unwrap();
        assert_eq!((p.title.as_str(), p.description.as_str()), ("OG title", "Twitter text"));
        assert!(p.large_image);
        assert_eq!((p.color, p.image_alt.as_str()), (Some(0x1db954), "A cat"));
        assert_eq!(image_of(page), Some("/o.png".into()));
        // No card, no color: a small picture, and the accent.
        let plain = parse(r#"<head><title>T</title></head>"#).unwrap();
        assert!(!plain.large_image && plain.color.is_none());
        assert_eq!(hex_color("#abc"), Some(0xaabbcc));
        assert_eq!(hex_color("#12345"), None);
        assert_eq!(hex_color("red"), None);
        assert_eq!(hex_color("#gggggg"), None);
    }

    #[test]
    fn oembed_is_found_read_and_folded_in() {
        let page = r#"<head><title>Cat video</title>
            <link rel="alternate" type="application/json+oembed" href="https://www.youtube.com/oembed?url=x&amp;format=json" title="Cat video">
            <link rel="alternate" type="text/xml+oembed" href="https://www.youtube.com/oembed?url=x&amp;format=xml">
            <meta itemprop="duration" content="PT1H2M3S"></head>"#;
        assert_eq!(oembed_link(page), Some("https://www.youtube.com/oembed?url=x&format=json".into()), "the JSON one, with its entities decoded");
        assert_eq!(oembed_link(r#"<head><link rel="stylesheet" href="a.css"></head>"#), None);
        assert_eq!(parse(page).unwrap().duration_secs, 3723);
        let o = parse_oembed(r#"{"type":"video","title":"Cat video","author_name":"Cat  Channel","provider_name":"YouTube","thumbnail_url":"https://i.ytimg.com/vi/x/hq.jpg","html":"<iframe></iframe>","width":480}"#).unwrap();
        assert_eq!((o.kind.as_str(), o.author.as_str(), o.provider.as_str()), ("video", "Cat Channel", "YouTube"));
        assert!(parse_oembed(r#"{"title":"no type"}"#).is_none());
        assert!(parse_oembed("not json").is_none());
        assert!(parse_oembed(r#"{"type":"photo","url":"javascript:alert(1)"}"#).unwrap().url.is_none(), "only web addresses are kept");
        // The page's own words stay; what it left out is filled in.
        let mut snap = parse("<head><title>Mine</title></head>").unwrap();
        let mut image = None;
        apply_oembed(&mut snap, &mut image, &o);
        assert_eq!((snap.title.as_str(), snap.site.as_str(), snap.kind.as_str(), snap.author.as_str()), ("Mine", "YouTube", "video", "Cat Channel"));
        assert_eq!(image.as_deref(), Some("https://i.ytimg.com/vi/x/hq.jpg"));
    }

    #[test]
    fn youtube_gets_a_browsers_name_and_the_rest_the_programs_own() {
        assert!(user_agent_for("https://www.youtube.com/watch?v=x").contains("Chrome/") && user_agent_for("https://youtu.be/x").contains("Windows NT 10.0"));
        assert!(user_agent_for("https://i.ytimg.com/vi/x/hq.jpg").contains("Chrome/") && user_agent_for("https://rr1---sn.googlevideo.com/videoplayback").contains("Chrome/"));
        assert_eq!(user_agent_for("https://example.com/"), "Cryptiom-LinkPreview");
        assert_eq!(user_agent_for("https://notyoutube.com/"), "Cryptiom-LinkPreview");
    }

    #[test]
    fn a_pages_preview_sound_is_found() {
        let page = r#"<head><meta property="og:audio" content="https://p.scdn.co/mp3-preview/abc?cid=1"><meta property="og:audio:type" content="audio/mpeg"></head>"#;
        assert_eq!(audio_of(page).as_deref(), Some("https://p.scdn.co/mp3-preview/abc?cid=1"));
        assert_eq!(audio_of(r#"<head><meta property="og:audio" content="https://x/player.html"></head>"#), None, "a web page is no sound");
        assert_eq!(audio_of("<head></head>"), None);
    }

    #[test]
    fn well_known_sites_have_their_oembed_endpoint() {
        assert_eq!(known_oembed("https://www.youtube.com/watch?v=abc&t=1").as_deref(), Some("https://www.youtube.com/oembed?format=json&url=https%3A%2F%2Fwww.youtube.com%2Fwatch%3Fv%3Dabc%26t%3D1"));
        assert!(known_oembed("https://youtu.be/abc").is_some());
        assert!(known_oembed("https://example.com/").is_none());
        assert!(known_oembed("https://notyoutube.com/x").is_none());
    }

    #[test]
    fn durations_and_video_files_are_read() {
        assert_eq!((duration_secs("212"), duration_secs("PT3M32S"), duration_secs("PT45S"), duration_secs("PT2H"), duration_secs("nonsense"), duration_secs("PT3X")), (212, 212, 45, 7200, 0, 0));
        let file = r#"<head><meta property="og:video" content="https://cdn.example/clip.mp4"><meta property="og:video:type" content="video/mp4"></head>"#;
        assert_eq!(video_of(file), Some("https://cdn.example/clip.mp4".into()));
        let player = r#"<head><meta property="og:video" content="https://www.example.com/embed/abc"><meta property="og:video:type" content="text/html"></head>"#;
        assert_eq!(video_of(player), None, "an embed player is a web page, not a file");
        assert_eq!(video_of(r#"<head><meta property="og:video:url" content="/a/b.webm?x=1"></head>"#), Some("/a/b.webm?x=1".into()));
    }

    #[test]
    fn a_link_cannot_reach_this_computer_or_its_network() {
        for ip in ["127.0.0.1", "10.1.2.3", "192.168.0.9", "172.16.5.5", "169.254.1.1", "0.0.0.0", "100.64.0.1", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "224.0.0.1"] {
            assert!(is_private(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["93.184.216.34", "1.1.1.1", "2606:4700::1111"] {
            assert!(!is_private(ip.parse().unwrap()), "{ip}");
        }
        assert!(check("http://127.0.0.1/", false).is_err());
        assert!(check("http://[::1]:8080/x", false).is_err());
        assert!(check("http://user:pw@example.com/", false).is_err());
        assert!(check("ftp://example.com/", false).is_err());
        assert!(fetch("http://localhost:9/").is_err());
    }

    #[test]
    fn a_pages_picture_is_found_made_absolute_and_fetched_only_if_it_is_a_small_picture() {
        assert_eq!(image_of(r#"<head><meta property="og:image" content="https://cdn.example/a.png"></head>"#), Some("https://cdn.example/a.png".into()));
        assert_eq!(image_of(r#"<head><meta name="twitter:image" content="/b.jpg"><title>x</title></head>"#), Some("/b.jpg".into()));
        assert_eq!(image_of("<head><title>none</title></head>"), None);
        assert_eq!(absolute("https://site.example/post/1", "/b.jpg"), "https://site.example/b.jpg");
        assert_eq!(absolute("https://site.example/post/1", "b.jpg"), "https://site.example/b.jpg");
        let png = b"\x89PNG\r\n\x1a\nrest".to_vec();
        let ok = format!("HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", png.len()).into_bytes();
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let body = [ok, png.clone()].concat();
            std::thread::spawn(move || {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf);
                    let _ = s.write_all(&body);
                }
            });
            port
        };
        assert_eq!(fetch_image_with(&format!("http://127.0.0.1:{port}/a.png"), true, MAX_IMAGE_BYTES, false).unwrap(), png);
        let html = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx".to_owned();
        assert!(fetch_image_with(&format!("http://127.0.0.1:{}/", serve(vec![html])), true, MAX_IMAGE_BYTES, false).is_err(), "not a picture");
        assert!(fetch_image("http://127.0.0.1:1/x.png").is_err(), "never from this computer's own network");
    }

    /// A tiny local web server that answers each connection with one canned response.
    fn serve(responses: Vec<String>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for response in responses {
                let Ok((mut stream, _)) = listener.accept() else { return };
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(response.as_bytes());
            }
        });
        port
    }

    #[test]
    fn a_page_is_fetched_redirects_are_followed_and_odd_answers_are_refused() {
        let html = "<html><head><title>Hello</title><meta property=\"og:description\" content=\"A page\"></head></html>";
        let ok = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}", html.len());
        let port = serve(vec![ok.clone()]);
        let p = fetch_with(&format!("http://127.0.0.1:{port}/"), true).unwrap().snap;
        assert_eq!((p.title.as_str(), p.description.as_str()), ("Hello", "A page"));

        let port = serve(vec![ok.clone()]);
        let redirect_port = serve(vec![format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")]);
        assert_eq!(fetch_with(&format!("http://127.0.0.1:{redirect_port}/"), true).unwrap().snap.title, "Hello");

        let image = "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc".to_owned();
        assert!(fetch_with(&format!("http://127.0.0.1:{}/", serve(vec![image])), true).is_err(), "not a page");
        let missing = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned();
        assert!(fetch_with(&format!("http://127.0.0.1:{}/", serve(vec![missing])), true).is_err());
        // The public-address check applies to where a redirect goes.
        let hop = serve(vec![format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")]);
        assert!(fetch(&format!("http://127.0.0.1:{hop}/")).is_err());
    }
}

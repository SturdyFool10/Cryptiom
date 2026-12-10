//! Finding the stream of a video or song on a well-known site, with nothing but HTTPS: no helper program.
//!
//! Each site is asked the way its own web player asks, for the address of a file that [`crate::stream::RangeReader`] can read in ranges.
//! - YouTube (and YouTube Music): the player endpoint, asked as a VR headset's app asks it (in the request's own description of the client), which answers with plain addresses, and sent with that app's own User-Agent. Only the small version a chat
//!   embed shows is played (see `STREAM_MAX_HEIGHT`); a song is the sound-only stream.
//! - Vimeo: the player's configuration, whose progressive files are whole videos with sound.
//! - SoundCloud: the site's public API, with the client id its own pages use (found in its scripts), and the progressive transcoding of a track.
//! - Bandcamp: the page itself, which carries the addresses of its songs' streams.
//!
//! These are the sites' own, undocumented interfaces: they change without notice, and when one stops working the person is told, and `yt-dlp` (if this computer
//! has it) is tried instead (see `stream::resolve`).

use std::io::Read;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use cryptiom_constants::frontend::app::preview::STREAM_MAX_HEIGHT;
use cryptiom_video::stream::{AudioOption, Rendition, StreamSource, SubtitleOption};
use cryptiom_video::Tags;
use serde_json::Value;

use crate::stream::{agent, cue_loader, fetch_cover, opener};

const TIMEOUT: Duration = Duration::from_secs(20);

/// What the player request and the stream reads tell YouTube they are: the VR app whose way of asking is used. The request's own description of the client
/// (`ANDROID_VR`), this name and the addresses it gets back all agree, which is how that app's own requests look; a request that says it is one thing in its body and
/// another in its headers is the odd one out. YouTube's pages, oEmbed, captions and pictures are fetched as an ordinary Chrome on Windows (`BROWSER_USER_AGENT`).
const YOUTUBE_AGENT: &str = "com.google.android.apps.youtube.vr.oculus/1.60.19 (Linux; U; Android 12L; eureka-user Build/SQ3A.220605.009.A1) gzip";

fn get_text(url: &str, headers: &[(&str, &str)], limit: u64) -> Result<String, String> {
    crate::preview::check(url, false)?;
    let mut request = agent(TIMEOUT).get(url);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut response = request.call().map_err(|e| e.to_string())?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(format!("the site answered {status}"));
    }
    let mut bytes = Vec::new();
    response.body_mut().as_reader().take(limit).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn get_json(url: &str, headers: &[(&str, &str)]) -> Result<Value, String> {
    serde_json::from_str(&get_text(url, headers, 8 * 1024 * 1024)?).map_err(|e| format!("the site gave something unreadable: {e}"))
}

fn post_json(url: &str, headers: &[(&str, &str)], body: &str) -> Result<Value, String> {
    crate::preview::check(url, false)?;
    let mut request = agent(TIMEOUT).post(url).header("Content-Type", "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let mut response = request.send(body).map_err(|e| e.to_string())?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(format!("the site answered {status}"));
    }
    let mut bytes = Vec::new();
    response.body_mut().as_reader().take(8 * 1024 * 1024).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| format!("the site gave something unreadable: {e}"))
}

fn text_of(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or_default().trim().to_owned()
}

fn number_of(v: &Value, key: &str) -> f64 {
    v.get(key).and_then(|n| n.as_f64().or_else(|| n.as_str().and_then(|s| s.parse().ok()))).unwrap_or(0.0)
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------
// YouTube

/// The video a YouTube address names: `watch?v=`, `youtu.be/`, `/shorts/`, `/embed/`, `/live/`.
pub fn youtube_id(url: &str) -> Option<String> {
    let rest = url.split("://").nth(1)?;
    let (host, path_query) = rest.split_once('/').unwrap_or((rest, ""));
    let host = host.to_ascii_lowercase();
    let valid = |id: &str| id.len() == 11 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if host == "youtu.be" {
        let id = path_query.split(['?', '#', '/']).next()?;
        return valid(id).then(|| id.to_owned());
    }
    let path = path_query.split(['?', '#']).next().unwrap_or_default();
    let mut parts = path.split('/');
    if let (Some(kind), Some(id)) = (parts.next(), parts.next())
        && ["shorts", "embed", "live", "v"].contains(&kind)
        && valid(id)
    {
        return Some(id.to_owned());
    }
    let query = path_query.split_once('?').map(|(_, q)| q.split('#').next().unwrap_or_default())?;
    query.split('&').find_map(|pair| pair.strip_prefix("v=")).filter(|id| valid(id)).map(str::to_owned)
}

/// What YouTube says about a video, asked the way a VR headset's app asks.
fn youtube_player(id: &str) -> Result<Value, String> {
    let body = serde_json::json!({
        "context": { "client": { "clientName": "ANDROID_VR", "clientVersion": "1.60.19", "deviceMake": "Oculus", "deviceModel": "Quest 3", "androidSdkVersion": 32, "osName": "Android", "osVersion": "12L", "hl": "en", "gl": "US" } },
        "videoId": id,
        "contentCheckOk": true,
        "racyCheckOk": true,
    });
    post_json("https://www.youtube.com/youtubei/v1/player?prettyPrint=false", &[("User-Agent", YOUTUBE_AGENT), ("X-YouTube-Client-Name", "28"), ("X-YouTube-Client-Version", "1.60.19"), ("Origin", "https://www.youtube.com")], &body.to_string())
}

/// The sound tracks YouTube lists (one per language, the default first): (name, address).
fn youtube_sounds(adaptive: &[Value]) -> Vec<(String, String)> {
    // Per track: (id, name, is the default, bitrate, address); the best bitrate of each is kept.
    let mut best: Vec<(String, String, bool, f64, String)> = Vec::new();
    for f in adaptive {
        if !text_of(f, "mimeType").starts_with("audio/mp4") {
            continue;
        }
        let Some(url) = f.get("url").and_then(Value::as_str) else { continue };
        let track = f.get("audioTrack");
        let key = track.map(|t| text_of(t, "id")).unwrap_or_default();
        let label = track.map(|t| text_of(t, "displayName")).filter(|n| !n.is_empty()).unwrap_or_else(|| "Default".to_owned());
        let default = track.and_then(|t| t.get("audioIsDefault")).and_then(Value::as_bool).unwrap_or(true);
        let rate = number_of(f, "bitrate");
        match best.iter().position(|e| e.0 == key) {
            Some(at) => {
                if let Some(slot) = best.get_mut(at).filter(|e| e.3 < rate) {
                    *slot = (key, label, default, rate, url.to_owned());
                }
            }
            None => best.push((key, label, default, rate, url.to_owned())),
        }
    }
    best.sort_by(|a, b| b.2.cmp(&a.2));
    best.into_iter().map(|(_, label, _, _, url)| (label, url)).collect()
}

/// A YouTube answer as a source: with `audio_only`, the sound of the video (a song from YouTube Music); otherwise the small version of its picture.
pub fn youtube_source(v: &Value, audio_only: bool, cover: Option<Arc<[u8]>>) -> Result<StreamSource, String> {
    let status = v.get("playabilityStatus");
    if status.map(|s| text_of(s, "status")).as_deref() != Some("OK") {
        let reason = status.map(|s| text_of(s, "reason")).filter(|r| !r.is_empty()).unwrap_or_else(|| "YouTube would not play it".to_owned());
        return Err(format!("YouTube: {reason}"));
    }
    let data = v.get("streamingData").ok_or("YouTube gave no streams for it")?;
    let list = |key: &str| data.get(key).and_then(Value::as_array).cloned().unwrap_or_default();
    let (formats, adaptive) = (list("formats"), list("adaptiveFormats"));
    let details = v.get("videoDetails");
    let mut source = StreamSource { duration: details.map_or(0.0, |d| number_of(d, "lengthSeconds")), ..StreamSource::default() };
    let headers = vec![("User-Agent".to_owned(), YOUTUBE_AGENT.to_owned())];
    let sounds = youtube_sounds(&adaptive);
    if audio_only {
        let (_, url) = sounds.into_iter().next().ok_or("YouTube gave no sound-only stream for it")?;
        source.audio = vec![AudioOption { label: "Default".to_owned(), open: opener(url, headers) }];
        source.tags = Tags { title: details.map(|d| text_of(d, "title")).unwrap_or_default(), artist: details.map(|d| text_of(d, "author").trim_end_matches(" - Topic").to_owned()).unwrap_or_default(), ..Tags::default() };
        source.cover = cover;
        return Ok(source);
    }
    // A small file with picture and sound together is what a chat embed plays.
    let small = |f: &&Value| {
        let height = number_of(f, "height") as u32;
        height > 0 && height <= STREAM_MAX_HEIGHT && f.get("url").and_then(Value::as_str).is_some()
    };
    let mut muxed: Vec<&Value> = formats.iter().filter(small).collect();
    muxed.sort_by(|a, b| number_of(b, "height").total_cmp(&number_of(a, "height")));
    if !muxed.is_empty() {
        source.renditions = muxed
            .into_iter()
            .filter_map(|f| {
                let url = f.get("url").and_then(Value::as_str)?;
                let height = number_of(f, "height") as u32;
                Some(Rendition { label: format!("{height}p"), height, open: opener(url.to_owned(), headers.clone()), has_audio: true })
            })
            .collect();
    } else {
        // Picture and sound apart: the small H.264 pictures, and the sound tracks.
        let mut pictures: Vec<&Value> = adaptive.iter().filter(small).filter(|f| text_of(f, "mimeType").starts_with("video/mp4")).collect();
        pictures.sort_by(|a, b| number_of(b, "height").total_cmp(&number_of(a, "height")));
        pictures.dedup_by(|a, b| number_of(a, "height") == number_of(b, "height"));
        source.renditions = pictures
            .into_iter()
            .filter_map(|f| {
                let url = f.get("url").and_then(Value::as_str)?;
                let height = number_of(f, "height") as u32;
                Some(Rendition { label: format!("{height}p"), height, open: opener(url.to_owned(), headers.clone()), has_audio: false })
            })
            .collect();
        source.audio = sounds.into_iter().map(|(label, url)| AudioOption { label, open: opener(url, headers.clone()) }).collect();
        if source.audio.is_empty() {
            return Err("YouTube gave a picture but no sound for it".into());
        }
    }
    if source.renditions.is_empty() {
        return Err("YouTube has no small version of it to play".into());
    }
    source.subtitles = youtube_captions(v);
    Ok(source)
}

/// The caption tracks YouTube lists for a video.
fn youtube_captions(v: &Value) -> Vec<SubtitleOption> {
    let Some(tracks) = v.get("captions").and_then(|c| c.get("playerCaptionsTracklistRenderer")).and_then(|r| r.get("captionTracks")).and_then(Value::as_array) else { return Vec::new() };
    tracks
        .iter()
        .filter_map(|t| {
            let base = t.get("baseUrl").and_then(Value::as_str)?;
            let name = t.get("name").and_then(|n| n.get("simpleText").and_then(Value::as_str).or_else(|| n.get("runs").and_then(Value::as_array).and_then(|r| r.first()).and_then(|r| r.get("text")).and_then(Value::as_str))).unwrap_or("Captions");
            let automatic = t.get("kind").and_then(Value::as_str) == Some("asr");
            Some(SubtitleOption { label: if automatic { format!("{name} (automatic)") } else { name.to_owned() }, load: cue_loader(format!("{base}&fmt=vtt")) })
        })
        .take(24)
        .collect()
}

/// The small version of a YouTube video, found with nothing but HTTPS.
pub fn youtube_video(url: &str) -> Result<StreamSource, String> {
    let id = youtube_id(url).ok_or("that is not an address of a YouTube video")?;
    youtube_source(&youtube_player(&id)?, false, None)
}

/// The sound of a YouTube (Music) video, with its title, artist and cover.
pub fn youtube_song(url: &str) -> Result<StreamSource, String> {
    let id = youtube_id(url).ok_or("that is not an address of a YouTube video")?;
    let v = youtube_player(&id)?;
    let thumbnail = v.get("videoDetails").and_then(|d| d.get("thumbnail")).and_then(|t| t.get("thumbnails")).and_then(Value::as_array).and_then(|t| t.last()).and_then(|t| t.get("url")).and_then(Value::as_str);
    let cover = thumbnail.and_then(|u| fetch_cover(u).ok());
    youtube_source(&v, true, cover)
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------
// Vimeo

/// The video a Vimeo address names: its last all-digit part.
pub fn vimeo_id(url: &str) -> Option<String> {
    let rest = url.split("://").nth(1)?;
    let path = rest.split_once('/')?.1.split(['?', '#']).next().unwrap_or_default();
    path.split('/').rev().find(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit())).map(str::to_owned)
}

/// A Vimeo player configuration as a source: its progressive files (picture and sound together), tallest first, starting at 720p or the next size down.
pub fn vimeo_source(v: &Value) -> Result<StreamSource, String> {
    let files = v.get("request").and_then(|r| r.get("files")).and_then(|f| f.get("progressive")).and_then(Value::as_array).ok_or("Vimeo offers no file for it that can be played as it arrives")?;
    let mut list: Vec<(u32, &str)> = files.iter().filter_map(|f| Some((number_of(f, "height") as u32, f.get("url").and_then(Value::as_str)?))).filter(|(h, _)| *h > 0).collect();
    list.sort_by(|a, b| b.0.cmp(&a.0));
    list.dedup_by(|a, b| a.0 == b.0);
    if list.is_empty() {
        return Err("Vimeo offers no file for it that can be played as it arrives".into());
    }
    let start = list.iter().position(|(h, _)| *h <= 720).unwrap_or_else(|| list.len().saturating_sub(1));
    let renditions = list.into_iter().map(|(height, url)| Rendition { label: format!("{height}p"), height, open: opener(url.to_owned(), Vec::new()), has_audio: true }).collect();
    let subtitles = v
        .get("request")
        .and_then(|r| r.get("text_tracks"))
        .and_then(Value::as_array)
        .map(|tracks| {
            tracks
                .iter()
                .filter_map(|t| {
                    let url = t.get("url").and_then(Value::as_str)?;
                    let full = if url.starts_with('/') { format!("https://player.vimeo.com{url}") } else { url.to_owned() };
                    Some(SubtitleOption { label: text_of(t, "label"), load: cue_loader(full) })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(StreamSource { renditions, subtitles, duration: v.get("video").map_or(0.0, |d| number_of(d, "duration")), start_rendition: start, ..StreamSource::default() })
}

pub fn vimeo_video(url: &str) -> Result<StreamSource, String> {
    let id = vimeo_id(url).ok_or("that is not an address of a Vimeo video")?;
    vimeo_source(&get_json(&format!("https://player.vimeo.com/video/{id}/config"), &[("User-Agent", "Mozilla/5.0 (compatible; Cryptiom)")])?)
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------
// SoundCloud

/// The client id the site's own pages use, found in its scripts; kept for the next song.
fn soundcloud_client_id(fresh: bool) -> Result<String, String> {
    static KEPT: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    let kept = KEPT.get_or_init(|| Mutex::new(None));
    if !fresh && let Some(id) = kept.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone() {
        return Ok(id);
    }
    let page = get_text("https://soundcloud.com/", &[("User-Agent", "Mozilla/5.0 (compatible; Cryptiom)")], 2 * 1024 * 1024)?;
    for script in script_addresses(&page).iter().rev() {
        let Ok(js) = get_text(script, &[], 8 * 1024 * 1024) else { continue };
        if let Some(id) = client_id_in(&js) {
            *kept.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(id.clone());
            return Ok(id);
        }
    }
    Err("SoundCloud's client id could not be found".into())
}

/// The addresses of the site's script files on a page.
fn script_addresses(page: &str) -> Vec<String> {
    const START: &str = "https://a-v2.sndcdn.com/assets/";
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(i) = page.get(from..).and_then(|rest| rest.find(START)) {
        let start = from + i;
        let Some(end) = page.get(start..).and_then(|rest| rest.find(".js")) else { break };
        if let Some(address) = page.get(start..start + end + 3) {
            found.push(address.to_owned());
        }
        from = start + end + 3;
    }
    found
}

/// The client id a script names (`client_id:"` and 32 letters and digits).
fn client_id_in(js: &str) -> Option<String> {
    let at = js.find("client_id:\"")? + "client_id:\"".len();
    let id: String = js.get(at..)?.chars().take(32).collect();
    (id.len() == 32 && id.chars().all(|c| c.is_ascii_alphanumeric())).then_some(id)
}

/// One SoundCloud track as a source: the address its progressive (whole file) transcoding gives, and its tags and cover.
fn soundcloud_track(t: &Value, client_id: &str) -> Result<StreamSource, String> {
    let transcoding = t.get("media").and_then(|m| m.get("transcodings")).and_then(Value::as_array).and_then(|list| list.iter().find(|x| x.get("format").and_then(|f| f.get("protocol")).and_then(Value::as_str) == Some("progressive"))).ok_or("this track only streams in pieces, which this app cannot play yet")?;
    let base = transcoding.get("url").and_then(Value::as_str).ok_or("SoundCloud gave no address for the track")?;
    let authorization = text_of(t, "track_authorization");
    let link = format!("{base}{}client_id={client_id}&track_authorization={authorization}", if base.contains('?') { "&" } else { "?" });
    let file = text_of(&get_json(&link, &[])?, "url");
    if file.is_empty() {
        return Err("SoundCloud gave no file for the track".into());
    }
    let artwork = t.get("artwork_url").and_then(Value::as_str).or_else(|| t.get("user").and_then(|u| u.get("avatar_url")).and_then(Value::as_str)).map(|a| a.replace("-large", "-t500x500"));
    let tags = Tags { title: text_of(t, "title"), artist: t.get("user").map(|u| text_of(u, "username")).unwrap_or_default(), year: text_of(t, "created_at").chars().take(4).collect(), ..Tags::default() };
    let duration = number_of(t, "full_duration").max(number_of(t, "duration")) / 1000.0;
    Ok(StreamSource { audio: vec![AudioOption { label: "Default".to_owned(), open: opener(file, Vec::new()) }], duration, tags, cover: artwork.and_then(|a| fetch_cover(&a).ok()), ..StreamSource::default() })
}

/// A SoundCloud address as a song, and the songs of its set when it is one.
pub fn soundcloud_song(url: &str) -> Result<(StreamSource, Vec<(String, String)>), String> {
    let mut last = String::new();
    for attempt in 0..2 {
        let id = soundcloud_client_id(attempt > 0)?;
        let resolved = get_json(&format!("https://api-v2.soundcloud.com/resolve?url={}&client_id={id}", crate::preview::percent_encode(url)), &[]);
        let v = match resolved {
            Ok(v) => v,
            // A client id that has gone stale is answered with 401 or 403: find the current one and ask again.
            Err(e) => {
                last = e;
                continue;
            }
        };
        if text_of(&v, "kind") != "playlist" {
            return Ok((soundcloud_track(&v, &id)?, Vec::new()));
        }
        let stubs: Vec<&Value> = v.get("tracks").and_then(Value::as_array).map(|t| t.iter().collect()).unwrap_or_default();
        // The first few come whole; the rest only as numbers, to be asked for together.
        let missing: Vec<String> = stubs.iter().filter(|t| t.get("title").is_none()).filter_map(|t| t.get("id").and_then(Value::as_i64)).map(|n| n.to_string()).take(50).collect();
        let mut hydrated: Vec<Value> = Vec::new();
        if !missing.is_empty()
            && let Ok(Value::Array(list)) = get_json(&format!("https://api-v2.soundcloud.com/tracks?ids={}&client_id={id}", missing.join(",")), &[])
        {
            hydrated = list;
        }
        let whole: Vec<&Value> = stubs
            .iter()
            .filter_map(|t| if t.get("title").is_some() { Some(*t) } else { t.get("id").and_then(Value::as_i64).and_then(|n| hydrated.iter().find(|h| h.get("id").and_then(Value::as_i64) == Some(n))) })
            .collect();
        let queue: Vec<(String, String)> = whole.iter().filter_map(|t| Some((t.get("permalink_url").and_then(Value::as_str)?.to_owned(), text_of(t, "title")))).collect();
        let first = whole.first().ok_or("that set has no songs")?;
        let mut source = soundcloud_track(first, &id)?;
        if source.tags.album.is_empty() {
            source.tags.album = text_of(&v, "title");
        }
        return Ok((source, queue));
    }
    Err(last)
}

// ---------------------------------------------------------------------------------------------------------------------------------------------------------
// Bandcamp

/// A page's attribute value with its HTML escapes undone.
fn unescape(s: &str) -> String {
    s.replace("&quot;", "\"").replace("&#39;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

/// The JSON a Bandcamp page keeps in its `data-tralbum` attribute.
fn bandcamp_data(page: &str) -> Result<Value, String> {
    const KEY: &str = "data-tralbum=\"";
    let start = page.find(KEY).ok_or("that Bandcamp page has no songs on it")? + KEY.len();
    let end = page.get(start..).and_then(|rest| rest.find('"')).ok_or("that Bandcamp page is cut short")? + start;
    serde_json::from_str(&unescape(page.get(start..end).unwrap_or_default())).map_err(|e| format!("Bandcamp's data was unreadable: {e}"))
}

/// A Bandcamp page's data as the first playable song, and the songs of its album when it has several.
fn bandcamp_source(data: &Value, origin: &str) -> Result<(StreamSource, Vec<(String, String)>), String> {
    let tracks = data.get("trackinfo").and_then(Value::as_array).ok_or("that Bandcamp page has no songs on it")?;
    let stream_of = |t: &Value| -> Option<String> {
        let file = t.get("file")?.as_object()?;
        file.get("mp3-128").or_else(|| file.values().next()).and_then(Value::as_str).map(|u| if u.starts_with("//") { format!("https:{u}") } else { u.to_owned() })
    };
    let playable: Vec<&Value> = tracks.iter().filter(|t| stream_of(t).is_some()).collect();
    let first = playable.first().ok_or("none of the songs on that page can be heard without buying them")?;
    let queue: Vec<(String, String)> = if playable.len() > 1 { playable.iter().filter_map(|t| Some((format!("{origin}{}", t.get("title_link").and_then(Value::as_str)?), text_of(t, "title")))).collect() } else { Vec::new() };
    let art = data.get("art_id").and_then(Value::as_i64).map(|id| format!("https://f4.bcbits.com/img/a{id}_16.jpg"));
    let album = if tracks.len() > 1 { data.get("current").map(|c| text_of(c, "title")).unwrap_or_default() } else { String::new() };
    let year = data.get("current").map(|c| text_of(c, "release_date")).unwrap_or_default().split_whitespace().find(|w| w.len() == 4 && w.chars().all(|c| c.is_ascii_digit())).unwrap_or_default().to_owned();
    let stream = stream_of(first).ok_or("no stream for the song")?;
    let source = StreamSource {
        audio: vec![AudioOption { label: "Default".to_owned(), open: opener(stream, Vec::new()) }],
        duration: number_of(first, "duration"),
        tags: Tags { title: text_of(first, "title"), artist: text_of(data, "artist"), album, year, track: String::new() },
        cover: art.and_then(|a| fetch_cover(&a).ok()),
        ..StreamSource::default()
    };
    Ok((source, queue))
}

pub fn bandcamp_song(url: &str) -> Result<(StreamSource, Vec<(String, String)>), String> {
    let page = get_text(url, &[("User-Agent", "Mozilla/5.0 (compatible; Cryptiom)")], 3 * 1024 * 1024)?;
    let scheme_host: String = url.split('/').take(3).collect::<Vec<_>>().join("/");
    bandcamp_source(&bandcamp_data(&page)?, &scheme_host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_youtube_video_is_named_by_its_address() {
        assert_eq!(youtube_id("https://www.youtube.com/watch?v=fFiGWddOs4M&t=3").as_deref(), Some("fFiGWddOs4M"));
        assert_eq!(youtube_id("https://youtu.be/fFiGWddOs4M?si=x").as_deref(), Some("fFiGWddOs4M"));
        assert_eq!(youtube_id("https://music.youtube.com/watch?list=L&v=fFiGWddOs4M").as_deref(), Some("fFiGWddOs4M"));
        assert_eq!(youtube_id("https://www.youtube.com/shorts/fFiGWddOs4M").as_deref(), Some("fFiGWddOs4M"));
        assert_eq!(youtube_id("https://www.youtube.com/"), None);
        assert_eq!(youtube_id("https://www.youtube.com/watch?v=short"), None);
    }

    #[test]
    fn youtube_gives_a_small_file_with_sound_or_a_small_picture_and_a_sound() {
        let muxed: Value = serde_json::from_str(r#"{"playabilityStatus":{"status":"OK"},"videoDetails":{"lengthSeconds":"212"},"streamingData":{"formats":[{"url":"https://g/18","height":360,"mimeType":"video/mp4"},{"url":"https://g/22","height":720,"mimeType":"video/mp4"}],"adaptiveFormats":[]}}"#).unwrap_or_default();
        let source = youtube_source(&muxed, false, None).unwrap_or_default();
        assert_eq!(source.renditions.iter().map(|r| (r.label.as_str(), r.has_audio)).collect::<Vec<_>>(), vec![("360p", true)], "nothing above the small size");
        assert_eq!(source.duration, 212.0);
        let apart: Value = serde_json::from_str(r#"{"playabilityStatus":{"status":"OK"},"streamingData":{"formats":[],"adaptiveFormats":[
            {"url":"https://g/v360","height":360,"mimeType":"video/mp4; codecs=\"avc1\""},{"url":"https://g/v1080","height":1080,"mimeType":"video/mp4; codecs=\"avc1\""},
            {"url":"https://g/a140","mimeType":"audio/mp4; codecs=\"mp4a\"","bitrate":130000},{"url":"https://g/a139","mimeType":"audio/mp4; codecs=\"mp4a\"","bitrate":48000}]}}"#).unwrap_or_default();
        let source = youtube_source(&apart, false, None).unwrap_or_default();
        assert_eq!((source.renditions.len(), source.audio.len()), (1, 1));
        let song = youtube_source(&apart, true, None).unwrap_or_default();
        assert!(song.renditions.is_empty() && song.audio.len() == 1, "a song is the sound alone");
        let refused: Value = serde_json::from_str(r#"{"playabilityStatus":{"status":"LOGIN_REQUIRED","reason":"Sign in to confirm your age"}}"#).unwrap_or_default();
        assert_eq!(youtube_source(&refused, false, None).err().as_deref(), Some("YouTube: Sign in to confirm your age"));
    }

    #[test]
    fn a_vimeo_video_and_its_files() {
        assert_eq!(vimeo_id("https://vimeo.com/76979871").as_deref(), Some("76979871"));
        assert_eq!(vimeo_id("https://vimeo.com/channels/staffpicks/76979871?x=1").as_deref(), Some("76979871"));
        assert_eq!(vimeo_id("https://player.vimeo.com/video/76979871").as_deref(), Some("76979871"));
        let config: Value = serde_json::from_str(r#"{"video":{"duration":61},"request":{"files":{"progressive":[{"url":"https://v/360","height":360},{"url":"https://v/1080","height":1080},{"url":"https://v/720","height":720}]}}}"#).unwrap_or_default();
        let source = vimeo_source(&config).unwrap_or_default();
        assert_eq!(source.renditions.iter().map(|r| r.label.as_str()).collect::<Vec<_>>(), vec!["1080p", "720p", "360p"]);
        assert_eq!(source.start_rendition, 1, "720p first");
    }

    #[test]
    fn soundcloud_scripts_and_client_id_are_found() {
        let page = r#"<script crossorigin src="https://a-v2.sndcdn.com/assets/0-abc.js"></script><script crossorigin src="https://a-v2.sndcdn.com/assets/1-def.js"></script>"#;
        assert_eq!(script_addresses(page), vec!["https://a-v2.sndcdn.com/assets/0-abc.js", "https://a-v2.sndcdn.com/assets/1-def.js"]);
        assert_eq!(client_id_in(r#"x={client_id:"aBcDeFgHiJkLmNoPqRsTuVwXyZ012345",v:1}"#).as_deref(), Some("aBcDeFgHiJkLmNoPqRsTuVwXyZ012345"));
        assert_eq!(client_id_in("nothing here"), None);
    }

    #[test]
    fn bandcamp_pages_carry_their_songs() {
        let page = r#"<div id="p" data-tralbum="{&quot;artist&quot;:&quot;The Band&quot;,&quot;art_id&quot;:0,&quot;current&quot;:{&quot;title&quot;:&quot;The Album&quot;,&quot;release_date&quot;:&quot;01 Jan 2020 00:00:00 GMT&quot;},&quot;trackinfo&quot;:[{&quot;title&quot;:&quot;One&quot;,&quot;duration&quot;:61.5,&quot;title_link&quot;:&quot;/track/one&quot;,&quot;file&quot;:{&quot;mp3-128&quot;:&quot;https://t4.bcbits.com/stream/1&quot;}},{&quot;title&quot;:&quot;Two&quot;,&quot;title_link&quot;:&quot;/track/two&quot;,&quot;file&quot;:null},{&quot;title&quot;:&quot;Three&quot;,&quot;title_link&quot;:&quot;/track/three&quot;,&quot;file&quot;:{&quot;mp3-128&quot;:&quot;https://t4.bcbits.com/stream/3&quot;}}]}"></div>"#;
        let data = bandcamp_data(page).unwrap_or_default();
        let (source, queue) = bandcamp_source(&data, "https://theband.bandcamp.com").unwrap_or_default();
        assert_eq!((source.tags.title.as_str(), source.tags.artist.as_str(), source.tags.album.as_str(), source.tags.year.as_str()), ("One", "The Band", "The Album", "2020"));
        assert_eq!(queue, vec![("https://theband.bandcamp.com/track/one".to_owned(), "One".to_owned()), ("https://theband.bandcamp.com/track/three".to_owned(), "Three".to_owned())], "the song nobody can hear without buying is left out");
    }
}

//! Playing a video site's video as it arrives.
//!
//! From YouTube only the small version that chat embeds show is played (up to [`STREAM_MAX_HEIGHT`] tall); other sites are played at what they offer. Either way
//! it is only as it is watched: pieces are kept in memory a little ahead of the player and dropped behind it, and nothing is saved or offered to be saved.
//!
//! The program finds the streams of YouTube, Vimeo, SoundCloud and Bandcamp itself (`sites`); for other sites `yt-dlp` is asked, if this computer has it (and it is
//! tried when the site's own way stops working). It is asked what a page offers: the sizes of the picture, the sound tracks and the captions, each with the address of its
//! own file. Nothing is downloaded whole. Each file is read through a [`RangeReader`]: a seekable reader that fetches the file in pieces over HTTPS, keeping a
//! stretch ahead of the player in memory, so playing starts at once, a pause for the network shows as buffering, and a jump anywhere in the video asks for
//! just the piece it lands in. The player ([`cryptiom_video::Player`]) reads these as if they were files.

use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use cryptiom_video::{Cue, Tags};
use cryptiom_video::stream::{AudioOption, CueLoader, MediaRead, Opener, Rendition, StreamSource, SubtitleOption};
use serde_json::Value;

use cryptiom_constants::frontend::app::preview::{BROWSER_USER_AGENT, MAX_COVER_BYTES};
use cryptiom_constants::frontend::app::preview::STREAM_MAX_HEIGHT;

/// How much is asked of the server at a time, and how many pieces are kept ahead of and behind the player.
const CHUNK: u64 = 2 * 1024 * 1024;
const AHEAD: u64 = 12;
const BEHIND: u64 = 2;
/// How long a read waits for the network before it is given up on, and how long one request may take.
const STALL_LIMIT: Duration = Duration::from_secs(30);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// How long `yt-dlp` may take to say what a page offers.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(60);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder().timeout_global(Some(timeout)).http_status_as_error(false).build().into()
}

/// The bytes `start..=end` of the file at `url`, and the file's whole length when the server says it.
fn fetch_range(url: &str, headers: &[(String, String)], start: u64, end: u64) -> Result<(Vec<u8>, Option<u64>), String> {
    let mut request = agent(REQUEST_TIMEOUT).get(url);
    for (name, value) in headers {
        request = request.header(name.as_str(), value.as_str());
    }
    // A file of YouTube's is asked for as a browser asks, unless the caller named itself.
    if !headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("user-agent")) {
        request = request.header("User-Agent", crate::preview::user_agent_for(url));
    }
    let mut response = request.header("Range", format!("bytes={start}-{end}")).call().map_err(|e| e.to_string())?;
    let status = response.status().as_u16();
    let total = response.headers().get("content-range").and_then(|v| v.to_str().ok()).and_then(|v| v.rsplit('/').next()).and_then(|t| t.trim().parse::<u64>().ok());
    match status {
        206 => {}
        // A server that ignores the range sends the whole file from the start: only usable for the start, and it cannot be jumped around in.
        200 if start == 0 => return Err("the server does not serve parts of the file, so it cannot be played as it arrives".into()),
        other => return Err(format!("the server answered {other}")),
    }
    let mut bytes = Vec::new();
    response.body_mut().as_reader().take(end - start + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    Ok((bytes, total))
}

struct Cache {
    have: HashMap<u64, Arc<Vec<u8>>>,
    failed: Option<String>,
}

/// What a reader and its download thread share.
struct Net {
    url: String,
    headers: Vec<(String, String)>,
    len: u64,
    cache: Mutex<Cache>,
    signal: Condvar,
    /// The piece the player is reading.
    cursor: AtomicU64,
    stop: AtomicBool,
}

/// A seekable reader over a file on the network: a thread keeps the pieces from the one being read to a stretch ahead of it.
pub struct RangeReader {
    net: Arc<Net>,
    pos: u64,
    stalled: Arc<AtomicBool>,
}

impl RangeReader {
    /// Opens `url` (a public address): asks for its first piece, which also tells how long the file is, and starts reading ahead.
    pub fn open(url: &str, headers: &[(String, String)], stalled: Arc<AtomicBool>) -> Result<Self, String> {
        crate::preview::check(url, false)?;
        let (first, total) = fetch_range(url, headers, 0, CHUNK - 1)?;
        let len = total.ok_or("the server does not say how long the file is")?;
        let mut have = HashMap::new();
        have.insert(0, Arc::new(first));
        let net = Arc::new(Net { url: url.to_owned(), headers: headers.to_vec(), len, cache: Mutex::new(Cache { have, failed: None }), signal: Condvar::new(), cursor: AtomicU64::new(0), stop: AtomicBool::new(false) });
        let worker = net.clone();
        std::thread::Builder::new().name("stream download".into()).spawn(move || download(&worker)).map_err(|e| format!("could not start the download: {e}"))?;
        Ok(Self { net, pos: 0, stalled })
    }
}

impl Drop for RangeReader {
    fn drop(&mut self) {
        self.net.stop.store(true, Ordering::Relaxed);
        self.net.signal.notify_all();
        self.stalled.store(false, Ordering::Relaxed);
    }
}

/// Keeps the window of pieces around the player's place filled, dropping the ones it has left behind.
fn download(net: &Net) {
    let last = net.len.saturating_sub(1) / CHUNK;
    loop {
        if net.stop.load(Ordering::Relaxed) {
            return;
        }
        let cursor = net.cursor.load(Ordering::Relaxed);
        let wanted = {
            let mut cache = lock(&net.cache);
            cache.have.retain(|k, _| *k + BEHIND >= cursor && *k <= cursor + AHEAD);
            (cursor..=cursor + AHEAD).take_while(|c| *c <= last).find(|c| !cache.have.contains_key(c))
        };
        let Some(chunk) = wanted else {
            // Everything in the window is here: sleep until the player moves (or a moment passes).
            let cache = lock(&net.cache);
            drop(net.signal.wait_timeout(cache, Duration::from_millis(200)).unwrap_or_else(PoisonError::into_inner));
            continue;
        };
        let start = chunk * CHUNK;
        let end = (start + CHUNK - 1).min(net.len.saturating_sub(1));
        let expected = end - start + 1;
        let mut result = Err(String::new());
        for attempt in 0..3 {
            if net.stop.load(Ordering::Relaxed) {
                return;
            }
            result = fetch_range(&net.url, &net.headers, start, end).and_then(|(bytes, _)| if bytes.len() as u64 == expected { Ok(bytes) } else { Err("the server sent less than it was asked for".to_owned()) });
            if result.is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(300 * (attempt + 1)));
        }
        let mut cache = lock(&net.cache);
        match result {
            Ok(bytes) => {
                cache.have.insert(chunk, Arc::new(bytes));
                cache.failed = None;
            }
            Err(e) => {
                tracing::debug!(error = %e, chunk, "a piece of the video could not be fetched");
                cache.failed = Some(e);
            }
        }
        drop(cache);
        net.signal.notify_all();
        // Give a failing server a moment before the piece is asked for again.
        if lock(&net.cache).failed.is_some() {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

impl Read for RangeReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.pos >= self.net.len {
            return Ok(0);
        }
        let chunk = self.pos / CHUNK;
        self.net.cursor.store(chunk, Ordering::Relaxed);
        let started = Instant::now();
        let mut cache = lock(&self.net.cache);
        loop {
            if let Some(piece) = cache.have.get(&chunk).cloned() {
                drop(cache);
                self.stalled.store(false, Ordering::Relaxed);
                let offset = usize::try_from(self.pos - chunk * CHUNK).unwrap_or(usize::MAX);
                let part = piece.get(offset..).unwrap_or_default();
                let n = part.len().min(out.len());
                if let (Some(to), Some(from)) = (out.get_mut(..n), part.get(..n)) {
                    to.copy_from_slice(from);
                }
                self.pos += n as u64;
                return Ok(n);
            }
            if let Some(why) = cache.failed.clone() {
                self.stalled.store(false, Ordering::Relaxed);
                return Err(io::Error::other(why));
            }
            if started.elapsed() > STALL_LIMIT {
                self.stalled.store(false, Ordering::Relaxed);
                return Err(io::Error::new(io::ErrorKind::TimedOut, "the network did not answer"));
            }
            // Waiting for the network: the player shows it as buffering, and the download thread is told where the player is.
            self.stalled.store(true, Ordering::Relaxed);
            self.net.signal.notify_all();
            cache = self.net.signal.wait_timeout(cache, Duration::from_millis(250)).map(|(guard, _)| guard).unwrap_or_else(|e| e.into_inner().0);
        }
    }
}

impl Seek for RangeReader {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let target = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
            SeekFrom::End(d) => self.net.len.checked_add_signed(d),
        };
        let target = target.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a seek before the start"))?;
        self.pos = target;
        Ok(target)
    }
}

/// The headers `yt-dlp` says a file needs (a browser's), without the ones that are the reader's to set.
fn headers_of(v: &Value) -> Vec<(String, String)> {
    v.get("http_headers")
        .and_then(Value::as_object)
        .map(|o| o.iter().filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned()))).filter(|(k, _)| !["range", "host", "accept-encoding", "connection"].contains(&k.to_ascii_lowercase().as_str())).collect())
        .unwrap_or_default()
}

pub(crate) fn opener(url: String, headers: Vec<(String, String)>) -> Opener {
    Arc::new(move |stalled| RangeReader::open(&url, &headers, stalled).map(|r| Box::new(r) as Box<dyn MediaRead>))
}

/// Runs `yt-dlp` for the JSON that describes `url`, waiting no longer than [`RESOLVE_TIMEOUT`].
fn describe(url: &str) -> Result<Value, String> {
    describe_with(url, &["--no-playlist"])
}

/// [`describe`], with more of what to tell `yt-dlp` (whether a page that is a list is taken as one).
fn describe_with(url: &str, more: &[&str]) -> Result<Value, String> {
    let mut command = Command::new("yt-dlp");
    command.args(["-J", "--no-warnings", "--socket-timeout", "20"]);
    // YouTube is told this is an ordinary Chrome, as it is by everything else that asks it (see `preview::user_agent_for`). `yt-dlp` lists the headers its files need
    // (this one among them), and the reader that plays them sends the same.
    let agent = crate::preview::user_agent_for(url);
    if agent == BROWSER_USER_AGENT {
        command.args(["--user-agent", agent]);
    }
    let mut child = command
        .args(more)
        .args(["--", url])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("yt-dlp could not be started ({e}); it must be installed to play videos from video sites"))?;
    let drain = |stream: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut s) = stream {
                let _ = s.read_to_end(&mut bytes);
            }
            bytes
        })
    };
    let out = drain(child.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>));
    let errors = drain(child.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>));
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() > RESOLVE_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("yt-dlp took too long".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(e.to_string()),
        }
    };
    let stdout = out.join().unwrap_or_default();
    let stderr = errors.join().unwrap_or_default();
    if !status.success() {
        let why = String::from_utf8_lossy(&stderr).lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("it failed").trim().chars().take(240).collect::<String>();
        return Err(format!("yt-dlp: {why}"));
    }
    serde_json::from_slice(&stdout).map_err(|e| format!("yt-dlp gave something unreadable: {e}"))
}

/// Whether `url` is on `domain` (or a subdomain of it).
fn on_domain(url: &str, domain: &str) -> bool {
    let host = url.split("://").nth(1).and_then(|rest| rest.split(['/', '?', '#']).next()).and_then(|a| a.split('@').next_back()).and_then(|h| h.split(':').next()).unwrap_or_default().to_ascii_lowercase();
    host == domain || host.ends_with(&format!(".{domain}"))
}

/// What the program itself could not do, said by the person's word for it when `yt-dlp` is not there to try instead.
fn without_helper(native: Option<String>, helper: String) -> String {
    match native {
        Some(own) if helper.contains("could not be started") => own,
        _ => helper,
    }
}

/// What a video page offers, ready for [`cryptiom_video::Player::open_stream`]: found by the program itself for YouTube and Vimeo (see `sites`), else (or when that
/// fails) with `yt-dlp`, if this computer has it.
pub fn resolve(url: &str) -> Result<StreamSource, String> {
    crate::preview::check(url, false)?;
    let own = if is_youtube(url) {
        Some(crate::sites::youtube_video(url))
    } else if on_domain(url, "vimeo.com") {
        Some(crate::sites::vimeo_video(url))
    } else {
        None
    };
    let native_error = match own {
        Some(Ok(source)) => return Ok(source),
        Some(Err(e)) => {
            tracing::debug!(error = %e, "the site's own way of finding the stream failed");
            Some(e)
        }
        None => None,
    };
    match describe(url) {
        Ok(json) => source_from(&json, is_youtube(url).then_some(STREAM_MAX_HEIGHT)),
        Err(e) => Err(without_helper(native_error, e)),
    }
}

/// Whether `url` is a page of YouTube.
fn is_youtube(url: &str) -> bool {
    let host = url.split("://").nth(1).and_then(|rest| rest.split(['/', '?', '#']).next()).and_then(|a| a.split('@').next_back()).and_then(|h| h.split(':').next()).unwrap_or_default().to_ascii_lowercase();
    host == "youtu.be" || host == "youtube.com" || host.ends_with(".youtube.com")
}

/// A song of a music site, found with `yt-dlp`, ready for [`cryptiom_video::Player::open_stream`]; and, when the page is an album or playlist, its songs as (address,
/// title). Only the first song of a list is looked into at once; the others are resolved as they are played.
pub fn resolve_audio(url: &str) -> Result<(StreamSource, Vec<(String, String)>), String> {
    crate::preview::check(url, false)?;
    // SoundCloud, Bandcamp and YouTube are done by the program itself (see `sites`); anything else, or a failure, goes to `yt-dlp`.
    let own = if on_domain(url, "soundcloud.com") {
        Some(crate::sites::soundcloud_song(url))
    } else if on_domain(url, "bandcamp.com") {
        Some(crate::sites::bandcamp_song(url))
    } else if is_youtube(url) {
        Some(crate::sites::youtube_song(url).map(|source| (source, Vec::new())))
    } else {
        None
    };
    let native_error = match own {
        Some(Ok(found)) => return Ok(found),
        Some(Err(e)) => {
            tracing::debug!(error = %e, "the site's own way of finding the song failed");
            Some(e)
        }
        None => None,
    };
    resolve_audio_with_helper(url).map_err(|e| without_helper(native_error, e))
}

/// A song found with `yt-dlp`.
fn resolve_audio_with_helper(url: &str) -> Result<(StreamSource, Vec<(String, String)>), String> {
    let first = describe_with(url, &["--yes-playlist", "--flat-playlist"])?;
    if first.get("_type").and_then(Value::as_str) != Some("playlist") {
        return Ok((audio_source_from(&first)?, Vec::new()));
    }
    let queue: Vec<(String, String)> = first
        .get("entries")
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|e| {
                    let address = e.get("url").or_else(|| e.get("webpage_url")).and_then(Value::as_str)?;
                    // Only addresses of the music sites the player knows: whatever the list names is not fetched.
                    cryptiom_client_model::links::audio_site(address).then(|| (address.to_owned(), e.get("title").and_then(Value::as_str).unwrap_or("Track").to_owned()))
                })
                .take(200)
                .collect()
        })
        .unwrap_or_default();
    let head = queue.first().map(|(address, _)| address.clone()).ok_or("that list has no songs this app can play")?;
    crate::preview::check(&head, false)?;
    Ok((audio_source_from(&describe(&head)?)?, queue))
}

/// A song as a source: its best sound-only file, what it is called, and its cover picture.
fn audio_source_from(v: &Value) -> Result<StreamSource, String> {
    let all = formats_of(v);
    let best = all.iter().filter(|(_, video, audio)| !*video && *audio).map(|(f, ..)| f).max_by(|a, b| a.rate.total_cmp(&b.rate)).ok_or("that song has no stream this app can play as it arrives (it may only come as a playlist of pieces)")?;
    let text = |keys: &[&str]| keys.iter().find_map(|k| v.get(*k).and_then(Value::as_str).filter(|s| !s.trim().is_empty())).unwrap_or_default().trim().to_owned();
    let year = v.get("release_year").and_then(Value::as_i64).map(|y| y.to_string()).unwrap_or_else(|| text(&["upload_date"]).chars().take(4).collect());
    let tags = Tags { title: text(&["track", "title"]), artist: text(&["artist", "creator", "uploader", "channel"]), album: text(&["album"]), year, track: String::new() };
    let cover_url = v.get("thumbnail").and_then(Value::as_str).map(str::to_owned).or_else(|| v.get("thumbnails").and_then(Value::as_array).and_then(|t| t.last()).and_then(|t| t.get("url")).and_then(Value::as_str).map(str::to_owned));
    Ok(StreamSource {
        audio: vec![AudioOption { label: "Default".to_owned(), open: opener(best.url.clone(), best.headers.clone()) }],
        duration: v.get("duration").and_then(Value::as_f64).unwrap_or(0.0),
        tags,
        cover: cover_url.and_then(|u| fetch_cover(&u).map_err(|e| tracing::debug!(error = %e, "no cover")).ok()),
        ..StreamSource::default()
    })
}

/// The cover picture at `url` (a public address), as its file's bytes.
pub(crate) fn fetch_cover(url: &str) -> Result<Arc<[u8]>, String> {
    crate::preview::check(url, false)?;
    let mut response = agent(REQUEST_TIMEOUT).get(url).header("User-Agent", crate::preview::user_agent_for(url)).call().map_err(|e| e.to_string())?;
    if response.status().as_u16() != 200 {
        return Err(format!("the cover answered {}", response.status().as_u16()));
    }
    let mut bytes = Vec::new();
    response.body_mut().as_reader().take(MAX_COVER_BYTES + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_COVER_BYTES {
        return Err("the cover is too big".into());
    }
    Ok(Arc::from(bytes))
}

/// One file of a page, as `yt-dlp` lists it.
struct Format {
    url: String,
    headers: Vec<(String, String)>,
    height: u32,
    fps: u32,
    rate: f64,
    ext: String,
    video_codec: String,
    language: Option<String>,
    note: String,
    preference: i64,
}

fn formats_of(v: &Value) -> Vec<(Format, bool, bool)> {
    let Some(list) = v.get("formats").and_then(Value::as_array) else { return Vec::new() };
    let text = |f: &Value, key: &str| f.get(key).and_then(Value::as_str).unwrap_or_default().to_owned();
    list.iter()
        .filter_map(|f| {
            // Only files that can be read in ranges over HTTP(S): playlists of pieces (HLS, DASH manifests) are not.
            let protocol = text(f, "protocol");
            if protocol != "https" && protocol != "http" {
                return None;
            }
            let url = text(f, "url");
            if url.is_empty() {
                return None;
            }
            let (vcodec, acodec) = (text(f, "vcodec"), text(f, "acodec"));
            let has_video = !vcodec.is_empty() && vcodec != "none";
            let has_audio = !acodec.is_empty() && acodec != "none";
            let number = |key: &str| f.get(key).and_then(Value::as_f64).unwrap_or(0.0);
            let format = Format {
                url,
                headers: headers_of(f),
                height: number("height") as u32,
                fps: number("fps") as u32,
                rate: number("tbr").max(number("abr")),
                ext: text(f, "ext"),
                video_codec: vcodec,
                language: Some(text(f, "language")).filter(|l| !l.is_empty()),
                note: text(f, "format_note"),
                preference: f.get("language_preference").and_then(Value::as_i64).unwrap_or(0),
            };
            Some((format, has_video, has_audio))
        })
        .collect()
}

/// How well a picture's codec plays here: H.264 is the lightest to decode, then VP9, then the rest (AV1 in software is heavy).
fn codec_rank(codec: &str) -> u8 {
    if codec.starts_with("avc1") || codec.starts_with("h264") {
        3
    } else if codec.starts_with("vp9") || codec.starts_with("vp09") {
        2
    } else {
        1
    }
}

/// The best file at each height, tallest first.
fn rendition_list(files: Vec<&Format>, has_audio: bool) -> Vec<Rendition> {
    let mut best: HashMap<(u32, bool), &Format> = HashMap::new();
    for f in files.into_iter().filter(|f| f.height > 0) {
        let key = (f.height, f.fps > 40);
        let better = best.get(&key).is_none_or(|cur| (codec_rank(&f.video_codec), f.rate as u64) > (codec_rank(&cur.video_codec), cur.rate as u64));
        if better {
            best.insert(key, f);
        }
    }
    let mut list: Vec<(&(u32, bool), &&Format)> = best.iter().collect();
    list.sort_by(|a, b| b.0.cmp(a.0));
    list.into_iter().map(|((height, smooth), f)| Rendition { label: if *smooth && f.fps > 0 { format!("{height}p{}", f.fps) } else { format!("{height}p") }, height: *height, open: opener(f.url.clone(), f.headers.clone()), has_audio }).collect()
}

/// A name for a sound track: what `yt-dlp` calls it (`English (US) original`), else its language code, else "Default".
fn audio_label(f: &Format) -> String {
    match &f.language {
        Some(lang) => {
            let named = f.note.split(", ").next().unwrap_or_default().trim();
            if named.is_empty() || ["low", "medium", "high", "ultralow"].contains(&named.to_ascii_lowercase().as_str()) { lang.clone() } else { named.to_owned() }
        }
        None => "Default".to_owned(),
    }
}

/// What a page offers as a source. With a `cap` only pictures up to that tall are used (and a small file with picture and sound together is preferred, as a chat
/// embed plays); without one, everything the page offers is, starting at 720p or the next size down.
fn source_from(v: &Value, cap: Option<u32>) -> Result<StreamSource, String> {
    let small = |f: &&Format| f.height > 0 && cap.is_none_or(|c| f.height <= c);
    let all = formats_of(v);
    let video_only: Vec<&Format> = all.iter().filter(|(_, video, audio)| *video && !*audio).map(|(f, ..)| f).filter(small).collect();
    let muxed: Vec<&Format> = all.iter().filter(|(_, video, audio)| *video && *audio).map(|(f, ..)| f).filter(small).collect();
    // Picture and sound apart (the usual for a big picture) lets the sound track be chosen. Capped, a file with both comes first, as in a chat embed; uncapped, it is
    // the way out when the page has no others.
    let apart_first = (cap.is_none() && !video_only.is_empty()) || (cap.is_some() && muxed.is_empty());
    let (renditions, apart) = if apart_first { (rendition_list(video_only, false), true) } else { (rendition_list(muxed, true), false) };
    if renditions.is_empty() {
        return Err("that page has nothing this app can play as it arrives".into());
    }
    let mut audio: Vec<&Format> = Vec::new();
    if apart {
        // The best file of each language, the page's own (default) one first.
        let mut by_language: HashMap<String, &Format> = HashMap::new();
        for (f, video, has_audio) in &all {
            if *video || !*has_audio {
                continue;
            }
            let key = f.language.clone().unwrap_or_default();
            let better = by_language.get(&key).is_none_or(|cur| ((f.ext == "m4a"), f.rate as u64) > ((cur.ext == "m4a"), cur.rate as u64));
            if better {
                by_language.insert(key, f);
            }
        }
        audio = by_language.into_values().collect();
        audio.sort_by(|a, b| b.preference.cmp(&a.preference).then(a.language.cmp(&b.language)));
    }
    if apart && audio.is_empty() {
        return Err("that page has a picture but no sound this app can play".into());
    }
    // The biggest of the small ones plays first; with no cap, 720p (or the next size down).
    let start_rendition = if cap.is_some() { 0 } else { renditions.iter().position(|r| r.height <= 720).unwrap_or_else(|| renditions.len().saturating_sub(1)) };
    Ok(StreamSource {
        renditions,
        audio: audio.into_iter().map(|f| AudioOption { label: audio_label(f), open: opener(f.url.clone(), f.headers.clone()) }).collect(),
        subtitles: subtitles_of(v),
        duration: v.get("duration").and_then(Value::as_f64).unwrap_or(0.0),
        start_rendition,
        ..StreamSource::default()
    })
}

/// The caption tracks: the ones people wrote, and the page's own language written out by the site (the translations of that into every other language are left out).
fn subtitles_of(v: &Value) -> Vec<SubtitleOption> {
    let language = v.get("language").and_then(Value::as_str).unwrap_or_default().to_owned();
    let mut found: Vec<(String, String, bool)> = Vec::new();
    let mut gather = |key: &str, automatic: bool| {
        let Some(map) = v.get(key).and_then(Value::as_object) else { return };
        let mut langs: Vec<&String> = map.keys().collect();
        langs.sort();
        for lang in langs {
            // Written by the site: only the original language (`en-orig`, or the video's own).
            if automatic && !(lang.ends_with("-orig") || (!language.is_empty() && *lang == language)) {
                continue;
            }
            let Some(entry) = map.get(lang).and_then(Value::as_array).and_then(|files| files.iter().find(|f| f.get("ext").and_then(Value::as_str) == Some("vtt"))) else { continue };
            let Some(url) = entry.get("url").and_then(Value::as_str) else { continue };
            let name = entry.get("name").and_then(Value::as_str).filter(|n| !n.is_empty()).unwrap_or(lang.as_str());
            found.push((if automatic { format!("{name} (automatic)") } else { name.to_owned() }, url.to_owned(), automatic));
        }
    };
    gather("subtitles", false);
    gather("automatic_captions", true);
    found.truncate(24);
    found.into_iter().map(|(label, url, _)| SubtitleOption { label, load: cue_loader(url) }).collect()
}

pub(crate) fn cue_loader(url: String) -> CueLoader {
    Arc::new(move || {
        crate::preview::check(&url, false)?;
        let mut response = agent(REQUEST_TIMEOUT).get(&url).header("User-Agent", crate::preview::user_agent_for(&url)).call().map_err(|e| e.to_string())?;
        if response.status().as_u16() != 200 {
            return Err(format!("the captions answered {}", response.status().as_u16()));
        }
        let mut bytes = Vec::new();
        response.body_mut().as_reader().take(4 * 1024 * 1024).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        Ok(parse_vtt(&String::from_utf8_lossy(&bytes)))
    })
}

/// A WebVTT time: `01:02:03.500` or `02:03.500`, in seconds.
fn vtt_time(text: &str) -> Option<f64> {
    let mut seconds = 0.0;
    for (i, part) in text.trim().rsplit(':').enumerate() {
        let value: f64 = part.replace(',', ".").parse().ok()?;
        seconds += value * 60f64.powi(i32::try_from(i).ok()?);
    }
    Some(seconds)
}

/// The words of a caption line: markup (`<c>`, `<00:00:01.000>`) dropped, and the few entities WebVTT uses decoded.
fn vtt_words(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_tag = false;
    for c in line.chars() {
        match c {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'").replace("&nbsp;", " ").trim().to_owned()
}

/// The lines of a WebVTT file, in order. A cue that says what the one before it did (rolling captions repeat their last line) is dropped.
pub fn parse_vtt(text: &str) -> Vec<Cue> {
    let mut cues: Vec<Cue> = Vec::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let Some((from, rest)) = line.split_once("-->") else { continue };
        let (Some(start), Some(end)) = (vtt_time(from), vtt_time(rest.split_whitespace().next().unwrap_or_default())) else { continue };
        let mut words: Vec<String> = Vec::new();
        while let Some(next) = lines.peek() {
            if next.trim().is_empty() {
                break;
            }
            let w = vtt_words(next);
            if !w.is_empty() {
                words.push(w);
            }
            lines.next();
        }
        let text = words.join("\n");
        if text.is_empty() || cues.last().is_some_and(|c| c.text == text) {
            continue;
        }
        cues.push(Cue { start, end, text });
    }
    cues.sort_by(|a, b| a.start.total_cmp(&b.start));
    cues
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captions_are_read_from_webvtt() {
        let vtt = "WEBVTT\nKind: captions\n\n00:00:01.000 --> 00:00:03.500 align:start position:0%\nHello <c.colorE5E5E5>there</c> &amp; you\n\n01:00.250 --> 01:02.000\nSecond\nline\n\n01:02.000 --> 01:03.000\nSecond\nline\n";
        let cues = parse_vtt(vtt);
        assert_eq!(cues.len(), 2, "the repeated cue is dropped");
        assert_eq!((cues[0].start, cues[0].end, cues[0].text.as_str()), (1.0, 3.5, "Hello there & you"));
        assert_eq!((cues[1].start, cues[1].text.as_str()), (60.25, "Second\nline"));
    }

    #[test]
    fn a_page_is_turned_into_renditions_sound_tracks_and_captions() {
        let json: Value = serde_json::from_str(
            r#"{"duration": 100.0, "language": "en",
            "formats": [
              {"url":"https://v/1080","protocol":"https","vcodec":"avc1.640028","acodec":"none","height":1080,"fps":30,"tbr":4000,"ext":"mp4"},
              {"url":"https://v/360","protocol":"https","vcodec":"avc1.4d401f","acodec":"none","height":360,"fps":30,"tbr":700,"ext":"mp4"},
              {"url":"https://v/360vp9","protocol":"https","vcodec":"vp09.00","acodec":"none","height":360,"fps":30,"tbr":600,"ext":"webm"},
              {"url":"https://v/240","protocol":"https","vcodec":"avc1.4d4015","acodec":"none","height":240,"fps":30,"tbr":300,"ext":"mp4"},
              {"url":"https://v/hls","protocol":"m3u8_native","vcodec":"avc1","acodec":"mp4a","height":480},
              {"url":"https://a/en","protocol":"https","vcodec":"none","acodec":"mp4a","abr":128,"ext":"m4a","language":"en","format_note":"English original (default), medium","language_preference":10},
              {"url":"https://a/de","protocol":"https","vcodec":"none","acodec":"mp4a","abr":128,"ext":"m4a","language":"de","format_note":"German dubbed, medium","language_preference":-1}
            ],
            "subtitles": {"fr": [{"ext":"vtt","url":"https://s/fr","name":"French"}]},
            "automatic_captions": {"en-orig": [{"ext":"vtt","url":"https://s/en"}], "de": [{"ext":"vtt","url":"https://s/de"}]}}"#,
        )
        .unwrap_or_default();
        let source = source_from(&json, Some(STREAM_MAX_HEIGHT)).unwrap_or_default();
        let open = source_from(&json, None).unwrap_or_default();
        assert_eq!(open.renditions.iter().map(|r| r.label.as_str()).collect::<Vec<_>>(), vec!["1080p", "360p", "240p"], "with no cap everything is offered");
        assert_eq!(open.start_rendition, 1, "and it starts at 720p or the next size down");
        assert!(is_youtube("https://www.youtube.com/watch?v=x") && is_youtube("https://youtu.be/x") && !is_youtube("https://vimeo.com/1") && !is_youtube("https://notyoutube.com/"));
        assert_eq!(source.renditions.iter().map(|r| r.label.as_str()).collect::<Vec<_>>(), vec!["360p", "240p"], "nothing above the small size, playlists left out, one file per height");
        assert_eq!(source.start_rendition, 0, "it starts at the biggest small one");
        assert_eq!(source.audio.iter().map(|a| a.label.as_str()).collect::<Vec<_>>(), vec!["English original (default)", "German dubbed"]);
        assert_eq!(source.subtitles.iter().map(|s| s.label.as_str()).collect::<Vec<_>>(), vec!["French", "en-orig (automatic)"], "only the original language of the automatic ones");
    }
}

//! What is fetched from the web for the window: link previews, pictures, videos and songs. Each runs on a thread of its own, a few at a time, and answers with an event.

use super::*;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};

/// How many fetches of one kind may be running at once.
pub(super) struct Fetches {
    running: AtomicUsize,
    limit: usize,
}

/// A place in a [`Fetches`]: given back when it is dropped, or earlier with [`Slot::free`], so that the next fetch can start as soon as the answer is on its way.
pub(super) struct Slot(&'static Fetches);

impl Fetches {
    pub(super) const fn new(limit: usize) -> Self {
        Self { running: AtomicUsize::new(0), limit }
    }

    /// Runs `work` on a thread of its own and says true, or says false (and does nothing) when the limit is reached.
    pub(super) fn try_run(&'static self, work: impl FnOnce(Slot) + Send + 'static) -> bool {
        if self.running.fetch_add(1, Ordering::SeqCst) >= self.limit {
            self.running.fetch_sub(1, Ordering::SeqCst);
            return false;
        }
        let slot = Slot(self);
        exec::spawn_blocking(move || work(slot));
        true
    }
}

impl Slot {
    /// Gives the place back now.
    pub(super) fn free(self) {}
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.running.fetch_sub(1, Ordering::SeqCst);
    }
}

static PREVIEWS: Fetches = Fetches::new(3);
static IMAGES: Fetches = Fetches::new(4);
static VIDEOS: Fetches = Fetches::new(1);
static SONGS: Fetches = Fetches::new(1);

/// What the address hashes to, which is what a fetched thing is known by.
fn hashed(url: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    url.hash(&mut h);
    h.finish()
}

/// The name a fetched thing is known by: its kind, and what its address hashes to.
fn fetched_id(kind: &str, key: u64) -> String {
    format!("{kind}.{key:016x}")
}

/// A picture that was fetched is looked at on this computer like any picture in a message, and hidden by the same settings.
fn hand_over_picture(events: &Sender<Event>, scanner: &crate::scanner::Scanner, id: &str, bytes: Vec<u8>) {
    scanner.submit(id.to_owned(), bytes.clone());
    let _ = events.send(Event::FileReady { file_id: id.to_owned(), bytes });
}

/// A link's preview: its title, description and picture. A slow website must not hold up the app.
pub(super) fn preview(tx: &Sender<Event>, scanner: &crate::scanner::Scanner, url: String) {
    let (events, scanner) = (tx.clone(), scanner.clone());
    let refused = events.clone();
    let refused_url = url.clone();
    if !PREVIEWS.try_run(move |slot| {
        let page = crate::preview::fetch(&url).map_err(|e| tracing::debug!(error = %e, "no preview")).ok().map(|p| preview_snap(&events, &scanner, p));
        slot.free();
        let _ = events.send(Event::Preview { url, page });
    }) {
        let _ = refused.send(Event::Preview { url: refused_url, page: None });
    }
}

/// The preview as the window shows it, with its picture fetched and handed over.
fn preview_snap(events: &Sender<Event>, scanner: &crate::scanner::Scanner, p: crate::preview::Page) -> client_model::app::PreviewSnap {
    let mut snap = client_model::app::PreviewSnap { title: emoji::clean(&p.snap.title), description: emoji::clean(&p.snap.description), site: emoji::clean(&p.snap.site), image: None, color: p.snap.color, large_image: p.snap.large_image, image_alt: emoji::clean(&p.snap.image_alt), kind: p.snap.kind.clone(), author: emoji::clean(&p.snap.author), duration_secs: p.snap.duration_secs, video_url: p.snap.video_url.clone() };
    if let Some(image_url) = p.image {
        match crate::preview::fetch_image(&image_url) {
            Ok(bytes) => {
                let id = fetched_id("preview", hashed(&image_url));
                hand_over_picture(events, scanner, &id, bytes);
                snap.image = Some(id);
            }
            Err(e) => tracing::debug!(error = %e, "no preview picture"),
        }
    }
    snap
}

/// A picture from the web, for a message that shows one.
pub(super) fn web_image(tx: &Sender<Event>, scanner: &crate::scanner::Scanner, url: String) {
    let (events, scanner) = (tx.clone(), scanner.clone());
    let refused = events.clone();
    let refused_url = url.clone();
    if !IMAGES.try_run(move |slot| {
        let id = match crate::preview::fetch_web_image(&url) {
            Ok(bytes) => {
                let id = fetched_id("web", hashed(&url));
                hand_over_picture(&events, &scanner, &id, bytes);
                Some(id)
            }
            Err(e) => {
                tracing::debug!(error = %e, "no picture");
                None
            }
        };
        slot.free();
        let _ = events.send(Event::WebImage { url, id });
    }) {
        let _ = refused.send(Event::WebImage { url: refused_url, id: None });
    }
}

/// A video from the web, one at a time (a video is big). It is played from memory and never written to disk.
pub(super) fn web_video(tx: &Sender<Event>, url: String) {
    let events = tx.clone();
    let refused = events.clone();
    let refused_url = url.clone();
    if !VIDEOS.try_run(move |slot| {
        let id = if client_model::links::video_site(&url) { streamed_video(&url) } else { downloaded_video(&events, &url) };
        slot.free();
        let _ = events.send(Event::WebVideo { url, id });
    }) {
        notify::warn("video", "Another video is still being fetched; try again in a moment.");
        let _ = refused.send(Event::WebVideo { url: refused_url, id: None });
    }
}

/// A video site: found out what it offers, then played as it arrives (nothing is fetched whole).
fn streamed_video(url: &str) -> Option<String> {
    match crate::stream::resolve(url) {
        Ok(source) => {
            let id = fetched_id("webs", hashed(url));
            frontend_video::stream::stash(&id, source);
            Some(id)
        }
        Err(e) => {
            notify::error("video", format!("That video could not be played: {e}"));
            None
        }
    }
}

/// A video file at an address, fetched whole and handed to the window to play from memory.
fn downloaded_video(events: &Sender<Event>, url: &str) -> Option<String> {
    match crate::preview::fetch_video(url) {
        Ok(bytes) => {
            let id = fetched_id("webv", hashed(url));
            let _ = events.send(Event::FileReady { file_id: id.clone(), bytes });
            Some(id)
        }
        Err(e) => {
            notify::error("video", format!("That video could not be played: {e}"));
            None
        }
    }
}

/// A song from a music site, one at a time. A whole song is read as it plays (nothing is fetched whole); a preview is a small file.
pub(super) fn web_audio(tx: &Sender<Event>, url: String) {
    let events = tx.clone();
    let refused = events.clone();
    let refused_url = url.clone();
    if !SONGS.try_run(move |slot| {
        let key = hashed(&url);
        let (id, queue) = if client_model::links::music_stream_site(&url) {
            streamed_song(&url, key)
        } else if client_model::links::music_preview_site(&url) {
            (previewed_song(&events, &url, key), Vec::new())
        } else {
            (None, Vec::new())
        };
        slot.free();
        let _ = events.send(Event::WebAudio { url, id, queue });
    }) {
        notify::warn("music", "Another song is still being fetched; try again in a moment.");
        let _ = refused.send(Event::WebAudio { url: refused_url, id: None, queue: Vec::new() });
    }
}

/// A song read as it plays, and (for an album or playlist) the songs after it.
fn streamed_song(url: &str, key: u64) -> (Option<String>, Vec<(String, String)>) {
    match crate::stream::resolve_audio(url) {
        Ok((source, queue)) => {
            let id = fetched_id("webs", key);
            frontend_video::stream::stash(&id, source);
            (Some(id), queue)
        }
        Err(e) => {
            notify::error("music", format!("That song could not be played: {e}"));
            (None, Vec::new())
        }
    }
}

/// A short preview of a song, which is a small file fetched whole.
fn previewed_song(events: &Sender<Event>, url: &str, key: u64) -> Option<String> {
    match crate::preview::fetch_preview_audio(url) {
        Ok((bytes, _title)) => {
            let id = fetched_id("webm", key);
            let _ = events.send(Event::FileReady { file_id: id.clone(), bytes });
            Some(id)
        }
        Err(e) => {
            notify::error("music", format!("That preview could not be played: {e}"));
            None
        }
    }
}

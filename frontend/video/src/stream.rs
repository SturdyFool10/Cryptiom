//! Playing from the network: a video that is read as it plays, not fetched whole first.
//!
//! The program's FFmpeg has no network layer of its own, so the caller supplies the bytes: each stream of a source is an [`Opener`] that makes a seekable reader
//! (the app's reads ranges of the file over HTTPS, a little ahead of where the player is). A source may offer several renditions of the picture (360p, 720p...),
//! several sound tracks (dubs) and caption tracks; the player switches between them while playing.

use std::collections::HashMap;
use std::io::{Read, Seek};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, OnceLock};

use crate::{Cue, Tags, lock};

/// A seekable, readable stream of bytes that may be moved to the worker thread.
pub trait MediaRead: Read + Seek + Send {}
impl<T: Read + Seek + Send> MediaRead for T {}

/// Opens one stream of a source. The flag is set by the reader while it waits for data from the network (the player shows it as buffering).
pub type Opener = Arc<dyn Fn(Arc<AtomicBool>) -> Result<Box<dyn MediaRead>, String> + Send + Sync>;

/// Reads the lines of one caption track.
pub type CueLoader = Arc<dyn Fn() -> Result<Vec<Cue>, String> + Send + Sync>;

/// One size of the picture a source offers.
#[derive(Clone)]
pub struct Rendition {
    /// What the person sees: `1080p`, `720p`...
    pub label: String,
    pub height: u32,
    pub open: Opener,
    /// The sound is in this stream too (otherwise it comes from one of the source's sound tracks).
    pub has_audio: bool,
}

/// One sound track (a language) of a source, as a stream of its own.
#[derive(Clone)]
pub struct AudioOption {
    pub label: String,
    pub open: Opener,
}

/// One caption track of a source.
#[derive(Clone)]
pub struct SubtitleOption {
    pub label: String,
    pub load: CueLoader,
}

/// Everything a video on the network offers, as the caller found it.
#[derive(Clone, Default)]
pub struct StreamSource {
    /// Tallest first.
    pub renditions: Vec<Rendition>,
    pub audio: Vec<AudioOption>,
    pub subtitles: Vec<SubtitleOption>,
    /// Seconds; 0 when the source does not say.
    pub duration: f64,
    /// Which rendition plays first.
    pub start_rendition: usize,
    /// For a sound with no picture (a song): what it is called, and its cover (a picture file's bytes). With no renditions, the first of `audio` is what plays.
    pub tags: Tags,
    pub cover: Option<Arc<[u8]>>,
}

impl std::fmt::Debug for StreamSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamSource").field("renditions", &self.renditions.len()).field("audio", &self.audio.len()).field("subtitles", &self.subtitles.len()).field("duration", &self.duration).finish()
    }
}

type Shelf = Mutex<HashMap<String, StreamSource>>;

fn shelf() -> &'static Shelf {
    static SHELF: OnceLock<Shelf> = OnceLock::new();
    SHELF.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Keeps `source` under `id` until the interface takes it (the events between the two carry only the id).
pub fn stash(id: &str, source: StreamSource) {
    lock(shelf()).insert(id.to_owned(), source);
}

/// The source kept under `id`, once.
pub fn take(id: &str) -> Option<StreamSource> {
    lock(shelf()).remove(id)
}

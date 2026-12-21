//! Pictures, video and music on screen, and the files being read for them.

use super::super::*;

/// Pictures, video and music on screen, and the files being read for them.
pub(in crate::view) struct MediaState {
    /// The picture being looked at over the whole window, if one is.
    pub(in crate::view) viewer: Option<viewer::ImageViewer>,
    /// The video being played over the window, and the one being fetched to play.
    pub(in crate::view) video: Option<videoplayer::VideoView>,
    pub(in crate::view) video_wait: Option<videoplayer::VideoWait>,
    /// The address of the web video being loaded, and since when: its card shows the loading in place of its thumbnail, with no player controls until there is a picture.
    pub(in crate::view) video_loading: Option<(String, std::time::Instant)>,
    /// Textures of videos that were replaced, to give back.
    pub(in crate::view) video_unload: Vec<sturdy::assets::Asset>,
    /// The music player, when a sound file is open.
    pub(in crate::view) music: Option<musicplayer::MusicView>,
    pub(in crate::view) music_wait: Option<musicplayer::MusicWait>,
    /// Pictures a message names in its Markdown, by address: asked for, had (the id of the picture in `images`), or not to be had.
    pub(in crate::view) web_images: HashMap<String, WebImage>,
    /// Whether the setting for them was on when `web_images` was last filled, so a change starts it afresh.
    pub(in crate::view) web_images_applied: bool,
    /// Decoded images by file id, and the bytes waiting for the engine to decode them.
    pub(in crate::view) images: HashMap<String, AnimatedImage>,
    pub(in crate::view) pending_files: Vec<(String, Vec<u8>)>,
    /// The average color of each avatar picture by file id: what a person with no camera on has behind their picture on the voice screen.
    pub(in crate::view) avatar_tints: HashMap<String, [f32; 3]>,
    /// Waiting pictures being read from disk for their preview, by key.
    pub(in crate::view) pending_reads: HashMap<String, exec::Job<Option<Vec<u8>>>>,
}

impl MediaState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            viewer: None,
            video: None,
            video_wait: None,
            video_loading: None,
            video_unload: Vec::new(),
            music: None,
            music_wait: None,
            web_images: HashMap::new(),
            web_images_applied: false,
            images: HashMap::new(),
            pending_files: Vec::new(),
            avatar_tints: HashMap::new(),
            pending_reads: HashMap::new(),
        }
    }
}

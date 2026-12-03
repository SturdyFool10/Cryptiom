//! Constants of `cryptiom-video` (frontend/video), by the module they were in.

/// The speeds the player offers.
pub const SPEEDS: [f32; 8] = [0.25, 0.5, 0.75, 1.0, 1.25, 1.5, 1.75, 2.0];
pub mod decode {
    /// The picture queue holds this many; the worker waits when it is full.
    pub const MAX_QUEUED_FRAMES: usize = 6;
    /// The sound queue holds about this many seconds; the worker waits when it has that much.
    pub const MAX_QUEUED_AUDIO: f64 = 1.0;
    /// Pictures are no bigger than this (a bigger video is scaled down as it is decoded: a 4K picture every frame is a lot to copy).
    pub const MAX_WIDTH: u32 = 1920;
    pub const MAX_HEIGHT: u32 = 1080;
    /// The tallest a cover picture is made.
    pub const COVER_HEIGHT: u32 = 1024;
}

//! Turning pictures into video, by the graphics card or the processor, as the person asked and as far as this computer can.
//!
//! The person's settings give an ordered plan of (format, engine) pairs (see `cryptiom_client_model::video::Video::plan`): the engine they prefer with each format they like,
//! best first, then the other engine. [`open`] walks it and uses the first encoder that starts. An encoder that cannot start (no graphics card, a card that cannot do that
//! format, a build without it) is not an error: it is noted, and the next is tried. Only a plan with nothing in it that works is.

use cryptiom_client_model::video::{Engine, Video, VideoFormat};
use zeroize::Zeroizing;

use crate::frame::YuvFrame;

pub mod hardware;
mod software_av1;
mod software_h264;
mod software_mjpeg;

/// How an encoder is to make its video.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub width: u32,
    pub height: u32,
    pub fps: u8,
    pub kbps: u32,
}

impl Settings {
    /// A key frame (one that needs no earlier picture to show) is made at least this often, so anyone who joined late or lost a packet is back within two seconds.
    pub fn key_interval_frames(&self) -> u32 {
        u32::from(self.fps).max(1) * 2
    }
}

/// One encoded picture, as it goes on the wire. The bytes are wiped when it is dropped.
pub struct Encoded {
    pub data: Zeroizing<Vec<u8>>,
    /// Whether it can be shown with nothing before it.
    pub key: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum EncodeError {
    /// This encoder cannot be had here (the reason is for the person to read).
    #[error("{0}")]
    Unavailable(String),
    #[error("encoding failed: {0}")]
    Failed(String),
    #[error("the picture is not the size this encoder was started for")]
    WrongSize,
}

pub trait Encoder: Send {
    fn format(&self) -> VideoFormat;
    fn engine(&self) -> Engine;
    /// What it is, for the person to see ("OpenH264", "AV1 on the graphics card").
    fn name(&self) -> String;
    /// Encodes one picture, which has to be the size the encoder was opened for. `force_key` makes it a key frame. An encoder may hold a picture back and give none (or
    /// give two later); an empty answer is not a failure.
    fn encode(&mut self, frame: &YuvFrame, force_key: bool) -> Result<Vec<Encoded>, EncodeError>;
}

/// What came of looking for an encoder: the one that started, and why each tried before it did not.
pub struct Opened {
    pub encoder: Box<dyn Encoder>,
    pub passed_over: Vec<String>,
}

/// Starts one particular encoder.
pub fn open_one(format: VideoFormat, engine: Engine, settings: &Settings) -> Result<Box<dyn Encoder>, EncodeError> {
    match (engine, format) {
        (Engine::Hardware, f) => hardware::open(f, settings),
        (Engine::Software, VideoFormat::H264) => software_h264::open(settings),
        (Engine::Software, VideoFormat::Av1) => software_av1::open(settings),
        (Engine::Software, VideoFormat::Mjpeg) => software_mjpeg::open(settings),
        (Engine::Software, VideoFormat::Hevc) => Err(EncodeError::Unavailable("there is no H.265 encoder for the processor".into())),
    }
}

/// Starts the first encoder in the person's plan that can start.
pub fn open(video: &Video, width: u32, height: u32) -> Result<Opened, EncodeError> {
    let settings = Settings { width, height, fps: video.frames_per_second(), kbps: video.bitrate_kbps() };
    let mut passed_over = Vec::new();
    for (format, engine) in video.plan() {
        match open_one(format, engine, &settings) {
            Ok(encoder) => return Ok(Opened { encoder, passed_over }),
            Err(e) => {
                tracing::debug!(format = format.label(), ?engine, error = %e, "an encoder could not start");
                passed_over.push(format!("{} on the {}: {e}", format.label(), if engine == Engine::Hardware { "graphics card" } else { "processor" }));
            }
        }
    }
    Err(EncodeError::Unavailable(if passed_over.is_empty() { "no video format is turned on".into() } else { format!("no way of encoding video worked here ({})", passed_over.join("; ")) }))
}

/// Which (format, engine) pairs can start on this computer, for the settings page to show. Starts each briefly.
pub fn what_works() -> Vec<(VideoFormat, Engine, bool)> {
    // The smallest picture a call really sends (360 tall, in any common shape, is at least this wide): graphics card encoders have a smallest size of their own (this card's
    // H.265 takes none under 384 wide, its AV1 none under 320), and a probe below it would say a card cannot do what it can.
    let probe = Settings { width: 640, height: 360, fps: 30, kbps: 600 };
    VideoFormat::ALL.iter().flat_map(|f| [Engine::Hardware, Engine::Software].into_iter().map(move |e| (*f, e))).map(|(f, e)| (f, e, open_one(f, e, &probe).is_ok())).collect()
}

/// Checks a picture is the size an encoder was opened for.
pub(crate) fn expect_size(frame: &YuvFrame, settings: &Settings) -> Result<(), EncodeError> {
    if frame.width() == settings.width && frame.height() == settings.height { Ok(()) } else { Err(EncodeError::WrongSize) }
}

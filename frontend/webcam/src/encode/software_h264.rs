//! H.264 on the processor, with OpenH264 (built from its source with the app, so no library of the system's is needed).

use cryptiom_client_model::video::{Engine, VideoFormat};
use openh264::OpenH264API;
use openh264::encoder::{BitRate, Encoder as Raw, EncoderConfig, FrameRate, FrameType, IntraFramePeriod, RateControlMode, UsageType};
use openh264::formats::YUVSource;
use zeroize::Zeroizing;

use super::{EncodeError, Encoded, Encoder, Settings, expect_size};
use crate::frame::YuvFrame;

struct H264 {
    settings: Settings,
    raw: Raw,
}

/// The planes of a frame, as OpenH264 wants to be given them.
struct Source<'a>(&'a YuvFrame);

impl YUVSource for Source<'_> {
    fn dimensions(&self) -> (usize, usize) {
        (usize::try_from(self.0.width()).unwrap_or(0), usize::try_from(self.0.height()).unwrap_or(0))
    }

    fn strides(&self) -> (usize, usize, usize) {
        let w = usize::try_from(self.0.width()).unwrap_or(0);
        (w, w / 2, w / 2)
    }

    fn y(&self) -> &[u8] {
        self.0.planes().0
    }

    fn u(&self) -> &[u8] {
        self.0.planes().1
    }

    fn v(&self) -> &[u8] {
        self.0.planes().2
    }
}

pub(super) fn open(settings: &Settings) -> Result<Box<dyn Encoder>, EncodeError> {
    let config = EncoderConfig::new()
        .bitrate(BitRate::from_bps(settings.kbps.saturating_mul(1000)))
        .max_frame_rate(FrameRate::from_hz(f32::from(settings.fps)))
        .usage_type(UsageType::CameraVideoRealTime)
        .rate_control_mode(RateControlMode::Bitrate)
        .intra_frame_period(IntraFramePeriod::from_num_frames(settings.key_interval_frames()))
        .skip_frames(false);
    let raw = Raw::with_api_config(OpenH264API::from_source(), config).map_err(|e| EncodeError::Unavailable(format!("OpenH264 would not start: {e}")))?;
    Ok(Box::new(H264 { settings: *settings, raw }))
}

impl Encoder for H264 {
    fn format(&self) -> VideoFormat {
        VideoFormat::H264
    }

    fn engine(&self) -> Engine {
        Engine::Software
    }

    fn name(&self) -> String {
        "H.264 on the processor (OpenH264)".into()
    }

    fn encode(&mut self, frame: &YuvFrame, force_key: bool) -> Result<Vec<Encoded>, EncodeError> {
        expect_size(frame, &self.settings)?;
        if force_key {
            self.raw.force_intra_frame();
        }
        let stream = self.raw.encode(&Source(frame)).map_err(|e| EncodeError::Failed(e.to_string()))?;
        let key = matches!(stream.frame_type(), FrameType::IDR | FrameType::I);
        if matches!(stream.frame_type(), FrameType::Skip | FrameType::Invalid) {
            return Ok(Vec::new());
        }
        Ok(vec![Encoded { data: Zeroizing::new(stream.to_vec()), key }])
    }
}

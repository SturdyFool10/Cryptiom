//! AV1 on the processor, with rav1e (Rust, so nothing is linked from the system), set for live calls: no lookahead, no reordering, one packet for each picture.

use cryptiom_client_model::video::{Engine, VideoFormat};
use rav1e::prelude::{ChromaSamplePosition, ChromaSampling, Config, Context, EncoderConfig, EncoderStatus, FrameParameters, FrameType, FrameTypeOverride, Rational, SpeedSettings};
use zeroize::Zeroizing;

use super::{EncodeError, Encoded, Encoder, Settings, expect_size};
use crate::frame::YuvFrame;

struct Av1 {
    settings: Settings,
    context: Context<u8>,
}

pub(super) fn open(settings: &Settings) -> Result<Box<dyn Encoder>, EncodeError> {
    let (width, height) = (usize::try_from(settings.width).unwrap_or(0), usize::try_from(settings.height).unwrap_or(0));
    let mut encoder = EncoderConfig::with_speed_preset(10);
    encoder.width = width;
    encoder.height = height;
    encoder.bit_depth = 8;
    encoder.chroma_sampling = ChromaSampling::Cs420;
    encoder.chroma_sample_position = ChromaSamplePosition::Unknown;
    encoder.time_base = Rational::new(1, u64::from(settings.fps.max(1)));
    encoder.bitrate = i32::try_from(settings.kbps.saturating_mul(1000)).unwrap_or(i32::MAX);
    encoder.low_latency = true;
    encoder.max_key_frame_interval = u64::from(settings.key_interval_frames());
    encoder.speed_settings = SpeedSettings::from_preset(10);
    // Looking ahead for better pictures would hold each one back for as many frames as it looks: a call cannot wait.
    encoder.speed_settings.rdo_lookahead_frames = 1;
    let config = Config::new().with_encoder_config(encoder).with_threads(2);
    let context = config.new_context().map_err(|e| EncodeError::Unavailable(format!("rav1e would not start: {e}")))?;
    Ok(Box::new(Av1 { settings: *settings, context }))
}

impl Encoder for Av1 {
    fn format(&self) -> VideoFormat {
        VideoFormat::Av1
    }

    fn engine(&self) -> Engine {
        Engine::Software
    }

    fn name(&self) -> String {
        "AV1 on the processor (rav1e)".into()
    }

    fn encode(&mut self, frame: &YuvFrame, force_key: bool) -> Result<Vec<Encoded>, EncodeError> {
        expect_size(frame, &self.settings)?;
        let mut input = self.context.new_frame();
        let (y, u, v) = frame.planes();
        let w = usize::try_from(frame.width()).map_err(|_| EncodeError::WrongSize)?;
        for (plane, (data, stride)) in input.planes.iter_mut().zip([(y, w), (u, w / 2), (v, w / 2)]) {
            plane.copy_from_raw_u8(data, stride, 1);
        }
        let sent = if force_key {
            self.context.send_frame((input, FrameParameters { frame_type_override: FrameTypeOverride::Key, ..FrameParameters::default() }))
        } else {
            self.context.send_frame(input)
        };
        sent.map_err(|e| EncodeError::Failed(format!("{e}")))?;
        let mut out = Vec::new();
        loop {
            match self.context.receive_packet() {
                Ok(packet) => out.push(Encoded { key: packet.frame_type == FrameType::KEY, data: Zeroizing::new(packet.data) }),
                Err(EncoderStatus::Encoded) => continue,
                Err(EncoderStatus::NeedMoreData | EncoderStatus::LimitReached) => break,
                Err(e) => return Err(EncodeError::Failed(format!("{e}"))),
            }
        }
        Ok(out)
    }
}

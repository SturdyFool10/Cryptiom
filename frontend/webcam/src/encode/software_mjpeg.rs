//! Motion JPEG on the processor: every picture is a JPEG of its own. Large, but nothing else is needed to show one, and any computer can make it at once.

use cryptiom_client_model::video::{Engine, VideoFormat};
use zeroize::Zeroizing;

use super::{EncodeError, Encoded, Encoder, Settings, expect_size};
use crate::convert::yuv_to_picture;
use crate::frame::YuvFrame;

struct Mjpeg {
    settings: Settings,
    /// JPEG quality, moved after each picture toward the size the bitrate allows.
    quality: u8,
}

pub(super) fn open(settings: &Settings) -> Result<Box<dyn Encoder>, EncodeError> {
    if settings.width > u32::from(u16::MAX) || settings.height > u32::from(u16::MAX) {
        return Err(EncodeError::Unavailable("that is too large a picture for JPEG".into()));
    }
    Ok(Box::new(Mjpeg { settings: *settings, quality: 70 }))
}

impl Encoder for Mjpeg {
    fn format(&self) -> VideoFormat {
        VideoFormat::Mjpeg
    }

    fn engine(&self) -> Engine {
        Engine::Software
    }

    fn name(&self) -> String {
        "Motion JPEG on the processor".into()
    }

    fn encode(&mut self, frame: &YuvFrame, _force_key: bool) -> Result<Vec<Encoded>, EncodeError> {
        expect_size(frame, &self.settings)?;
        let picture = yuv_to_picture(frame);
        let (w, h) = (u16::try_from(picture.width).map_err(|_| EncodeError::WrongSize)?, u16::try_from(picture.height).map_err(|_| EncodeError::WrongSize)?);
        let mut out = Zeroizing::new(Vec::with_capacity(32 * 1024));
        jpeg_encoder::Encoder::new(&mut *out, self.quality).encode(&picture.rgba, w, h, jpeg_encoder::ColorType::Rgba).map_err(|e| EncodeError::Failed(e.to_string()))?;
        // Toward the bytes one picture may take at this bitrate.
        let budget = u64::from(self.settings.kbps) * 1000 / 8 / u64::from(self.settings.fps.max(1));
        let size = out.len() as u64;
        if size > budget + budget / 5 {
            self.quality = self.quality.saturating_sub(6).max(15);
        } else if size * 10 < budget * 7 {
            self.quality = (self.quality + 3).min(92);
        }
        Ok(vec![Encoded { data: out, key: true }])
    }
}

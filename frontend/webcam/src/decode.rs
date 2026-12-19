//! Decoding what other people send: one decoder for every format, whatever the sender's encoder was.
//!
//! H.264, H.265 and AV1 go through FFmpeg (built into the app, so no library of the system's is needed); Motion JPEG is decoded directly. A packet that is damaged, or a
//! picture that depends on one that was lost, gives nothing and is not an error: the next key frame puts the picture right.

use cryptiom_client_model::video::VideoFormat;
use ffmpeg_next as ffmpeg;
use ffmpeg::format::Pixel;
use ffmpeg::software::scaling;

use crate::convert::jpeg_to_yuv;
use crate::frame::YuvFrame;

#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    #[error("{0}")]
    Unavailable(String),
}

/// What turns packets into pictures, for one sender's stream.
pub struct Decoder {
    format: VideoFormat,
    codec: Option<Codec>,
}

struct Codec {
    decoder: ffmpeg::decoder::Video,
    scaler: Option<(scaling::Context, Pixel, u32, u32)>,
}

impl Decoder {
    pub fn new(format: VideoFormat) -> Result<Self, DecodeError> {
        if format == VideoFormat::Mjpeg {
            return Ok(Self { format, codec: None });
        }
        ffmpeg::init().map_err(|e| DecodeError::Unavailable(format!("the video library would not start: {e}")))?;
        let found = match format {
            // The AV1 decoder FFmpeg has of its own works on a graphics card only; dav1d is built in for the processor.
            VideoFormat::Av1 => ffmpeg::decoder::find_by_name("libdav1d"),
            VideoFormat::H264 => ffmpeg::decoder::find(ffmpeg::codec::Id::H264),
            VideoFormat::Hevc => ffmpeg::decoder::find(ffmpeg::codec::Id::HEVC),
            VideoFormat::Mjpeg => None,
        }
        .ok_or_else(|| DecodeError::Unavailable(format!("this build cannot decode {}", format.label())))?;
        let decoder = ffmpeg::codec::context::Context::new_with_codec(found).decoder().video().map_err(|e| DecodeError::Unavailable(format!("{} would not start: {e}", format.label())))?;
        Ok(Self { format, codec: Some(Codec { decoder, scaler: None }) })
    }

    pub fn format(&self) -> VideoFormat {
        self.format
    }

    /// Decodes one packet (a whole encoded picture). Gives the pictures it finished, usually one.
    pub fn decode(&mut self, data: &[u8]) -> Vec<YuvFrame> {
        let Some(codec) = self.codec.as_mut() else { return jpeg_to_yuv(data).into_iter().collect() };
        if codec.decoder.send_packet(&ffmpeg::Packet::copy(data)).is_err() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut decoded = ffmpeg::frame::Video::empty();
        while codec.decoder.receive_frame(&mut decoded).is_ok() {
            if let Some(frame) = codec.to_yuv(&decoded) {
                out.push(frame);
            }
        }
        out
    }
}

impl Codec {
    fn to_yuv(&mut self, frame: &ffmpeg::frame::Video) -> Option<YuvFrame> {
        let (w, h) = (frame.width() & !1, frame.height() & !1);
        let planar = matches!(frame.format(), Pixel::YUV420P | Pixel::YUVJ420P);
        let source = if planar {
            None
        } else {
            let wanted = (frame.format(), frame.width(), frame.height());
            if self.scaler.as_ref().is_none_or(|(_, f, sw, sh)| (*f, *sw, *sh) != wanted) {
                let ctx = scaling::Context::get(frame.format(), frame.width(), frame.height(), Pixel::YUV420P, frame.width(), frame.height(), scaling::Flags::BILINEAR).ok()?;
                self.scaler = Some((ctx, wanted.0, wanted.1, wanted.2));
            }
            let mut converted = ffmpeg::frame::Video::empty();
            self.scaler.as_mut()?.0.run(frame, &mut converted).ok()?;
            Some(converted)
        };
        let from = source.as_ref().unwrap_or(frame);
        let plane = |index: usize, rows: u32, row_len: u32| -> Option<Vec<u8>> {
            let (data, stride) = (from.data(index), from.stride(index));
            let mut out = Vec::with_capacity(usize::try_from(rows).ok()? * usize::try_from(row_len).ok()?);
            for row in data.chunks(stride.max(1)).take(usize::try_from(rows).ok()?) {
                out.extend_from_slice(row.get(..usize::try_from(row_len).ok()?)?);
            }
            Some(out)
        };
        YuvFrame::from_planes(w, h, plane(0, h, w)?, plane(1, h / 2, w / 2)?, plane(2, h / 2, w / 2)?)
    }
}

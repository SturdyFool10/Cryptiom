//! A camera that takes any size in a range (a virtual camera does): opened directly through Video4Linux at exactly the size asked for, since listing every size it could
//! take (which is what nokhwa does first) is millions of them.

use v4l::buffer::Type;
use v4l::framesize::FrameSizeEnum;
use v4l::io::mmap::Stream;
use v4l::io::traits::CaptureStream;
use v4l::video::Capture;
use v4l::{Device, FourCC};

use super::pacer::Pacer;
use super::{CaptureError, SizeRange};
use crate::convert::{jpeg_to_yuv, nv12_to_yuv, yuyv_to_yuv};
use crate::frame::YuvFrame;

fn fail(what: &str, e: impl std::fmt::Display) -> CaptureError {
    CaptureError::Camera(format!("{what}: {e}"))
}

/// V4L2_CID_EXPOSURE_AUTO_PRIORITY.
const EXPOSURE_AUTO_PRIORITY: u32 = 0x009a_0903;

/// The forms of picture this program reads, best first (the one that takes least of the connection).
const FORMS: [&[u8; 4]; 3] = [b"MJPG", b"YUYV", b"NV12"];

/// The range of sizes a device takes, if it takes a range at all.
pub(super) fn size_range(index: usize) -> Option<SizeRange> {
    let device = Device::new(index).ok()?;
    let formats = device.enum_formats().ok()?;
    let mut range: Option<SizeRange> = None;
    for f in formats.iter().filter(|f| FORMS.iter().any(|w| f.fourcc == FourCC::new(w))) {
        for size in device.enum_framesizes(f.fourcc).ok()? {
            if let FrameSizeEnum::Stepwise(s) = size.size {
                let r = SizeRange { min: (s.min_width, s.min_height), max: (s.max_width, s.max_height) };
                range = Some(range.map_or(r, |old| SizeRange { min: (old.min.0.max(r.min.0), old.min.1.max(r.min.1)), max: (old.max.0.min(r.max.0), old.max.1.min(r.max.1)) }));
            }
        }
    }
    range
}

pub(super) struct V4lCamera {
    stream: Stream<'static>,
    width: u32,
    height: u32,
    form: FourCC,
    /// When the camera is run faster than the rate wanted, which pictures to keep (by the camera's own stamps).
    pacer: Option<Pacer>,
    #[cfg(test)]
    pub(super) seen: u32,
}

impl V4lCamera {
    /// Opens the camera at this size and rate. `form` is the form to ask for if the camera gives it (else the best it does give). `steady` turns off the camera's own
    /// slowing down in dim light (many cameras lower their rate to let in more light, so a camera set to 30 gives 25), at the cost of a darker picture there.
    ///
    /// `keep` is the rate the person asked for. When it is lower than `fps` (the camera is run faster so that it keeps up in dim light, where it would otherwise
    /// give only 26 of 30), only the pictures that are due at `wanted` are kept: the others are dropped before they are decoded.
    pub(super) fn open(index: usize, width: u32, height: u32, fps: u8, keep: u8, form: Option<&[u8; 4]>, steady: bool) -> Result<Self, CaptureError> {
        let device = Device::new(index).map_err(|e| fail("could not open the camera", e))?;
        let supported: Vec<FourCC> = device.enum_formats().map_err(|e| fail("could not ask the camera what forms it gives", e))?.iter().map(|f| f.fourcc).collect();
        let wanted = form.map(FourCC::new).filter(|f| supported.contains(f));
        let form = wanted.or_else(|| FORMS.iter().map(|w| FourCC::new(w)).find(|f| supported.contains(f))).ok_or_else(|| CaptureError::Form("none of the forms this camera gives is understood here".into()))?;
        let got = device.set_format(&v4l::Format::new(width, height, form)).map_err(|e| fail("the camera would not take that size", e))?;
        if got.fourcc != form {
            return Err(CaptureError::Form(got.fourcc.to_string()));
        }
        let applied = device.set_params(&v4l::video::capture::Parameters::with_fps(u32::from(fps)));
        tracing::debug!(?applied, "asked the camera for its rate");
        // "Exposure, auto priority": on, the camera may lower its rate to expose longer. Not every camera has it.
        let _ = device.set_control(v4l::Control { id: EXPOSURE_AUTO_PRIORITY, value: v4l::control::Value::Boolean(!steady) });
        let stream = Stream::with_buffers(&device, Type::VideoCapture, 8).map_err(|e| fail("could not start the camera", e))?;
        let pacer = (keep > 0 && keep < fps).then(|| Pacer::new(keep));
        Ok(Self { stream, width: got.width, height: got.height, form, pacer, #[cfg(test)] seen: 0 })
    }

    /// For looking into a camera's real rate: the sequence number and time the camera stamped on the next picture.
    #[cfg(test)]
    pub(super) fn stamp(&mut self) -> Option<(u32, f64)> {
        let (_, meta) = self.stream.next().ok()?;
        Some((meta.sequence, meta.timestamp.sec as f64 + meta.timestamp.usec as f64 / 1e6))
    }

    #[cfg(test)]
    pub(super) fn raw(&mut self) -> Option<Vec<u8>> {
        self.stream.next().ok().map(|(b, _)| b.to_vec())
    }

    pub(super) fn next(&mut self) -> Result<YuvFrame, CaptureError> {
        let (width, height, form) = (self.width, self.height, self.form);
        let bytes = loop {
            let (bytes, meta) = self.stream.next().map_err(|e| fail("the camera stopped", e))?;
            #[cfg(test)]
            {
                self.seen += 1;
            }
            let Some(pacer) = self.pacer.as_mut() else { break bytes };
            let at = meta.timestamp.sec as f64 + meta.timestamp.usec as f64 / 1e6;
            if !pacer.keep(at) {
                continue;
            }
            break bytes;
        };
        if form == FourCC::new(b"MJPG") {
            jpeg_to_yuv(bytes)
        } else if form == FourCC::new(b"YUYV") {
            yuyv_to_yuv(width, height, bytes)
        } else {
            nv12_to_yuv(width, height, bytes)
        }
        .ok_or(CaptureError::Damaged)
    }
}

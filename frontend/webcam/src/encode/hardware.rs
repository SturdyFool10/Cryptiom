//! Encoding on the graphics card, through Vulkan video (which AMD, Intel and NVIDIA cards with current drivers do), by FFmpeg's `h264_vulkan`, `hevc_vulkan` and
//! `av1_vulkan` encoders.
//!
//! This is the one place the crate uses `unsafe`: FFmpeg's hardware API has no safe wrapper. A card, a driver or a format that cannot do it is not an error to the
//! person: every way this can fail is an [`EncodeError::Unavailable`] with the reason, and the plan goes on to the next encoder.

#![allow(unsafe_code)]

use cryptiom_client_model::video::{Engine, VideoFormat};
use ffmpeg::format::Pixel;
use ffmpeg_next as ffmpeg;
use ffmpeg_sys_next as ffi;
use zeroize::Zeroizing;

use super::{EncodeError, Encoded, Encoder, Settings, expect_size};
use crate::frame::YuvFrame;

/// The graphics card's encoder, and what it needs kept alive: the device and the pool of pictures on the card.
struct Vulkan {
    settings: Settings,
    format: VideoFormat,
    name: &'static str,
    encoder: ffmpeg::encoder::video::Encoder,
    device: *mut ffi::AVBufferRef,
    frames: *mut ffi::AVBufferRef,
    pts: i64,
}

// SAFETY: the buffers are FFmpeg's reference-counted objects, used by one thread at a time (the encoder is owned by one call's sending thread); nothing is shared.
unsafe impl Send for Vulkan {}

impl Drop for Vulkan {
    fn drop(&mut self) {
        // SAFETY: each pointer is one reference this value owns, released once.
        unsafe {
            ffi::av_buffer_unref(&mut self.frames);
            ffi::av_buffer_unref(&mut self.device);
        }
    }
}

/// FFmpeg's own log is turned off while an encoder is being opened, and put back as it was after. Whatever goes wrong there comes back as an [`EncodeError`] with the reason
/// (and the plan goes on to the next encoder), so the log only repeats it to anyone who runs the program from a terminal: a card that cannot do a size is not a problem.
struct Quiet(Option<ffmpeg::util::log::Level>);

impl Quiet {
    fn new() -> Self {
        let before = ffmpeg::util::log::get_level().ok();
        ffmpeg::util::log::set_level(ffmpeg::util::log::Level::Quiet);
        Self(before)
    }
}

impl Drop for Quiet {
    fn drop(&mut self) {
        if let Some(level) = self.0 {
            ffmpeg::util::log::set_level(level);
        }
    }
}

fn unavailable(what: &str, code: i32) -> EncodeError {
    EncodeError::Unavailable(format!("{what} ({})", ffmpeg::Error::from(code)))
}

pub fn open(format: VideoFormat, settings: &Settings) -> Result<Box<dyn Encoder>, EncodeError> {
    let (encoder_name, label): (&'static str, &str) = match format {
        VideoFormat::H264 => ("h264_vulkan", "H.264"),
        VideoFormat::Hevc => ("hevc_vulkan", "H.265"),
        VideoFormat::Av1 => ("av1_vulkan", "AV1"),
        VideoFormat::Mjpeg => return Err(EncodeError::Unavailable("graphics cards do not encode Motion JPEG".into())),
    };
    ffmpeg::init().map_err(|e| EncodeError::Unavailable(format!("the video library would not start: {e}")))?;
    let _quiet = Quiet::new();
    let codec = ffmpeg::encoder::find_by_name(encoder_name).ok_or_else(|| EncodeError::Unavailable(format!("this build has no {label} encoder for the graphics card")))?;
    let (width, height) = (i32::try_from(settings.width).map_err(|_| EncodeError::WrongSize)?, i32::try_from(settings.height).map_err(|_| EncodeError::WrongSize)?);

    let mut device: *mut ffi::AVBufferRef = std::ptr::null_mut();
    #[allow(unused_assignments)] // set inside the block below, but the failure paths release it whichever way that went
    let mut frames: *mut ffi::AVBufferRef = std::ptr::null_mut();
    // SAFETY: out pointers FFmpeg fills; each is checked before use and released on every failure path below.
    let made = unsafe { ffi::av_hwdevice_ctx_create(&mut device, ffi::AVHWDeviceType::AV_HWDEVICE_TYPE_VULKAN, std::ptr::null(), std::ptr::null_mut(), 0) };
    if made < 0 || device.is_null() {
        return Err(unavailable("there is no graphics card with Vulkan video here", made));
    }
    let release = |device: &mut *mut ffi::AVBufferRef, frames: &mut *mut ffi::AVBufferRef| {
        // SAFETY: releases the references this function holds.
        unsafe {
            ffi::av_buffer_unref(frames);
            ffi::av_buffer_unref(device);
        }
    };
    // SAFETY: `device` is a valid device reference; the frames context is allocated from it, filled in while FFmpeg has not yet initialised it, then initialised.
    let inited = unsafe {
        frames = ffi::av_hwframe_ctx_alloc(device);
        if frames.is_null() {
            -libc_enomem()
        } else {
            let ctx = (*frames).data.cast::<ffi::AVHWFramesContext>();
            (*ctx).format = ffi::AVPixelFormat::AV_PIX_FMT_VULKAN;
            (*ctx).sw_format = ffi::AVPixelFormat::AV_PIX_FMT_NV12;
            (*ctx).width = width;
            (*ctx).height = height;
            ffi::av_hwframe_ctx_init(frames)
        }
    };
    if inited < 0 {
        release(&mut device, &mut frames);
        return Err(unavailable("the graphics card cannot hold pictures of this size for video", inited));
    }

    let opened = (|| -> Result<ffmpeg::encoder::video::Encoder, EncodeError> {
        let context = ffmpeg::codec::context::Context::new_with_codec(codec);
        let mut video = context.encoder().video().map_err(|e| EncodeError::Unavailable(format!("the {label} encoder would not start: {e}")))?;
        video.set_width(settings.width);
        video.set_height(settings.height);
        video.set_format(Pixel::VULKAN);
        video.set_time_base((1, i32::from(settings.fps.max(1))));
        video.set_frame_rate(Some((i32::from(settings.fps.max(1)), 1)));
        video.set_bit_rate(usize::try_from(settings.kbps).unwrap_or(1000).saturating_mul(1000));
        video.set_gop(settings.key_interval_frames());
        video.set_max_b_frames(0);
        // SAFETY: the context pointer is valid while `video` lives; the encoder takes its own references to the device and the pool.
        unsafe {
            let raw = video.as_mut_ptr();
            (*raw).hw_device_ctx = ffi::av_buffer_ref(device);
            (*raw).hw_frames_ctx = ffi::av_buffer_ref(frames);
        }
        let mut options = ffmpeg::Dictionary::new();
        // For a call: the least delay, one picture in flight.
        options.set("tune", "ull");
        options.set("async_depth", "1");
        video.open_with(options).map_err(|e| EncodeError::Unavailable(format!("the graphics card would not start a {label} encoder ({e})")))
    })();
    match opened {
        Ok(encoder) => Ok(Box::new(Vulkan { settings: *settings, format, name: encoder_name, encoder, device, frames, pts: 0 })),
        Err(e) => {
            release(&mut device, &mut frames);
            Err(e)
        }
    }
}

fn libc_enomem() -> i32 {
    12
}

impl Vulkan {
    /// The picture as the NV12 the card's pictures are made from.
    fn nv12(frame: &YuvFrame) -> Option<ffmpeg::frame::Video> {
        let (w, h) = (usize::try_from(frame.width()).ok()?, usize::try_from(frame.height()).ok()?);
        let mut out = ffmpeg::frame::Video::new(Pixel::NV12, frame.width(), frame.height());
        let (y, u, v) = frame.planes();
        let stride = out.stride(0);
        for (dst, src) in out.data_mut(0).chunks_mut(stride.max(1)).zip(y.chunks_exact(w)) {
            dst.get_mut(..w)?.copy_from_slice(src);
        }
        let stride = out.stride(1);
        for (dst, (ur, vr)) in out.data_mut(1).chunks_mut(stride.max(1)).zip(u.chunks_exact(w / 2).zip(v.chunks_exact(w / 2))).take(h / 2) {
            for (pair, (a, b)) in dst.chunks_exact_mut(2).zip(ur.iter().zip(vr)) {
                if let [p, q] = pair {
                    *p = *a;
                    *q = *b;
                }
            }
        }
        Some(out)
    }
}

impl Encoder for Vulkan {
    fn format(&self) -> VideoFormat {
        self.format
    }

    fn engine(&self) -> Engine {
        Engine::Hardware
    }

    fn name(&self) -> String {
        format!("{} on the graphics card ({})", self.format.label(), self.name)
    }

    fn encode(&mut self, frame: &YuvFrame, force_key: bool) -> Result<Vec<Encoded>, EncodeError> {
        expect_size(frame, &self.settings)?;
        let software = Self::nv12(frame).ok_or(EncodeError::WrongSize)?;
        let mut card = ffmpeg::frame::Video::empty();
        // SAFETY: both frames are valid; the pool and the transfer are FFmpeg's, and the new frame's buffers come from the pool.
        let moved = unsafe {
            let got = ffi::av_hwframe_get_buffer(self.frames, card.as_mut_ptr(), 0);
            if got < 0 { got } else { ffi::av_hwframe_transfer_data(card.as_mut_ptr(), software.as_ptr(), 0) }
        };
        if moved < 0 {
            return Err(EncodeError::Failed(format!("a picture could not be put on the graphics card ({})", ffmpeg::Error::from(moved))));
        }
        card.set_pts(Some(self.pts));
        self.pts += 1;
        card.set_kind(if force_key { ffmpeg::picture::Type::I } else { ffmpeg::picture::Type::None });
        self.encoder.send_frame(&card).map_err(|e| EncodeError::Failed(e.to_string()))?;
        let mut out = Vec::new();
        let mut packet = ffmpeg::Packet::empty();
        while self.encoder.receive_packet(&mut packet).is_ok() {
            if let Some(data) = packet.data() {
                out.push(Encoded { data: Zeroizing::new(data.to_vec()), key: packet.is_key() });
            }
        }
        Ok(out)
    }
}

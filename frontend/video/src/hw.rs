//! Video decoding by the graphics card, through FFmpeg's Vulkan support (FFmpeg 7.1 and later).
//!
//! FFmpeg's own AV1 decoder has only the hardware path; AV1 on the processor is dav1d, built into this FFmpeg (`scripts/build-dav1d.sh`). A card or driver without
//! Vulkan decode for a stream is not an error: the processor decodes it. This is the one place the crate uses `unsafe`: FFmpeg's hardware API has no safe wrapper.
#![allow(unsafe_code)]

use ffmpeg_next as ffmpeg;
use ffmpeg::ffi;
use ffmpeg::util::frame;

/// The decoder that can hand a stream to the graphics card, where the default one is not it: for AV1 the default is dav1d (the processor), the card's is FFmpeg's own.
pub fn hardware_decoder(id: ffmpeg::codec::Id) -> Option<ffmpeg::Codec> {
    (id == ffmpeg::codec::Id::AV1).then(|| ffmpeg::codec::decoder::find_by_name("av1")).flatten()
}

/// Whether the graphics card is asked first (the codecs Vulkan video decode covers); a card or driver that cannot is not an error, the processor decodes instead.
pub fn tries_hardware(id: ffmpeg::codec::Id) -> bool {
    use ffmpeg::codec::Id;
    matches!(id, Id::AV1 | Id::H264 | Id::HEVC | Id::VP9)
}

unsafe extern "C" fn pick_vulkan(_context: *mut ffi::AVCodecContext, formats: *const ffi::AVPixelFormat) -> ffi::AVPixelFormat {
    // A card that cannot do this stream's profile is not in the list: the first (software) format is taken then, so the processor decodes it.
    // SAFETY: the list is never empty, it ends with AV_PIX_FMT_NONE at the least.
    let first = if formats.is_null() { ffi::AVPixelFormat::AV_PIX_FMT_NONE } else { unsafe { *formats } };
    let mut at = formats;
    // SAFETY: FFmpeg passes a list of pixel formats ended by AV_PIX_FMT_NONE; it is read only up to that end.
    while !at.is_null() && unsafe { *at } != ffi::AVPixelFormat::AV_PIX_FMT_NONE {
        if unsafe { *at } == ffi::AVPixelFormat::AV_PIX_FMT_VULKAN {
            return ffi::AVPixelFormat::AV_PIX_FMT_VULKAN;
        }
        at = unsafe { at.add(1) };
    }
    first
}

/// Gives `context` a Vulkan device to decode on, and tells it to take Vulkan frames. Call before the decoder is opened.
pub fn enable_vulkan(context: &mut ffmpeg::codec::context::Context) -> Result<(), String> {
    let mut device: *mut ffi::AVBufferRef = std::ptr::null_mut();
    // SAFETY: `device` is an out pointer FFmpeg fills; the context pointer is valid for as long as `context` lives, and the device is referenced by the context
    // (`av_buffer_ref`) before this function lets go of its own reference.
    unsafe {
        let made = ffi::av_hwdevice_ctx_create(&mut device, ffi::AVHWDeviceType::AV_HWDEVICE_TYPE_VULKAN, std::ptr::null(), std::ptr::null_mut(), 0);
        if made < 0 || device.is_null() {
            return Err(format!("no Vulkan device could be made for video decoding ({})", ffmpeg::Error::from(made)));
        }
        let raw = context.as_mut_ptr();
        (*raw).hw_device_ctx = ffi::av_buffer_ref(device);
        (*raw).get_format = Some(pick_vulkan);
        ffi::av_buffer_unref(&mut device);
    }
    Ok(())
}

/// Whether a decoded picture is still on the graphics card.
pub fn is_hardware(decoded: &frame::Video) -> bool {
    // SAFETY: reads one field of a valid frame.
    unsafe { !(*decoded.as_ptr()).hw_frames_ctx.is_null() }
}

/// Brings a picture from the graphics card to memory, with its time stamps.
pub fn download(decoded: &frame::Video) -> Result<frame::Video, String> {
    let mut software = frame::Video::empty();
    // SAFETY: both frames are valid; FFmpeg allocates the destination's buffers.
    unsafe {
        let moved = ffi::av_hwframe_transfer_data(software.as_mut_ptr(), decoded.as_ptr(), 0);
        if moved < 0 {
            return Err(format!("a picture could not be brought from the graphics card ({})", ffmpeg::Error::from(moved)));
        }
        ffi::av_frame_copy_props(software.as_mut_ptr(), decoded.as_ptr());
    }
    Ok(software)
}

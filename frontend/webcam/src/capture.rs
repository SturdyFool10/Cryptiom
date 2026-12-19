//! Finding a camera and reading pictures from it.
//!
//! Nothing here opens a camera until [`Camera::open`] is called, and listing the cameras only asks the system what there is: it does not turn any on. A camera is on
//! only while a [`Camera`] value exists: dropping it stops the stream (and so the camera's light).

use nokhwa::pixel_format::RgbFormat;
use nokhwa::utils::{ApiBackend, CameraFormat, CameraIndex, FrameFormat, RequestedFormat, RequestedFormatType, Resolution};

use crate::convert::{jpeg_to_yuv, nv12_to_yuv, yuyv_to_yuv};
use crate::frame::YuvFrame;

#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error("{0}")]
    Camera(String),
    #[error("this camera gives pictures in a form that is not understood here ({0})")]
    Form(String),
    #[error("a picture from the camera was damaged")]
    Damaged,
}

/// A camera the system knows of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CameraInfo {
    /// What to give [`Camera::open`] to open it.
    pub id: String,
    pub name: String,
}

/// The cameras this computer has.
pub fn list() -> Result<Vec<CameraInfo>, CaptureError> {
    let found = nokhwa::query(ApiBackend::Auto).map_err(|e| CaptureError::Camera(format!("could not list the cameras: {e}")))?;
    Ok(found.iter().map(|c| CameraInfo { id: c.index().to_string(), name: c.human_name() }).collect())
}

/// One way a camera can give pictures: its own size and rate and the form they come in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeMode {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    form: FrameFormat,
}

impl NativeMode {
    /// Whether the pictures come in a form this program reads.
    fn readable(self) -> bool {
        matches!(self.form, FrameFormat::MJPEG | FrameFormat::YUYV | FrameFormat::NV12)
    }
}

fn index_of(id: Option<&str>) -> CameraIndex {
    match id {
        None => CameraIndex::Index(0),
        Some(text) => text.parse::<u32>().map_or_else(|_| CameraIndex::String(text.to_owned()), CameraIndex::Index),
    }
}

mod pacer;
#[cfg(target_os = "linux")]
mod v4l_camera;

/// The sizes a device that takes any size in a range takes: the smallest and the largest, each as (width, height).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SizeRange {
    pub min: (u32, u32),
    pub max: (u32, u32),
}

/// What a camera offers: a list of modes, or (for a virtual camera) any size in a range, at any rate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Offers {
    Modes(Vec<NativeMode>),
    AnySize(SizeRange),
}

/// What the camera offers. Asks the camera; does not turn it on.
pub fn offers(id: Option<&str>) -> Result<Offers, CaptureError> {
    if let Some(range) = size_range_of(id) {
        return Ok(Offers::AnySize(range));
    }
    native_modes(id).map(Offers::Modes)
}

#[cfg(target_os = "linux")]
fn size_range_of(id: Option<&str>) -> Option<SizeRange> {
    let index = id.map_or(Some(0), |i| i.parse::<usize>().ok())?;
    if !takes_any_size(&index.to_string()) {
        return None;
    }
    v4l_camera::size_range(index)
}

#[cfg(not(target_os = "linux"))]
fn size_range_of(_id: Option<&str>) -> Option<SizeRange> {
    None
}

/// Whether a device takes any size in a range (a virtual camera does) instead of a list of sizes. Listing what such a device offers means listing every size, which is
/// millions of them: it is not asked, and is not used as a camera.
#[cfg(target_os = "linux")]
fn takes_any_size(id: &str) -> bool {
    use v4l::framesize::FrameSizeEnum;
    use v4l::video::Capture;
    let Ok(index) = id.parse::<usize>() else { return false };
    let Ok(device) = v4l::Device::new(index) else { return false };
    let Ok(formats) = device.enum_formats() else { return false };
    formats.iter().any(|f| device.enum_framesizes(f.fourcc).is_ok_and(|sizes| sizes.iter().any(|s| !matches!(s.size, FrameSizeEnum::Discrete(_)))))
}

#[cfg(not(target_os = "linux"))]
fn takes_any_size(_id: &str) -> bool {
    false
}

/// What the camera says it can do: every size and frame rate it offers, in a form that can be read. Asks the camera; does not turn it on.
pub fn native_modes(id: Option<&str>) -> Result<Vec<NativeMode>, CaptureError> {
    if takes_any_size(&id.map_or_else(|| "0".to_owned(), str::to_owned)) {
        return Err(CaptureError::Camera("this device takes any size, so it is not a real camera".into()));
    }
    let requested = RequestedFormat::new::<RgbFormat>(RequestedFormatType::AbsoluteHighestFrameRate);
    let mut camera = nokhwa::Camera::new(index_of(id), requested).map_err(|e| CaptureError::Camera(format!("could not ask the camera what it can do: {e}")))?;
    let formats = camera.compatible_camera_formats().map_err(|e| CaptureError::Camera(format!("the camera did not say what it can do: {e}")))?;
    let mut modes: Vec<NativeMode> = formats.iter().map(|f| NativeMode { width: f.resolution().width(), height: f.resolution().height(), fps: f.frame_rate(), form: f.format() }).filter(|m| m.readable() && m.fps > 0).collect();
    modes.sort_by_key(|m| (m.height, m.width, m.fps));
    modes.dedup();
    Ok(modes)
}

/// The mode to ask a camera for so as to send `height` pixels tall at up to `fps`: the smallest picture that is at least that tall (so it is only ever made smaller; the tallest
/// there is when none is), and at that size the fastest rate that is not more than asked for (the slowest there is when all are). Of equal modes, the form that takes the least
/// of the connection to the camera. So 1080p at 60 from a camera whose 1080p goes to 30 is its 1080p at 30.
pub fn pick_mode(modes: &[NativeMode], height: u32, fps: u32) -> Option<NativeMode> {
    let rank = |m: &NativeMode| match m.form {
        FrameFormat::MJPEG => 0,
        FrameFormat::NV12 => 1,
        _ => 2,
    };
    let size = modes.iter().filter(|m| m.height >= height).map(|m| m.height).min().or_else(|| modes.iter().map(|m| m.height).max())?;
    let here: Vec<&NativeMode> = modes.iter().filter(|m| m.height == size).collect();
    let rate = here.iter().map(|m| m.fps).filter(|f| *f <= fps).max().or_else(|| here.iter().map(|m| m.fps).min())?;
    here.into_iter().filter(|m| m.fps == rate).min_by_key(|m| rank(m)).copied()
}

/// Where pictures come from: a camera, or (with no camera) a made-up pattern. Each call to `next` waits until the next picture is due. A camera cannot be moved from the thread
/// that opened it, so a source is opened where it is used.
pub trait FrameSource {
    fn next(&mut self) -> Result<YuvFrame, CaptureError>;
}

impl FrameSource for Camera {
    fn next(&mut self) -> Result<YuvFrame, CaptureError> {
        Camera::next(self)
    }
}

/// A moving pattern in place of a camera, for trying video out and for tests: a gradient with a bright block that crosses it.
pub struct TestPattern {
    width: u32,
    height: u32,
    number: u32,
    every: std::time::Duration,
    due: std::time::Instant,
}

impl TestPattern {
    pub fn new(width: u32, height: u32, fps: u8) -> Self {
        Self { width: width & !1, height: height & !1, number: 0, every: std::time::Duration::from_millis(1000 / u64::from(fps.max(1))), due: std::time::Instant::now() }
    }
}

impl FrameSource for TestPattern {
    fn next(&mut self) -> Result<YuvFrame, CaptureError> {
        if let Some(wait) = self.due.checked_duration_since(std::time::Instant::now()) {
            std::thread::sleep(wait);
        }
        self.due = std::time::Instant::now() + self.every;
        let (w, h) = (usize::try_from(self.width).unwrap_or(2), usize::try_from(self.height).unwrap_or(2));
        let mut frame = YuvFrame::blank(self.width, self.height).ok_or(CaptureError::Damaged)?;
        let n = usize::try_from(self.number).unwrap_or(0);
        self.number = self.number.wrapping_add(1);
        let (y, u, v) = frame.planes_mut();
        for (row, line) in y.chunks_exact_mut(w).enumerate() {
            for (col, px) in line.iter_mut().enumerate() {
                let block = (col + n * 6) % w < w / 4 && row < h / 3;
                *px = if block { 220 } else { u8::try_from(40 + col * 120 / w + row * 60 / h).unwrap_or(200) };
            }
        }
        for (i, px) in u.iter_mut().enumerate() {
            *px = u8::try_from(100 + (i % (w / 2)) * 60 / (w / 2)).unwrap_or(128);
        }
        for (i, px) in v.iter_mut().enumerate() {
            *px = u8::try_from(160usize.saturating_sub((i / (w / 2)) * 50 / (h / 2))).unwrap_or(128);
        }
        Ok(frame)
    }
}

/// The first camera that can be asked what it does (so one that is only a camera's metadata, or a virtual one, is passed over).
fn first_usable() -> Result<Option<String>, CaptureError> {
    Ok(list()?.into_iter().find(|c| offers(Some(&c.id)).is_ok()).map(|c| c.id))
}

/// A camera that is on.
pub struct Camera {
    inner: Inner,
}

enum Inner {
    /// The general way, with the pictures kept at the rate wanted (a camera that ignores the rate it was asked for gives more) and when the camera was opened.
    Nokhwa(Box<nokhwa::Camera>, pacer::Pacer, std::time::Instant),
    #[cfg(target_os = "linux")]
    Direct(v4l_camera::V4lCamera),
}

impl Camera {
    /// Turns a camera on (the first when `id` is `None`), asking for the mode closest to `height` pixels tall at `fps` frames a second.
    pub fn open(id: Option<&str>, size: Option<(u32, u32)>, height: u32, fps: u8, steady: bool) -> Result<Self, CaptureError> {
        // No camera chosen: the first real one (a virtual camera that takes any size, or a device that is only a camera's metadata, may come first).
        let first = if id.is_none() { first_usable()? } else { None };
        let id = id.or(first.as_deref());
        // A device that takes any size in a range is opened at exactly the size wanted.
        #[cfg(target_os = "linux")]
        if let Some(range) = size_range_of(id) {
            let (w, h) = size.unwrap_or((height.saturating_mul(16) / 9, height));
            let (w, h) = (w.clamp(range.min.0, range.max.0) & !1, h.clamp(range.min.1, range.max.1) & !1);
            let index = id.map_or(Some(0), |i| i.parse::<usize>().ok()).ok_or_else(|| CaptureError::Camera("that camera has no number to open it by".into()))?;
            return Ok(Self { inner: Inner::Direct(v4l_camera::V4lCamera::open(index, w, h, fps, fps, None, steady)?) });
        }
        let _ = size;
        // On Linux a camera is opened directly, so that its rate is set (nokhwa does not set it, and a camera then runs at whatever it likes) and so that it can be kept steady.
        #[cfg(target_os = "linux")]
        if let Some(m) = native_modes(id).ok().and_then(|modes| pick_mode(&modes, height, u32::from(fps))) {
            let form: &[u8; 4] = match m.form {
                FrameFormat::MJPEG => b"MJPG",
                FrameFormat::NV12 => b"NV12",
                _ => b"YUYV",
            };
            if let Some(index) = id.map_or(Some(0), |i| i.parse::<usize>().ok()) {
                match v4l_camera::V4lCamera::open(index, m.width, m.height, fps, fps, Some(form), steady) {
                    Ok(direct) => return Ok(Self { inner: Inner::Direct(direct) }),
                    Err(e) => tracing::debug!(error = %e, "could not open the camera directly; using the general way"),
                }
            }
        }
        let _ = steady;
        let index = index_of(id);
        // What the camera offers decides: an exact mode of its own when it has one for this rate, else the nearest it can do.
        let chosen = native_modes(id).ok().and_then(|modes| pick_mode(&modes, height, u32::from(fps)));
        let requested = match chosen {
            Some(m) => RequestedFormat::new::<RgbFormat>(RequestedFormatType::Exact(CameraFormat::new(Resolution::new(m.width, m.height), m.form, m.fps))),
            None => {
                let width = height.saturating_mul(16) / 9;
                let wanted = CameraFormat::new(Resolution::new(width, height), FrameFormat::MJPEG, u32::from(fps));
                RequestedFormat::new::<RgbFormat>(RequestedFormatType::Closest(wanted))
            }
        };
        let mut inner = nokhwa::Camera::new(index, requested).map_err(|e| CaptureError::Camera(format!("could not open the camera: {e}")))?;
        inner.open_stream().map_err(|e| CaptureError::Camera(format!("could not start the camera: {e}")))?;
        Ok(Self { inner: Inner::Nokhwa(Box::new(inner), pacer::Pacer::new(fps), std::time::Instant::now()) })
    }

    /// Waits for the next picture.
    pub fn next(&mut self) -> Result<YuvFrame, CaptureError> {
        let (camera, pacer, since) = match &mut self.inner {
            Inner::Nokhwa(c, p, t) => (c, p, *t),
            #[cfg(target_os = "linux")]
            Inner::Direct(c) => return c.next(),
        };
        // A picture that is not due is dropped before it is decoded. A camera slower than the rate wanted loses none: what is shown is its own rate.
        let buffer = loop {
            let buffer = camera.frame().map_err(|e| CaptureError::Camera(format!("the camera stopped: {e}")))?;
            if pacer.keep(since.elapsed().as_secs_f64()) {
                break buffer;
            }
        };
        let size = buffer.resolution();
        match buffer.source_frame_format() {
            FrameFormat::MJPEG => jpeg_to_yuv(buffer.buffer()),
            FrameFormat::YUYV => yuyv_to_yuv(size.width(), size.height(), buffer.buffer()),
            FrameFormat::NV12 => nv12_to_yuv(size.width(), size.height(), buffer.buffer()),
            other => return Err(CaptureError::Form(format!("{other:?}"))),
        }
        .ok_or(CaptureError::Damaged)
    }
}

impl Drop for Camera {
    fn drop(&mut self) {
        if let Inner::Nokhwa(c, ..) = &mut self.inner {
            let _ = c.stop_stream();
        }
    }
}

#[cfg(test)]
mod mode_tests {
    use super::*;

    fn mode(height: u32, fps: u32, form: FrameFormat) -> NativeMode {
        NativeMode { width: height * 16 / 9, height, fps, form }
    }

    #[test]
    fn the_smallest_picture_that_is_tall_enough_is_asked_for_at_the_best_rate_up_to_the_one_wanted_and_motion_jpeg_is_liked_best() {
        let modes = [mode(480, 30, FrameFormat::YUYV), mode(720, 30, FrameFormat::YUYV), mode(720, 30, FrameFormat::MJPEG), mode(1080, 30, FrameFormat::MJPEG), mode(1080, 15, FrameFormat::MJPEG), mode(720, 60, FrameFormat::MJPEG)];
        assert_eq!(pick_mode(&modes, 720, 30), Some(modes[2]));
        assert_eq!(pick_mode(&modes, 360, 30), Some(modes[0]), "made smaller from the 480 one");
        assert_eq!(pick_mode(&modes, 720, 60), Some(modes[5]));
        // 1080 at 60 from a camera whose 1080 goes to 30: its 1080 at 30, not some other size.
        assert_eq!(pick_mode(&modes, 1080, 60), Some(modes[3]));
        // A rate between: the fastest not over it.
        assert_eq!(pick_mode(&modes, 1080, 24), Some(modes[4]));
        // Slower than anything it has: the slowest it has.
        assert_eq!(pick_mode(&modes, 1080, 5), Some(modes[4]));
        // Taller than anything: the tallest there is.
        assert_eq!(pick_mode(&modes, 1440, 30).map(|m| m.height), Some(1080));
        assert_eq!(pick_mode(&[], 720, 30), None);
    }
}

#[cfg(test)]
mod camera_tests {
    /// Asks a real camera what it can do. Needs one; run with `--ignored`.
    #[test]
    #[ignore = "needs a camera"]
    fn a_real_camera_says_what_it_can_do() {
        let cameras = super::list().unwrap();
        for c in cameras {
            match super::native_modes(Some(&c.id)) {
                Ok(modes) => eprintln!("{} ({}): {:?}", c.name, c.id, modes.iter().map(|m| (m.width, m.height, m.fps)).collect::<Vec<_>>()),
                Err(e) => eprintln!("{} ({}): {e}", c.name, c.id),
            }
        }
    }
}

#[cfg(test)]
mod works_tests {
    #[test]
    #[ignore = "needs a camera"]
    fn the_encoder_probe_alone() {
        for (f, e, ok) in crate::encode::what_works() {
            eprintln!("{f:?} {e:?} {ok}");
        }
    }
}

#[cfg(test)]
mod any_size_tests {
    /// A virtual camera that takes any size is offered as a range and can be opened at an ultrawide size. Needs one (v4l2loopback); run with `--ignored`.
    #[test]
    #[ignore = "needs a virtual camera"]
    fn a_virtual_camera_is_a_range_and_opens_at_an_ultrawide_size() {
        let offers = super::offers(Some("0")).unwrap();
        eprintln!("{offers:?}");
        assert!(matches!(offers, super::Offers::AnySize(_)));
        let camera = super::Camera::open(Some("0"), Some((2560, 1080)), 1080, 30, true);
        eprintln!("opened: {}", camera.is_ok());
        assert!(camera.is_ok());
    }
}

#[cfg(test)]
mod rate_tests {
    use std::time::{Duration, Instant};

    /// How fast a real camera gives pictures, and how long each takes to turn into one the program can use. Needs a camera; run with `--ignored`.
    #[test]
    #[ignore = "needs a camera"]
    fn how_fast_a_real_camera_goes() {
        for (height, fps) in [(720u32, 30u8), (720, 60), (1080, 30), (480, 30)] {
            let mut camera = match super::Camera::open(Some("1"), None, height, fps, true) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{height}p{fps}: {e}");
                    continue;
                }
            };
            if let Ok(super::Offers::Modes(m)) = super::offers(Some("1")) {
                eprintln!("{height}p{fps} picks {:?}", super::pick_mode(&m, height, u32::from(fps)));
            }
            let (start, mut n, mut work) = (Instant::now(), 0u32, Duration::ZERO);
            while start.elapsed() < Duration::from_secs(4) {
                let at = Instant::now();
                let Ok(frame) = camera.next() else { break };
                work += at.elapsed();
                let _ = crate::convert::yuv_to_picture(&frame);
                if n == 0 {
                    eprintln!("first picture {}x{}", frame.width(), frame.height());
                }
                n += 1;
            }
            eprintln!("{height}p at {fps}: {:.1} pictures a second, {:.1} ms in next() each", f64::from(n) / start.elapsed().as_secs_f64(), work.as_secs_f64() * 1000.0 / f64::from(n.max(1)));
        }
    }
}

#[cfg(test)]
mod direct_tests {
    #[test]
    #[ignore = "needs a camera"]
    fn the_direct_way_opens() {
        for (fps, steady) in [(30u8, true), (30, false), (60, true), (60, false), (30, true)] {
            let mut c = super::v4l_camera::V4lCamera::open(1, 1280, 720, fps, fps, Some(b"MJPG"), steady).unwrap();
            let first = c.stamp().unwrap();
            let t0 = std::time::Instant::now();
            let mut last = first;
            for _ in 0..90 {
                last = c.stamp().unwrap();
            }
            eprintln!("{fps} steady {steady}: camera says {} pictures in {:.2}s = {:.1}/s; clock says {:.2}s", last.0 - first.0, last.1 - first.1, f64::from(last.0 - first.0) / (last.1 - first.1), t0.elapsed().as_secs_f64());
        }
    }
}

#[cfg(test)]
mod stage_tests {
    use std::time::Instant;

    #[test]
    #[ignore = "needs a camera"]
    fn where_the_time_goes() {
        let mut k = super::v4l_camera::V4lCamera::open(1, 1280, 720, 60, 30, Some(b"MJPG"), true).unwrap();
        let t0 = Instant::now();
        let mut kept = 0u32;
        let (mut kept_s, mut seen_s) = (vec![0u32; 5], vec![0u32; 5]);
        while t0.elapsed().as_secs() < 4 {
            let before = k.seen;
            let _ = k.next().unwrap();
            let sec = (t0.elapsed().as_secs() as usize).min(4);
            kept_s[sec] += 1;
            seen_s[sec] += k.seen - before;
            kept += 1;
        }
        eprintln!("each second: kept {kept_s:?} of seen {seen_s:?}");
        eprintln!("keeping 30 of {:.1}/s: {:.1} kept a second", f64::from(k.seen) / t0.elapsed().as_secs_f64(), f64::from(kept) / t0.elapsed().as_secs_f64());
        drop(k);
        let mut c = super::v4l_camera::V4lCamera::open(1, 1280, 720, 60, 60, Some(b"MJPG"), true).unwrap();
        let mut stamps = vec![];
        for _ in 0..60 {
            stamps.push(c.stamp().unwrap().1);
        }
        drop(c);
        let mut per_second = vec![0u32; 8];
        let begin = stamps[0];
        let t0 = Instant::now();
        let mut c2 = super::v4l_camera::V4lCamera::open(1, 1280, 720, 60, 60, Some(b"MJPG"), true).unwrap();
        while t0.elapsed().as_secs() < 8 {
            let _ = c2.stamp().unwrap();
            per_second[(t0.elapsed().as_secs() as usize).min(7)] += 1;
        }
        drop(c2);
        let _ = begin;
        eprintln!("stamps only, pictures in each second: {per_second:?}");
        let c = super::v4l_camera::V4lCamera::open(1, 1280, 720, 60, 60, Some(b"MJPG"), true).unwrap();
        let gaps: Vec<String> = stamps.windows(2).map(|w| format!("{:.0}", (w[1] - w[0]) * 1000.0)).collect();
        eprintln!("gaps ms: {}", gaps.join(" "));
        drop(c);
        let mut c = super::v4l_camera::V4lCamera::open(1, 1280, 720, 60, 60, Some(b"MJPG"), true).unwrap();
        let (mut bytes_t, mut dec_t, mut n) = (0.0, 0.0, 0u32);
        let start = Instant::now();
        while start.elapsed().as_secs() < 4 {
            let t = Instant::now();
            let Some(jpeg) = c.raw() else { break };
            bytes_t += t.elapsed().as_secs_f64();
            let t = Instant::now();
            let _ = crate::convert::jpeg_to_yuv(&jpeg).unwrap();
            dec_t += t.elapsed().as_secs_f64();
            n += 1;
        }
        eprintln!("{:.1}/s; waiting {:.1} ms, decoding {:.1} ms per picture", f64::from(n) / start.elapsed().as_secs_f64(), bytes_t * 1000.0 / f64::from(n), dec_t * 1000.0 / f64::from(n));
    }
}

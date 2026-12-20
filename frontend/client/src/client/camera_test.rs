//! Trying the camera out from the settings, outside any call.
//!
//! The camera is turned on and its picture shown at the size and rate chosen (what a call would send, before it is encoded), and nothing is sent anywhere, encoded or kept:
//! only the newest picture exists, and it goes when the test stops or the person leaves the page. The camera's light is on only while the test runs.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cryptiom_client_model::video::Video;
use cryptiom_webcam::capture::{Camera, FrameSource};
use cryptiom_webcam::convert::{fit, scale, yuv_to_picture};
use cryptiom_webcam::frame::Picture;

use super::*;
use super::camera::Face;

pub use cryptiom_client_model::app::TEST_CAMERA_FACE as TEST_FACE;

/// The tallest the copy of the picture that is sent to the window is: the window draws it a tenth of its own height tall.
const PREVIEW_HEIGHT: u32 = 270;

/// The newest picture, and why the camera stopped if it did.
#[derive(Default)]
struct Shot {
    number: u64,
    /// The picture, made small enough to be drawn small (the window shows it a tenth of its height tall), and the size of the whole one.
    picture: Option<Picture>,
    full: (u32, u32),
    error: Option<String>,
}

pub(super) struct CameraTest {
    stop: Arc<AtomicBool>,
    shot: Arc<Mutex<Shot>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl CameraTest {
    fn start(open: impl FnOnce() -> std::result::Result<Box<dyn FrameSource>, String> + Send + 'static, video: Video) -> Self {
        let (stop, shot) = (Arc::new(AtomicBool::new(false)), Arc::new(Mutex::new(Shot::default())));
        let (stop2, shot2) = (stop.clone(), shot.clone());
        let thread = std::thread::Builder::new().name("camera-test".into()).spawn(move || run(open, video, &stop2, &shot2)).ok();
        Self { stop, shot, thread }
    }

    fn end(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        *self.shot.lock_or_recover() = Shot::default();
    }
}

impl Drop for CameraTest {
    fn drop(&mut self) {
        self.end();
    }
}

fn run(open: impl FnOnce() -> std::result::Result<Box<dyn FrameSource>, String>, video: Video, stop: &AtomicBool, shot: &Mutex<Shot>) {
    let mut source = match open() {
        Ok(s) => s,
        Err(e) => {
            shot.lock_or_recover().error = Some(e);
            return;
        }
    };
    while !stop.load(Ordering::Relaxed) {
        let raw = match source.next() {
            Ok(f) => f,
            Err(e) => {
                shot.lock_or_recover().error = Some(e.to_string());
                return;
            }
        };
        // Every picture the camera gives, as a call would send it (at the size chosen); what is drawn is a small copy of it, so every one can be.
        let (w, h) = fit(raw.width(), raw.height(), video.send_height());
        let Some(frame) = (if (raw.width(), raw.height()) == (w, h) { Some(raw) } else { scale(&raw, w, h) }) else { continue };
        let (sw, sh) = fit(w, h, PREVIEW_HEIGHT);
        let small = if (sw, sh) == (w, h) { None } else { scale(&frame, sw, sh) };
        let picture = yuv_to_picture(small.as_ref().unwrap_or(&frame));
        let mut s = shot.lock_or_recover();
        s.number += 1;
        s.full = (w, h);
        s.picture = Some(picture);
    }
}

impl Client {
    /// Turns the camera test on (with the settings as they are now) or off.
    pub fn test_camera(&mut self, on: bool) {
        self.camera_test = None;
        if !on {
            return;
        }
        let (id, size, height, fps, steady) = (self.video.camera.clone(), self.video.size, self.video.send_height(), self.video.frames_per_second(), self.video.steady_fps);
        self.camera_test = Some(CameraTest::start(move || Camera::open(id.as_deref(), size, height, fps, steady).map(|c| Box::new(c) as Box<dyn FrameSource>).map_err(|e| e.to_string()), self.video.clone()));
    }

    /// The same, with another source of pictures (a test pattern).
    #[doc(hidden)]
    pub fn test_camera_from(&mut self, open: impl FnOnce() -> std::result::Result<Box<dyn FrameSource>, String> + Send + 'static) {
        self.camera_test = Some(CameraTest::start(open, self.video.clone()));
    }

    /// How often a window should look for pictures of cameras, from the rate the camera is set to give.
    pub fn picture_pace(&self) -> std::time::Duration {
        self.video.picture_pace()
    }

    pub fn camera_testing(&self) -> bool {
        self.camera_test.is_some()
    }

    /// Why the test stopped, if it did. The test is then over.
    pub fn camera_test_error(&mut self) -> Option<String> {
        let why = self.camera_test.as_ref().and_then(|t| t.shot.lock_or_recover().error.clone())?;
        self.camera_test = None;
        Some(why)
    }

    /// The test's newest picture if it is newer than `seen`.
    pub(super) fn camera_test_face(&self, seen: &mut std::collections::HashMap<String, u64>) -> Option<Face> {
        let test = self.camera_test.as_ref()?;
        let s = test.shot.lock_or_recover();
        let picture = s.picture.as_ref()?;
        if seen.get(TEST_FACE) == Some(&s.number) {
            return None;
        }
        seen.insert(TEST_FACE.to_owned(), s.number);
        let mut rgba = zeroize::Zeroizing::new(picture.rgba.to_vec());
        if self.video.mirror_preview {
            super::camera::mirror(&mut rgba, picture.width as usize);
        }
        Some(Face { account: TEST_FACE.to_owned(), width: picture.width, height: picture.height, rgba, full: s.full, number: s.number })
    }

    /// Whether the test has a picture on screen.
    pub(super) fn camera_test_present(&self) -> bool {
        self.camera_test.as_ref().is_some_and(|t| t.shot.lock_or_recover().picture.is_some())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn wait_for<T>(mut look: impl FnMut() -> Option<T>) -> Option<T> {
        for _ in 0..150 {
            if let Some(v) = look() {
                return Some(v);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }

    #[test]
    fn a_test_shows_the_picture_at_the_size_chosen_and_lets_go_of_it_when_it_stops() {
        let video = Video { resolution: cryptiom_client_model::video::Resolution::P360, fps: 30, ..Video::default() };
        let mut test = CameraTest::start(|| Ok(Box::new(cryptiom_webcam::capture::TestPattern::new(1280, 720, 30))), video);
        let (w, h, number) = wait_for(|| test.shot.lock_or_recover().picture.as_ref().map(|p| (p.width, p.height, 0))).expect("a picture arrived");
        assert_eq!((w, h, number), (480, 270, 0), "drawn small");
        assert_eq!(test.shot.lock_or_recover().full, (640, 360), "the picture a call would send, not the camera's own size");
        let first = test.shot.lock_or_recover().number;
        assert!(wait_for(|| (test.shot.lock_or_recover().number > first).then_some(())).is_some(), "it keeps coming");
        test.end();
        let s = test.shot.lock_or_recover();
        assert!(s.picture.is_none() && s.error.is_none(), "nothing is kept");
    }

    #[test]
    fn a_camera_that_cannot_be_opened_says_why() {
        let test = CameraTest::start(|| Err("no camera was found".into()), Video::default());
        let why = wait_for(|| test.shot.lock_or_recover().error.clone());
        assert_eq!(why.as_deref(), Some("no camera was found"));
    }
}

#[cfg(test)]
mod probe_tests {
    /// Asks this computer's real cameras and encoders; run with `--ignored`.
    #[test]
    #[ignore = "needs a camera"]
    fn the_probe_lists_the_real_cameras() {
        let a = super::Client::probe_video();
        eprintln!("cameras {:?}\nerror {:?}\noffers {:?}", a.cameras, a.error, a.modes);
    }
}

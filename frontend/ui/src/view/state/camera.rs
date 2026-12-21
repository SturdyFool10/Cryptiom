//! The camera and its test: what the device can do, what is being tried, and the pictures of the call.

use super::super::*;

/// The camera and its test: what the device can do, what is being tried, and the pictures of the call.
pub(in crate::view) struct CameraState {
    /// The camera and how its picture is sent (saved; a call starts with it).
    pub(in crate::view) settings: client_model::video::Video,
    /// The cameras this computer has and which ways of encoding start on it, once looked for.
    pub(in crate::view) abilities: Option<client_model::app::VideoAbilities>,
    pub(in crate::view) probing: bool,
    /// The camera is being tried out on the settings page, and whether that page was drawn this frame (the test ends when it was not).
    pub(in crate::view) testing: bool,
    pub(in crate::view) test_seen: bool,
    /// The camera test was on when the window stopped being in use, and starts again when it is.
    pub(in crate::view) test_paused: bool,
    /// When the camera test's pictures arrived lately, to say how many a second there really are.
    pub(in crate::view) test_arrivals: std::collections::VecDeque<std::time::Instant>,
    /// The size of the whole of the camera test's newest picture.
    pub(in crate::view) test_full: (u32, u32),
    /// The newest picture of each person in the call with a camera on, by hex account: in memory and on a texture only, let go of when the call or the camera ends.
    pub(in crate::view) faces: std::collections::BTreeMap<String, camera_ui::FaceTexture>,
    pub(in crate::view) last_error: Option<String>,
}

impl CameraState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            settings: Default::default(),
            abilities: None,
            probing: false,
            testing: false,
            test_seen: false,
            test_paused: false,
            test_arrivals: Default::default(),
            test_full: (0, 0),
            faces: Default::default(),
            last_error: None,
        }
    }

    pub(in crate::view) fn carry_over(&mut self, old: &Self) {
        self.settings = old.settings.clone();
    }

    pub(in crate::view) fn apply_saved(&mut self, saved: &text_settings::Saved) {
        self.settings = saved.video.clone();
    }

    pub(in crate::view) fn save_into(&self, saved: &mut text_settings::Saved) {
        saved.video = self.settings.clone();
    }
}

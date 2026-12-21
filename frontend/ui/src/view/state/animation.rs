//! What moves: the clock the animations run on, which pictures are playing, and the effects made for moving names.

use super::super::*;

/// What moves: the clock the animations run on, which pictures are playing, and the effects made for moving names.
pub(in crate::view) struct AnimationState {
    /// The animated pictures drawn this frame (by their id in `images`): the ones that are moved on to their next frame, and when that was last done.
    pub(in crate::view) seen: HashSet<String>,
    pub(in crate::view) last: std::time::Instant,
    /// Whether the next change of an animated picture is already asked for.
    pub(in crate::view) scheduled: bool,
    /// Seconds the last frame took (at most a quarter), for things that wait on the pointer.
    pub(in crate::view) frame_seconds: f32,
    /// Seconds since the window opened (what a moving gradient runs on).
    pub(in crate::view) clock: f32,
    /// The effect of the gradient designer's bar, with the colors and places it was made for.
    pub(in crate::view) designer_bar: Option<((Vec<u32>, Vec<u8>), sturdy::ui_effects::UiEffect)>,
    pub(in crate::view) name_gradients: HashMap<super::nameplate::GradientKey, sturdy::ui_effects::UiEffect>,
}

impl AnimationState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            seen: HashSet::new(),
            last: std::time::Instant::now(),
            scheduled: false,
            frame_seconds: 0.016,
            clock: 0.0,
            designer_bar: None,
            name_gradients: HashMap::new(),
        }
    }
}

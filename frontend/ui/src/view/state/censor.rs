//! Hiding what may be unwanted: what is hidden and how, what was checked and what was uncovered.

use super::super::*;

/// Hiding what may be unwanted: what is hidden and how, what was checked and what was uncovered.
pub(in crate::view) struct CensorState {
    /// What this device made of each picture it fetched, by file id; and the pictures the person chose to look at anyway.
    pub(in crate::view) scans: HashMap<String, client_model::censor::Verdict>,
    /// Pictures already asked to be looked at again (after checking was switched on), so each is asked for once.
    pub(in crate::view) scan_asked: HashSet<String>,
    pub(in crate::view) revealed: HashSet<String>,
    /// What this device hides on its own (kept with the appearance settings).
    pub(in crate::view) level: client_model::censor::Level,
    pub(in crate::view) gore: bool,
    /// How hidden pictures are blurred (a graphics setting).
    pub(in crate::view) blur: client_model::censor::BlurQuality,
    /// The effects that blur a hidden picture at this quality, made once (and again when the quality changes): the color finish, then each
    /// blur from the outside in.
    pub(in crate::view) picture_blur: Option<(client_model::censor::BlurQuality, Vec<Option<sturdy::ui_effects::UiEffect>>)>,
}

impl CensorState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            scans: HashMap::new(),
            scan_asked: HashSet::new(),
            revealed: HashSet::new(),
            level: client_model::censor::Level::default(),
            gore: true,
            blur: client_model::censor::BlurQuality::default(),
            picture_blur: None,
        }
    }

    pub(in crate::view) fn carry_over(&mut self, old: &Self) {
        (self.level, self.gore, self.blur) = (old.level, old.gore, old.blur);
    }

    pub(in crate::view) fn apply_saved(&mut self, saved: &text_settings::Saved) {
        self.level = client_model::censor::Level::from_key(&saved.censor);
        self.gore = saved.hide_gore;
        self.blur = client_model::censor::BlurQuality::from_key(&saved.blur);
    }

    pub(in crate::view) fn save_into(&self, saved: &mut text_settings::Saved) {
        saved.censor = self.level.key().to_owned();
        saved.hide_gore = self.gore;
        saved.blur = self.blur.key().to_owned();
    }
}

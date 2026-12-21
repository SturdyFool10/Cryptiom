//! How times are shown: the zone and the format of dates.

use super::super::*;

/// How times are shown: the zone and the format of dates.
pub(in crate::view) struct TimeState {
    /// The time zone times are shown in.
    pub(in crate::view) zone: client_model::app::Zone,
    /// How dates and times are written on messages older than a day.
    pub(in crate::view) displayed_time: client_model::displayed_time::DisplayedTime,
}

impl TimeState {
    /// Nothing open, nothing chosen: how it is when the window starts and after an account is left.
    pub(in crate::view) fn new() -> Self {
        Self {
            zone: client_model::app::Zone::System,
            displayed_time: Default::default(),
        }
    }

    pub(in crate::view) fn carry_over(&mut self, old: &Self) {
        (self.zone, self.displayed_time) = (old.zone, old.displayed_time.clone());
    }

    pub(in crate::view) fn apply_saved(&mut self, saved: &text_settings::Saved) {
        self.zone = text_settings::zone_from_key(&saved.zone);
        self.displayed_time = saved.displayed_time.clone();
    }

    pub(in crate::view) fn save_into(&self, saved: &mut text_settings::Saved) {
        saved.zone = text_settings::zone_key(self.zone);
        saved.displayed_time = self.displayed_time.clone();
    }
}

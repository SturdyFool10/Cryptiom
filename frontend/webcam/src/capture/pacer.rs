//! Keeping the pictures a camera that is faster than wanted gives, at the rate wanted.
//!
//! A camera that gives more pictures than were asked for (it ignored the rate, or is being run faster on purpose) has the pictures that are not due dropped, before they are
//! decoded. One that gives fewer is never padded or repeated: every picture it gives is kept, so what is shown is the camera's real rate.

/// Decides, picture by picture, which to keep.
#[derive(Clone, Copy, Debug)]
pub(super) struct Pacer {
    every: f64,
    due: Option<f64>,
    last: Option<f64>,
}

impl Pacer {
    /// Keeps `fps` pictures a second.
    pub(super) fn new(fps: u8) -> Self {
        Self { every: 1.0 / f64::from(fps.max(1)), due: None, last: None }
    }

    /// Whether the picture stamped `at` (seconds, from any steady clock) is the one to keep: the one nearest the moment one is due.
    pub(super) fn keep(&mut self, at: f64) -> bool {
        let wanted = self.due.unwrap_or(at);
        // How long the camera takes between pictures, as it is just now.
        let gap = self.last.map_or(self.every, |l| (at - l).clamp(0.001, self.every));
        self.last = Some(at);
        if at + gap / 2.0 < wanted {
            return false;
        }
        // Never fall behind by more than a picture: a stall does not make a burst.
        self.due = Some((wanted + self.every).max(at));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::Pacer;

    fn kept_in_a_second(camera_fps: f64, wanted_fps: u8) -> usize {
        let mut pacer = Pacer::new(wanted_fps);
        (0..(camera_fps * 10.0) as usize).filter(|i| pacer.keep(*i as f64 / camera_fps)).count() / 10
    }

    #[test]
    fn the_pictures_kept_come_at_the_rate_wanted_from_a_camera_that_is_faster() {
        for (camera, wanted) in [(60.0, 30u8), (52.0, 30), (39.5, 30), (54.0, 24), (35.0, 30)] {
            let n = kept_in_a_second(camera, wanted);
            assert!((n as f64 - f64::from(wanted)).abs() <= 2.0, "{camera} -> {wanted}: kept {n}");
        }
    }

    #[test]
    fn a_camera_that_is_slower_than_wanted_is_shown_at_its_own_rate_with_nothing_repeated_or_dropped() {
        for (camera, wanted) in [(25.0, 30u8), (15.0, 30), (5.0, 60), (29.0, 30), (26.0, 30)] {
            let mut pacer = Pacer::new(wanted);
            let kept = (0..(camera * 10.0) as usize).filter(|i| pacer.keep(*i as f64 / camera)).count();
            assert_eq!(kept, (camera * 10.0) as usize, "{camera} fps camera, {wanted} wanted");
        }
        // An uneven camera (a stall, then a burst) is not made into a burst.
        let mut pacer = Pacer::new(30);
        let stamps = [0.0, 0.033, 0.066, 0.5, 0.501, 0.502, 0.533];
        let kept: Vec<bool> = stamps.iter().map(|t| pacer.keep(*t)).collect();
        assert_eq!(&kept[..4], &[true, true, true, true]);
        assert!(kept[4..6].iter().filter(|k| **k).count() <= 1, "the burst after a stall is thinned: {kept:?}");
    }
}

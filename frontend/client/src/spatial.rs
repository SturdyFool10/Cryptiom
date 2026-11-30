//! Placing a voice in the space around the listener, for the speakers they have.
//!
//! Angles are degrees seen from above: 0 is straight ahead, 90 to the right, 180 behind, -90 to the left. With speakers a voice is panned between the two
//! nearest speakers with constant power (so it keeps its loudness as it moves); with headphones it is rendered for the two ears from the three things the
//! ear uses to place a sound on the horizontal plane: the sound reaches the far ear later (interaural time difference, Woodworth's formula for a head of
//! 8.75 cm radius), quieter and duller (the head's shadow), and a sound from behind is duller than one from the front. No measured head model is included, so
//! it is a good sense of left, right, front and back, not the exact placement a personal head-related transfer function gives.

use cryptiom_client_model::audio::Speakers;

use crate::media::SAMPLE_RATE;

/// The most channels an output is mixed for (7.1).
pub const MAX_CHANNELS: usize = 8;
const HEAD_RADIUS: f32 = 0.0875;
const SPEED_OF_SOUND: f32 = 343.0;
/// A delay line long enough for the largest time difference at 48 kHz (about 32 samples) with room to interpolate.
const DELAY: usize = 64;

/// Where each speaker of a layout is (channel index in the stream, azimuth), leaving out the bass channel, which carries no voice.
pub fn speaker_angles(layout: Speakers) -> &'static [(usize, f32)] {
    match layout {
        Speakers::Mono => &[(0, 0.0)],
        Speakers::Auto | Speakers::Stereo | Speakers::Headphones => &[(0, -30.0), (1, 30.0)],
        Speakers::Quad => &[(0, -45.0), (1, 45.0), (2, -135.0), (3, 135.0)],
        Speakers::Surround51 => &[(0, -30.0), (1, 30.0), (2, 0.0), (4, -110.0), (5, 110.0)],
        Speakers::Surround71 => &[(0, -30.0), (1, 30.0), (2, 0.0), (4, -150.0), (5, 150.0), (6, -90.0), (7, 90.0)],
    }
}

/// An angle as degrees in (-180, 180].
fn wrap(azimuth: f32) -> f32 {
    let a = azimuth.rem_euclid(360.0);
    if a > 180.0 { a - 360.0 } else { a }
}

/// The gain of each channel for a voice at `azimuth`: two neighbouring speakers share it with constant power.
pub fn pan_gains(layout: Speakers, azimuth: f32) -> [f32; MAX_CHANNELS] {
    let mut gains = [0.0; MAX_CHANNELS];
    let mut speakers: Vec<(usize, f32)> = speaker_angles(layout).to_vec();
    speakers.sort_by(|a, b| a.1.total_cmp(&b.1));
    let (Some(first), Some(last)) = (speakers.first().copied(), speakers.last().copied()) else { return gains };
    if speakers.len() == 1 {
        if let Some(g) = gains.get_mut(first.0) {
            *g = 1.0;
        }
        return gains;
    }
    let at = wrap(azimuth);
    // The pair around the angle; the last speaker pairs with the first, round the back.
    let (a, b) = speakers
        .windows(2)
        .find_map(|w| match w {
            [a, b] if at >= a.1 && at <= b.1 => Some((*a, *b)),
            _ => None,
        })
        .unwrap_or((last, (first.0, first.1 + 360.0)));
    let at = if at < a.1 { at + 360.0 } else { at };
    let f = ((at - a.1) / (b.1 - a.1).max(1e-3)).clamp(0.0, 1.0);
    let (ga, gb) = ((f * std::f32::consts::FRAC_PI_2).cos(), (f * std::f32::consts::FRAC_PI_2).sin());
    if let Some(g) = gains.get_mut(a.0) {
        *g = ga;
    }
    if let Some(g) = gains.get_mut(b.0) {
        *g = gb;
    }
    gains
}

/// Where the `index`-th of `count` people is put when nobody chose: spread along the front, from 60 degrees left to 60 right.
pub fn auto_azimuth(index: usize, count: usize) -> f32 {
    if count <= 1 { 0.0 } else { -60.0 + 120.0 * index as f32 / (count - 1) as f32 }
}

/// One voice rendered for headphones; keeps its own state, so there is one per person.
#[derive(Clone, Debug)]
pub struct Binaural {
    line: [f32; DELAY],
    at: usize,
    lp_left: f32,
    lp_right: f32,
    rear_left: f32,
    rear_right: f32,
}

impl Default for Binaural {
    fn default() -> Self {
        Self { line: [0.0; DELAY], at: 0, lp_left: 0.0, lp_right: 0.0, rear_left: 0.0, rear_right: 0.0 }
    }
}

impl Binaural {
    fn read(&self, delay: f32) -> f32 {
        let pos = (self.at as f32 - 1.0 - delay).rem_euclid(DELAY as f32);
        let (i, k) = (pos.floor() as usize % DELAY, pos.fract());
        let (a, b) = (self.line.get(i).copied().unwrap_or(0.0), self.line.get((i + 1) % DELAY).copied().unwrap_or(0.0));
        a + (b - a) * k
    }

    /// One sample of a voice at `azimuth`, as (left ear, right ear).
    pub fn process(&mut self, x: f32, azimuth: f32) -> (f32, f32) {
        let radians = azimuth.to_radians();
        let (sin, cos) = (radians.sin(), radians.cos());
        let side = sin.abs();
        if let Some(slot) = self.line.get_mut(self.at) {
            *slot = x;
        }
        self.at = (self.at + 1) % DELAY;
        // Woodworth: (r / c) (theta + sin theta), with theta the angle from straight ahead or behind (a sound at the back is as late as one at the front).
        let theta = sin.asin().abs();
        let itd = HEAD_RADIUS / SPEED_OF_SOUND * (theta + side) * SAMPLE_RATE as f32;
        let (near, far) = (self.read(0.0), self.read(itd) * (1.0 - 0.4 * side));
        let (left, right) = if sin >= 0.0 { (far, near) } else { (near, far) };
        // The head's shadow dulls the far ear more the further to the side the voice is.
        let shadow = 1.0 - 0.7 * side;
        let (kl, kr) = if sin >= 0.0 { (shadow, 1.0) } else { (1.0, shadow) };
        self.lp_left += kl * (left - self.lp_left);
        self.lp_right += kr * (right - self.lp_right);
        // From behind, both ears are duller and a little quieter.
        let back = (-cos).max(0.0);
        let kb = 1.0 - 0.6 * back;
        self.rear_left += kb * (self.lp_left - self.rear_left);
        self.rear_right += kb * (self.lp_right - self.rear_right);
        let gain = 1.0 - 0.1 * back;
        (self.rear_left * gain, self.rear_right * gain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_voice_on_a_speaker_is_only_on_that_speaker_and_keeps_its_power_between() {
        let g = pan_gains(Speakers::Surround51, 0.0);
        assert!((g[2] - 1.0).abs() < 1e-5 && g[0].abs() < 1e-5 && g[1].abs() < 1e-5, "straight ahead is the centre speaker: {g:?}");
        let g = pan_gains(Speakers::Surround71, 90.0);
        assert!((g[7] - 1.0).abs() < 1e-5, "to the right is the right side speaker: {g:?}");
        for az in [-170.0, -100.0, -45.0, -10.0, 0.0, 17.0, 60.0, 135.0, 179.0] {
            for layout in [Speakers::Stereo, Speakers::Quad, Speakers::Surround51, Speakers::Surround71] {
                let power: f32 = pan_gains(layout, az).iter().map(|g| g * g).sum();
                assert!((power - 1.0).abs() < 1e-4, "{layout:?} at {az}: power {power}");
            }
        }
        assert_eq!(pan_gains(Speakers::Surround51, 0.0)[3], 0.0, "the bass channel carries no voice");
    }

    #[test]
    fn panning_a_voice_to_the_left_of_stereo_favours_the_left() {
        let g = pan_gains(Speakers::Stereo, -20.0);
        assert!(g[0] > g[1]);
    }

    #[test]
    fn people_are_spread_along_the_front() {
        assert_eq!(auto_azimuth(0, 1), 0.0);
        assert_eq!((auto_azimuth(0, 3), auto_azimuth(1, 3), auto_azimuth(2, 3)), (-60.0, 0.0, 60.0));
    }

    /// The first sample at which a channel is heard, and how loud the louder part is.
    fn first_heard(azimuth: f32) -> (usize, usize, f32, f32) {
        let mut b = Binaural::default();
        let (mut left, mut right) = (None, None);
        let (mut peak_l, mut peak_r) = (0.0f32, 0.0f32);
        for n in 0..200 {
            let (l, r) = b.process(if n == 0 { 1.0 } else { 0.0 }, azimuth);
            if left.is_none() && l.abs() > 1e-4 {
                left = Some(n);
            }
            if right.is_none() && r.abs() > 1e-4 {
                right = Some(n);
            }
            peak_l = peak_l.max(l.abs());
            peak_r = peak_r.max(r.abs());
        }
        (left.unwrap_or(999), right.unwrap_or(999), peak_l, peak_r)
    }

    #[test]
    fn a_voice_on_the_right_reaches_the_right_ear_first_and_louder() {
        let (left_at, right_at, left_peak, right_peak) = first_heard(90.0);
        assert!(right_at < left_at, "the right ear first ({right_at} vs {left_at})");
        assert!(right_peak > left_peak, "and louder ({right_peak} vs {left_peak})");
        let (l2, r2, ..) = first_heard(-90.0);
        assert!(l2 < r2, "mirrored");
        let (a, b, ..) = first_heard(0.0);
        assert_eq!(a, b, "straight ahead reaches both together");
    }
}

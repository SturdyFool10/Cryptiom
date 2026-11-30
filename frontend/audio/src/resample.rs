//! Changing a sound's rate, one sample at a time and across calls, by straight lines between samples. Good enough for speech and for a device that
//! has no mode at the rate the call uses; music is resampled by FFmpeg, not by this.

/// A streaming linear resampler. `ratio` is input samples per output sample (48 000 into a 44 100 device is 48000/44100).
#[derive(Clone, Debug)]
pub struct Linear {
    ratio: f64,
    pos: f64,
    a: f32,
    b: f32,
}

impl Linear {
    pub fn new(from_rate: u32, to_rate: u32) -> Self {
        Self { ratio: f64::from(from_rate.max(1)) / f64::from(to_rate.max(1)), pos: 1.0, a: 0.0, b: 0.0 }
    }

    /// The next output sample, taking input from `source` as needed; `None` when `source` ran out first (the state is kept, so it carries on with more).
    pub fn next(&mut self, source: &mut impl Iterator<Item = f32>) -> Option<f32> {
        while self.pos >= 1.0 {
            let sample = source.next()?;
            self.a = self.b;
            self.b = sample;
            self.pos -= 1.0;
        }
        let out = self.a + (self.b - self.a) * self.pos as f32;
        self.pos += self.ratio;
        Some(out)
    }
}

/// The same, for frames of `N` channels at once (a surround mix, or a stereo microphone), so the channels stay in step.
#[derive(Clone, Debug)]
pub struct LinearFrames<const N: usize> {
    ratio: f64,
    pos: f64,
    a: [f32; N],
    b: [f32; N],
}

impl<const N: usize> LinearFrames<N> {
    pub fn new(from_rate: u32, to_rate: u32) -> Self {
        Self { ratio: f64::from(from_rate.max(1)) / f64::from(to_rate.max(1)), pos: 1.0, a: [0.0; N], b: [0.0; N] }
    }

    /// The next output frame, taking input frames from `source` as needed; `None` when `source` ran out first (the place is kept).
    pub fn next(&mut self, source: &mut impl Iterator<Item = [f32; N]>) -> Option<[f32; N]> {
        while self.pos >= 1.0 {
            let frame = source.next()?;
            self.a = self.b;
            self.b = frame;
            self.pos -= 1.0;
        }
        let k = self.pos as f32;
        let mut out = [0.0; N];
        for (o, (a, b)) in out.iter_mut().zip(self.a.iter().zip(&self.b)) {
            *o = a + (b - a) * k;
        }
        self.pos += self.ratio;
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_rate_passes_samples_through_one_late() {
        let mut r = Linear::new(48_000, 48_000);
        let mut input = [1.0f32, 2.0, 3.0].into_iter();
        let out: Vec<f32> = std::iter::from_fn(|| r.next(&mut input)).collect();
        assert_eq!(out, [0.0, 1.0, 2.0]);
    }

    #[test]
    fn half_the_rate_doubles_the_samples_with_a_line_between() {
        let mut r = Linear::new(24_000, 48_000);
        let mut input = [0.0f32, 1.0, 0.0].into_iter();
        let out: Vec<f32> = std::iter::from_fn(|| r.next(&mut input)).collect();
        assert!(out.windows(2).all(|w| (w[1] - w[0]).abs() <= 0.5 + 1e-6), "no jumps: {out:?}");
    }

    #[test]
    fn running_out_of_input_keeps_the_place() {
        let mut r = Linear::new(48_000, 24_000);
        let mut first = [1.0f32].into_iter();
        let mut got = Vec::new();
        while let Some(v) = r.next(&mut first) {
            got.push(v);
        }
        let mut second = [2.0f32, 3.0, 4.0].into_iter();
        while let Some(v) = r.next(&mut second) {
            got.push(v);
        }
        assert!(got.len() >= 2);
    }

    #[test]
    fn frames_keep_their_channels_together() {
        let mut r = LinearFrames::<2>::new(24_000, 48_000);
        let mut input = [[0.0f32, 10.0], [1.0, 11.0], [0.0, 10.0]].into_iter();
        let out: Vec<[f32; 2]> = std::iter::from_fn(|| r.next(&mut input)).collect();
        assert!(out.iter().all(|f| (f[1] - f[0] - 10.0).abs() < 1e-5), "the second channel is the first plus ten, always: {out:?}");
    }
}

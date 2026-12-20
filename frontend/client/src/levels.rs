//! Level logging for the voice chain.
//!
//! Every step sound passes through on its way from the microphone to the speakers measures what goes by and says it once a second in the log (target `levels`), so what
//! is happening inside a call can be read off, step by step: the microphone as the device gives it, what is made of it for sending, what the filters give back, what is
//! handed to the encoder, what arrives from each person, what is handed to the engine and how the engine's own queue and mix are doing. Each line has the step's name and
//! the level of every channel (RMS and peak, in decibels below full scale; -100 is silence), and for two channels how different they are (0% is the same sound on both,
//! 100% nothing in common), which is what tells a stereo sound from a mono one on two channels. A step that is not delivering anything says nothing, which is itself
//! what the log shows.
//!
//! Silence it with `RUST_LOG=info,levels=off`.

use std::time::{Duration, Instant};

/// How often a step says what it has measured.
const EVERY: Duration = Duration::from_secs(1);

/// The target every line is written with.
pub const TARGET: &str = "levels";

fn db(level: f64) -> f32 {
    if level <= 1e-5 { -100.0 } else { (20.0 * level.log10()) as f32 }
}

/// One step's meter: collects what goes by and writes a line when a second has passed.
pub struct LevelLog {
    step: String,
    channels: usize,
    sums: Vec<f64>,
    peaks: Vec<f32>,
    difference: f64,
    total: f64,
    frames: u64,
    since: Instant,
}

impl LevelLog {
    pub fn new(step: impl Into<String>) -> Self {
        Self { step: step.into(), channels: 0, sums: Vec::new(), peaks: Vec::new(), difference: 0.0, total: 0.0, frames: 0, since: Instant::now() }
    }

    /// 16-bit interleaved sound of `channels`.
    pub fn push_i16(&mut self, channels: usize, pcm: &[i16], note: &str) {
        self.measure(channels, pcm.iter().map(|s| f32::from(*s) / 32768.0), note);
    }

    /// 32-bit float interleaved sound of `channels`.
    pub fn push_f32(&mut self, channels: usize, pcm: &[f32], note: &str) {
        self.measure(channels, pcm.iter().copied(), note);
    }

    fn measure(&mut self, channels: usize, samples: impl Iterator<Item = f32>, note: &str) {
        let channels = channels.max(1);
        if channels != self.channels {
            self.channels = channels;
            self.sums = vec![0.0; channels];
            self.peaks = vec![0.0; channels];
            self.difference = 0.0;
            self.total = 0.0;
            self.frames = 0;
        }
        let mut frame = [0.0f32; 2];
        for (i, s) in samples.enumerate() {
            let c = i % channels;
            if let Some(sum) = self.sums.get_mut(c) {
                *sum += f64::from(s) * f64::from(s);
            }
            if let Some(peak) = self.peaks.get_mut(c) {
                *peak = peak.max(s.abs());
            }
            if let Some(slot) = frame.get_mut(c) {
                *slot = s;
            }
            if c + 1 == channels {
                self.frames += 1;
                if channels >= 2 {
                    self.difference += f64::from((frame[0] - frame[1]).abs());
                    self.total += f64::from(frame[0].abs() + frame[1].abs());
                }
            }
        }
        if self.since.elapsed() >= EVERY && self.frames > 0 {
            self.say(note);
        }
    }

    fn say(&mut self, note: &str) {
        let n = self.frames.max(1) as f64;
        let per_channel: Vec<String> = self.sums.iter().zip(&self.peaks).enumerate().map(|(c, (sum, peak))| format!("ch{c} rms {:.1} peak {:.1}", db((sum / n).sqrt()), db(f64::from(*peak)))).collect();
        let width = if self.channels >= 2 && self.total > 0.0 { format!(" | the two channels differ by {:.0}%", (self.difference / self.total * 100.0).min(100.0)) } else { String::new() };
        let note = if note.is_empty() { String::new() } else { format!(" | {note}") };
        tracing::trace!(target: "levels", "{}: {} channel{}, {:.0} ms | {}{width}{note}", self.step, self.channels, if self.channels == 1 { "" } else { "s" }, self.frames as f64 * 1000.0 / 48_000.0, per_channel.join(" | "));
        self.sums.iter_mut().for_each(|s| *s = 0.0);
        self.peaks.iter_mut().for_each(|p| *p = 0.0);
        self.difference = 0.0;
        self.total = 0.0;
        self.frames = 0;
        self.since = Instant::now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_are_measured_per_channel_and_the_difference_tells_stereo_from_mono() {
        let mut stereo = LevelLog::new("test");
        let pcm: Vec<i16> = (0..960).flat_map(|i| { let v = (i as f32 * 0.1).sin(); [(v * 16000.0) as i16, (v * 4000.0) as i16] }).collect();
        stereo.measure(2, pcm.iter().map(|s| f32::from(*s) / 32768.0), "");
        let (l, r) = (db((stereo.sums[0] / 960.0).sqrt()), db((stereo.sums[1] / 960.0).sqrt()));
        assert!(l > r + 10.0, "left {l} dB, right {r} dB");
        assert!((stereo.peaks[0] - 16000.0 / 32768.0).abs() < 0.01);
        let mut dual_mono = LevelLog::new("test");
        let same: Vec<i16> = (0..960).flat_map(|i| { let v = ((i as f32 * 0.1).sin() * 9000.0) as i16; [v, v] }).collect();
        dual_mono.push_i16(2, &same, "");
        assert_eq!(dual_mono.difference, 0.0, "the same on both sides is a difference of nothing");
        assert!(stereo.difference / stereo.total > 0.3, "different on both sides");
        assert_eq!(db(0.0), -100.0);
    }
}

//! Where the sound of a video goes: a queue of decoded samples, and the audio device that takes them. What the device has played is the clock the
//! picture follows, so sound and picture stay together.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Decoded sound waiting for the device: interleaved stereo, 32-bit float, at the device's own rate.
pub struct Ring {
    samples: Mutex<VecDeque<f32>>,
    /// Stereo frames the device has taken (never counted while paused or when it ran dry): the clock.
    consumed: AtomicU64,
    rate: AtomicU32,
    /// Channels in each frame of the queue (2 for stereo, 6 for 5.1, 8 for 7.1): what the sound filter was asked to make.
    channels: AtomicU32,
    paused: AtomicBool,
    volume: AtomicU32,
    muted: AtomicBool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Ring {
    pub fn new() -> Self {
        Self { samples: Mutex::new(VecDeque::new()), consumed: AtomicU64::new(0), rate: AtomicU32::new(48_000), channels: AtomicU32::new(2), paused: AtomicBool::new(true), volume: AtomicU32::new(1.0f32.to_bits()), muted: AtomicBool::new(false) }
    }

    /// Adds interleaved stereo samples.
    pub fn push(&self, samples: &[f32]) {
        lock(&self.samples).extend(samples.iter().copied());
    }

    /// Throws away everything queued (a seek).
    pub fn clear(&self) {
        lock(&self.samples).clear();
    }

    /// How many seconds of sound are queued.
    pub fn queued_seconds(&self) -> f64 {
        lock(&self.samples).len() as f64 / self.channels() as f64 / f64::from(self.rate())
    }

    pub fn consumed(&self) -> u64 {
        self.consumed.load(Ordering::Relaxed)
    }

    pub fn rate(&self) -> u32 {
        self.rate.load(Ordering::Relaxed).max(1)
    }

    pub fn channels(&self) -> usize {
        self.channels.load(Ordering::Relaxed).max(1) as usize
    }

    pub fn set_channels(&self, channels: usize) {
        self.channels.store(channels.clamp(1, 8) as u32, Ordering::Relaxed);
    }

    pub fn set_rate(&self, rate: u32) {
        self.rate.store(rate, Ordering::Relaxed);
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Relaxed);
    }

    pub fn set_volume(&self, volume: f32) {
        self.volume.store(volume.clamp(0.0, 1.0).to_bits(), Ordering::Relaxed);
    }

    pub fn volume(&self) -> f32 {
        f32::from_bits(self.volume.load(Ordering::Relaxed))
    }

    pub fn set_muted(&self, muted: bool) {
        self.muted.store(muted, Ordering::Relaxed);
    }

    pub fn muted(&self) -> bool {
        self.muted.load(Ordering::Relaxed)
    }

    /// Fills `out` (interleaved, `channels` per frame) from the queue. A frame the queue cannot give is silence and is not counted as played. The queue has the
    /// channels the sound filter was asked for, which is the device's own count; a device with another count (one channel from a stereo queue, or more channels
    /// than the queue has) gets the channels it can use and silence in the rest.
    fn fill(&self, out: &mut [f32], channels: usize) {
        let device = channels.max(1);
        let queued = self.channels();
        if self.paused.load(Ordering::Relaxed) {
            out.fill(0.0);
            return;
        }
        let gain = if self.muted() { 0.0 } else { self.volume() };
        let mut queue = lock(&self.samples);
        let mut played = 0u64;
        for frame in out.chunks_mut(device) {
            if queue.len() < queued {
                frame.fill(0.0);
                continue;
            }
            let mut one = [0.0f32; 8];
            for i in 0..queued {
                let sample = queue.pop_front().unwrap_or(0.0) * gain;
                if let Some(slot) = one.get_mut(i) {
                    *slot = sample;
                }
            }
            played += 1;
            if device == 1 {
                let used = queued.min(8).max(1);
                if let [only] = frame {
                    *only = one.iter().take(used.min(2)).sum::<f32>() / used.min(2) as f32;
                }
            } else {
                for (c, slot) in frame.iter_mut().enumerate() {
                    *slot = if c < queued { one.get(c).copied().unwrap_or(0.0) } else { 0.0 };
                }
            }
        }
        drop(queue);
        self.consumed.fetch_add(played, Ordering::Relaxed);
    }
}

impl Default for Ring {
    fn default() -> Self {
        Self::new()
    }
}

/// The open audio device. Dropping it closes it.
pub struct Output {
    _device: cryptiom_audio::Output,
    /// The rate the sound must be given at.
    pub rate: u32,
    /// How many channels the device was opened with.
    pub channels: u16,
    /// What the device is called.
    pub name: String,
}

impl Output {
    /// Opens `device` (the system's default when `None` or when it is gone) at its own rate and starts it (silent until the ring is unpaused).
    pub fn open(ring: Arc<Ring>, device: Option<&str>, channels: Option<u16>) -> Result<Self, String> {
        let made = ring.clone();
        let opened = cryptiom_audio::Output::open_with(device, channels, move |format| {
            made.set_rate(format.rate);
            let channels = usize::from(format.channels);
            Box::new(move |out: &mut [f32]| made.fill(out, channels))
        })?;
        Ok(Self { rate: opened.format.rate, channels: opened.format.channels, name: opened.name.clone(), _device: opened })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_device_takes_what_is_queued_and_only_that_counts() {
        let ring = Ring::new();
        ring.set_paused(false);
        ring.push(&[0.5, -0.5, 0.25, -0.25]);
        let mut out = [1.0f32; 8];
        ring.fill(&mut out, 2);
        assert_eq!(out, [0.5, -0.5, 0.25, -0.25, 0.0, 0.0, 0.0, 0.0], "two frames of sound, then silence");
        assert_eq!(ring.consumed(), 2, "silence is not counted");
    }

    #[test]
    fn nothing_plays_or_counts_while_paused_and_the_volume_applies() {
        let ring = Ring::new();
        ring.push(&[1.0, 1.0]);
        let mut out = [9.0f32; 2];
        ring.fill(&mut out, 2);
        assert_eq!((out, ring.consumed()), ([0.0, 0.0], 0));
        ring.set_paused(false);
        ring.set_volume(0.5);
        ring.fill(&mut out, 2);
        assert_eq!(out, [0.5, 0.5]);
        ring.set_muted(true);
        ring.push(&[1.0, 1.0]);
        ring.fill(&mut out, 2);
        assert_eq!(out, [0.0, 0.0]);
    }

    #[test]
    fn a_surround_queue_goes_to_a_surround_device_channel_for_channel() {
        let ring = Ring::new();
        ring.set_channels(6);
        ring.set_paused(false);
        ring.push(&[0.1, 0.2, 0.3, 0.4, 0.5, 0.6]);
        let mut out = [9.0f32; 12];
        ring.fill(&mut out, 6);
        assert_eq!(out[..6], [0.1, 0.2, 0.3, 0.4, 0.5, 0.6]);
        assert_eq!(out[6..], [0.0; 6], "then silence, not counted");
        assert_eq!(ring.consumed(), 1);
        assert!((ring.queued_seconds() - 0.0).abs() < 1e-9);
    }

    #[test]
    fn a_mono_device_gets_the_two_channels_mixed() {
        let ring = Ring::new();
        ring.set_paused(false);
        ring.push(&[1.0, 0.0]);
        let mut out = [0.0f32; 1];
        ring.fill(&mut out, 1);
        assert_eq!(out, [0.5]);
    }
}

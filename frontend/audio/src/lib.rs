//! Sound devices and the small things around them. The sound itself is the engine's (`sturdy::audio`); this lists the devices (never failing: a computer with no
//! sound system, a sound server that is not running, a driver that panics, each is an empty list and the app carries on in silence), plays the test tone, and
//! measures the channels of a microphone.
//!
//! Devices are named by what they are called, as the engine lists them, and the engine opens them by that name. A name that is not there (the headphones are
//! unplugged) falls back to the system default.

use std::panic::catch_unwind;
use std::sync::{Arc, Mutex, PoisonError};

/// The latest level of each channel of an input (root-mean-square, 0 to 1), shared between the stream that measures it and whoever reads it.
pub type Levels = Arc<Mutex<Vec<f32>>>;

/// Measures every channel of an input on its own, in blocks of 20 ms, and publishes the result in `levels`.
pub struct ChannelMeter {
    channels: usize,
    window: usize,
    sums: Vec<f64>,
    seen: usize,
    levels: Levels,
}

impl ChannelMeter {
    pub fn new(rate: u32, channels: usize, levels: Levels) -> Self {
        let channels = channels.max(1);
        Self { channels, window: (rate / 50).max(1) as usize, sums: vec![0.0; channels], seen: 0, levels }
    }

    /// Takes interleaved samples as the stream gives them.
    pub fn push(&mut self, data: &[f32]) {
        for frame in data.chunks(self.channels) {
            for (sum, sample) in self.sums.iter_mut().zip(frame) {
                *sum += f64::from(*sample) * f64::from(*sample);
            }
            self.seen += 1;
            if self.seen >= self.window {
                let n = self.seen as f64;
                let mut shared = self.levels.lock().unwrap_or_else(PoisonError::into_inner);
                shared.clear();
                shared.extend(self.sums.iter().map(|sum| (sum / n).sqrt() as f32));
                drop(shared);
                self.sums.fill(0.0);
                self.seen = 0;
            }
        }
    }
}

/// One sound device, as it is listed to choose from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    /// The stable id kept in the settings.
    pub id: String,
    /// What it is called to the person.
    pub name: String,
    /// Whether it is what the system uses when nothing is chosen.
    pub is_default: bool,
    /// The most channels it offers (2 for headphones, 6 or 8 for a surround receiver, a microphone's inputs); 0 when it would not say. A sound server (PulseAudio, PipeWire)
    /// offers a great many whatever the device is (it mixes for it), so this is not how many speakers a device has: see `native_channels`.
    pub max_channels: u16,
    /// The channels the device itself has, as the sound system reports it (its default mode): 2 for headphones, 6 or 8 for a surround device, 1 for a mono microphone;
    /// 0 when it would not say. This is what "detect the speakers" goes by.
    pub native_channels: u16,
}

/// The devices this computer has now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Devices {
    pub outputs: Vec<DeviceInfo>,
    pub inputs: Vec<DeviceInfo>,
    /// The sound system in use (`PulseAudio`, `ALSA`, ...); empty when there is none.
    pub system: String,
}

/// Every device the engine's sound system lists. Never fails: nothing found is an empty list. A device is named by what it is called (the engine opens it by that
/// name), and that name is its id; the channel count is what the device really has, as the engine reports it (a sound server's catch-all mixing is not counted).
pub fn devices(_wanted: &[String]) -> Devices {
    let listed = |list: Vec<sturdy::audio::Device>| -> Vec<DeviceInfo> {
        list.into_iter()
            .map(|d| {
                let channels = u16::try_from(d.max_channels).unwrap_or(u16::MAX);
                DeviceInfo { id: d.name.clone(), name: d.name, is_default: d.is_default, max_channels: channels, native_channels: channels }
            })
            .collect()
    };
    let (outputs, inputs) = match catch_unwind(|| (listed(sturdy::audio::playback_devices()), listed(sturdy::audio::capture_devices()))) {
        Ok(found) => found,
        Err(_) => {
            tracing::warn!("the sound system panicked while listing devices; carrying on without it");
            (Vec::new(), Vec::new())
        }
    };
    let system = if outputs.is_empty() && inputs.is_empty() { String::new() } else { "the system's sound server".to_owned() };
    Devices { outputs, inputs, system }
}

/// Whether `id` is a device id from before the engine took over the sound (`pulseaudio:alsa_output...`): those named a device by a sound system's own id, which the
/// engine does not know, so such a choice is let go (the system's default is used) rather than kept as a device that can never be found.
pub fn is_legacy_id(id: &str) -> bool {
    ["pulseaudio:", "alsa:", "jack:", "pipewire:", "wasapi:", "coreaudio:", "asio:"].iter().any(|prefix| id.starts_with(prefix))
}

/// A short rising tone on `device` (the system's default when `None`), to hear where it goes. Keep the [`Chime`] for about a second.
pub fn chime(device: Option<&str>) -> Result<Chime, String> {
    use sturdy::audio::{Audio, OutputLayout, PlayOptions, Sound};
    let audio = match device {
        Some(name) => Audio::with_device(OutputLayout::Stereo, name),
        None => Audio::new(OutputLayout::Stereo),
    }
    .map_err(|e| e.to_string())?;
    let rate = 48_000u32;
    // A rise and a fall over 0.6 seconds, so it does not click.
    let tone: Vec<f32> = (0..rate * 6 / 10)
        .map(|i| {
            let t = f64::from(i) / f64::from(rate);
            let envelope = (1.0 - (t / 0.3 - 1.0).abs()).clamp(0.0, 1.0);
            ((t * 660.0 * std::f64::consts::TAU).sin() * envelope * 0.25) as f32
        })
        .collect();
    let sound = Sound::from_pcm(1, rate, &tone).map_err(|e| e.to_string())?;
    audio.play_sound(&sound, &PlayOptions::default()).ok_or_else(|| "the sound engine could not start a voice".to_owned())?;
    Ok(Chime { _audio: audio, _sound: sound })
}

/// A tone that is playing. Dropping it ends it.
pub struct Chime {
    _audio: sturdy::audio::Audio,
    _sound: sturdy::audio::Sound,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_never_panics_without_a_sound_system() {
        // On a machine with no sound (a build server) this is an empty list, not a panic.
        let _ = devices(&[]);
    }

    #[test]
    fn old_ids_are_told_from_names() {
        assert!(is_legacy_id("pulseaudio:alsa_output.usb-Razer_Nommo.analog-stereo"));
        assert!(!is_legacy_id("Nommo Chroma Analog Stereo"));
    }
}

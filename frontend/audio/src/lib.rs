//! Sound devices, found and opened so that nothing about them can stop the app. A computer with no sound system, one whose sound server is not running,
//! a device that is unplugged while it plays, a driver that panics: each of these is an `Err` or an empty list here, and the app carries on in silence.
//!
//! Two things make that so. The sound system is asked for by name, in order (`PulseAudio` first: it is spoken over a socket by a library written in Rust, so it
//! needs nothing installed, and PipeWire answers it too; then ALSA), and `cpal::default_host()` is never called, because it panics when ALSA is not
//! there. And every call into `cpal` is made inside `catch_unwind`.
//!
//! Devices are named by a stable id (`pulseaudio:alsa_output.usb-...`), kept in the settings. An id that no longer exists (the headphones are unplugged)
//! falls back to the system default, and then to nothing.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};
use std::str::FromStr;

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{DeviceId, FromSample, HostId, SampleFormat, SizedSample, Stream, StreamConfig};

mod resample;
pub use resample::{Linear, LinearFrames};

/// One sound device, as it is listed to choose from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    /// The stable id kept in the settings.
    pub id: String,
    /// What it is called to the person.
    pub name: String,
    /// Whether it is what the system uses when nothing is chosen.
    pub is_default: bool,
    /// The most channels it offers (2 for headphones, 6 or 8 for a surround receiver, a microphone's inputs); 0 when it would not say.
    pub max_channels: u16,
}

/// The devices this computer has now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Devices {
    pub outputs: Vec<DeviceInfo>,
    pub inputs: Vec<DeviceInfo>,
    /// The sound system in use (`PulseAudio`, `ALSA`, ...); empty when there is none.
    pub system: String,
}

/// Runs `f`; a panic inside it (a driver misbehaving) is logged and becomes `None`.
fn guarded<T>(what: &str, f: impl FnOnce() -> Option<T>) -> Option<T> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(v) => v,
        Err(_) => {
            tracing::warn!(what, "the sound system panicked; carrying on without it");
            None
        }
    }
}

/// The sound systems this computer has, best first.
fn systems() -> Vec<HostId> {
    let mut ids = guarded("listing sound systems", || Some(cpal::available_hosts())).unwrap_or_default();
    ids.sort_by_key(|id| match id.name() {
        "PulseAudio" => 0,
        "PipeWire" => 1,
        "ALSA" => 2,
        _ => 3,
    });
    ids
}

fn host(id: HostId) -> Option<cpal::Host> {
    guarded("opening a sound system", || cpal::host_from_id(id).ok())
}

/// `wanted` are the devices whose channel counts are read besides the default one: asking a device what it offers means opening it, and on Linux that wakes the
/// whole chain of plugins behind its name (a sound server, JACK, OSS), each of which complains in the console when it is not there. So only the devices that
/// will be used are asked, never all of them.
fn info_of(device: &cpal::Device, default: Option<&str>, output: bool, wanted: &[String]) -> Option<DeviceInfo> {
    let id = device.id().ok()?.to_string();
    let name = device.description().map(|d| d.name().to_owned()).ok().filter(|n| !n.is_empty()).unwrap_or_else(|| id.clone());
    let asked = default == Some(id.as_str()) || wanted.iter().any(|w| *w == id);
    let max_channels = if !asked {
        None
    } else if output { device.supported_output_configs().ok().and_then(|c| c.map(|r| r.channels()).max())
    } else {
        device.supported_input_configs().ok().and_then(|c| c.map(|r| r.channels()).max())
    }
    .unwrap_or(0);
    Some(DeviceInfo { is_default: default == Some(id.as_str()), id, name, max_channels })
}

/// Every device of the best sound system that works. Never fails: nothing found is an empty list. `wanted` are the ids of devices in use (the chosen outputs and
/// microphone): their channel counts are read too, and the default's; the others' are left at 0.
pub fn devices(wanted: &[String]) -> Devices {
    for id in systems() {
        let Some(found) = guarded("listing devices", || {
            let host = host(id)?;
            let default_out = host.default_output_device().and_then(|d| d.id().ok()).map(|i| i.to_string());
            let default_in = host.default_input_device().and_then(|d| d.id().ok()).map(|i| i.to_string());
            let outputs: Vec<DeviceInfo> = host.output_devices().ok()?.filter_map(|d| info_of(&d, default_out.as_deref(), true, wanted)).collect();
            let inputs: Vec<DeviceInfo> = host.input_devices().ok().map(|it| it.filter_map(|d| info_of(&d, default_in.as_deref(), false, wanted)).collect()).unwrap_or_default();
            Some(Devices { outputs, inputs, system: id.name().to_owned() })
        }) else {
            continue;
        };
        if !found.outputs.is_empty() || !found.inputs.is_empty() {
            return found;
        }
    }
    Devices::default()
}

/// The device with this id, else the system's default, else none.
fn find(output: bool, wanted: Option<&str>) -> Option<cpal::Device> {
    guarded("finding a device", || {
        if let Some(parsed) = wanted.and_then(|w| DeviceId::from_str(w).ok())
            && let Some(device) = host(parsed.host()).and_then(|h| h.device_by_id(&parsed))
        {
            return Some(device);
        }
        for id in systems() {
            let Some(host) = host(id) else { continue };
            let device = if output { host.default_output_device() } else { host.default_input_device() };
            if device.is_some() {
                return device;
            }
        }
        None
    })
}

/// What a stream is asked to deliver or take: `rate` frames a second, `channels` samples to a frame, interleaved, as 32-bit floats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Format {
    pub rate: u32,
    pub channels: u16,
}

/// The device's configuration with exactly `channels` channels, at `rate` if it can and else at the nearest rate it can, if it has one.
fn with_channels(configs: impl Iterator<Item = cpal::SupportedStreamConfigRange>, channels: u16, rate: u32) -> Option<cpal::SupportedStreamConfig> {
    let range = configs.filter(|c| c.channels() == channels).min_by_key(|c| (u32::from(c.sample_format() != SampleFormat::F32), c.min_sample_rate().abs_diff(rate).min(c.max_sample_rate().abs_diff(rate))))?;
    let at = rate.clamp(range.min_sample_rate(), range.max_sample_rate());
    Some(range.with_sample_rate(at))
}

/// An open output. Dropping it closes it.
pub struct Output {
    _stream: Stream,
    pub format: Format,
    /// What the device is called.
    pub name: String,
}

/// The part of the program that fills (or takes) sound, shared so that a stream can be tried again with other settings.
type Fill = Arc<Mutex<Box<dyn FnMut(&mut [f32]) + Send>>>;
type Take = Arc<Mutex<Box<dyn FnMut(&[f32]) + Send>>>;

/// How big a buffer to ask the device for when the sound is a live conversation: 5 ms, in frames, kept inside what the device allows. Anything bigger is
/// delay that nobody asked for (the usual default is 20 to 100 ms, and it counts twice, once for the microphone and once for the speakers).
fn quick_buffer(offered: &cpal::SupportedBufferSize, rate: u32) -> u32 {
    // 10 ms: small enough for a call, with room for the sound system's own jitter (5 ms crackles on some). `CRYPTIOM_AUDIO_BUFFER_MS` sets it (1 to 100).
    let ms = std::env::var("CRYPTIOM_AUDIO_BUFFER_MS").ok().and_then(|v| v.trim().parse::<u32>().ok()).unwrap_or(10).clamp(1, 100);
    let wanted = (rate / 1000 * ms).max(1);
    match offered {
        cpal::SupportedBufferSize::Range { min, max } => wanted.clamp(*min, *max),
        cpal::SupportedBufferSize::Unknown => wanted,
    }
}

fn build_output<T: SizedSample + FromSample<f32> + Send + 'static>(device: &cpal::Device, config: StreamConfig, render: Fill) -> Result<Stream, String> {
    let mut scratch: Vec<f32> = Vec::new();
    device
        .build_output_stream(
            config,
            move |data: &mut [T], _| {
                scratch.resize(data.len(), 0.0);
                {
                    let mut fill = render.lock().unwrap_or_else(PoisonError::into_inner);
                    fill(&mut scratch);
                }
                for (out, sample) in data.iter_mut().zip(&scratch) {
                    *out = T::from_sample(*sample);
                }
            },
            |e| tracing::warn!(error = %e, "sound output error"),
            None,
        )
        .map_err(|e| format!("cannot open the speakers: {e}"))
}

fn build_output_as(device: &cpal::Device, sample_format: SampleFormat, config: StreamConfig, render: Fill) -> Result<Stream, String> {
    match sample_format {
        SampleFormat::F32 => build_output::<f32>(device, config, render),
        SampleFormat::I16 => build_output::<i16>(device, config, render),
        SampleFormat::U16 => build_output::<u16>(device, config, render),
        SampleFormat::I32 => build_output::<i32>(device, config, render),
        SampleFormat::U8 => build_output::<u8>(device, config, render),
        other => Err(format!("the speakers use a sample format this app does not know ({other:?})")),
    }
}

impl Output {
    /// Opens `device` (the system default when `None` or when it is gone) at its own rate and starts it. `make` gets the format and returns what fills the
    /// buffers: it is given `rate * channels` samples a second to fill completely, interleaved.
    pub fn open(device: Option<&str>, make: impl FnOnce(Format) -> Box<dyn FnMut(&mut [f32]) + Send>) -> Result<Self, String> {
        Self::open_with(device, None, make)
    }

    /// Like [`Output::open`], asking for `channels` channels (6 for 5.1, 8 for 7.1) when the device offers that many; otherwise the device's own layout is used,
    /// and `make` is told what it got.
    pub fn open_with(device: Option<&str>, channels: Option<u16>, make: impl FnOnce(Format) -> Box<dyn FnMut(&mut [f32]) + Send>) -> Result<Self, String> {
        let opened = guarded("opening the speakers", || Some(Self::open_inner(device, channels, false, make)));
        opened.unwrap_or_else(|| Err("the sound system failed while opening the speakers".to_owned()))
    }

    /// Like [`Output::open_with`] for a live conversation: the smallest buffer the device will take (about 5 ms), so the sound is not held back, with the
    /// device's own buffer if it will not take that.
    pub fn open_live(device: Option<&str>, channels: Option<u16>, make: impl FnOnce(Format) -> Box<dyn FnMut(&mut [f32]) + Send>) -> Result<Self, String> {
        let opened = guarded("opening the speakers", || Some(Self::open_inner(device, channels, true, make)));
        opened.unwrap_or_else(|| Err("the sound system failed while opening the speakers".to_owned()))
    }

    fn open_inner(device: Option<&str>, channels: Option<u16>, live: bool, make: impl FnOnce(Format) -> Box<dyn FnMut(&mut [f32]) + Send>) -> Result<Self, String> {
        let device = find(true, device).ok_or("no speakers or headphones were found")?;
        let default = device.default_output_config().map_err(|e| format!("cannot read the speakers' settings: {e}"))?;
        let supported = channels.and_then(|n| with_channels(device.supported_output_configs().ok()?, n, default.sample_rate())).unwrap_or(default);
        let format = Format { rate: supported.sample_rate(), channels: supported.channels() };
        let (sample_format, config) = (supported.sample_format(), supported.config());
        let render: Fill = Arc::new(Mutex::new(make(format)));
        let stream = if live {
            let mut quick = config;
            quick.buffer_size = cpal::BufferSize::Fixed(quick_buffer(supported.buffer_size(), format.rate));
            build_output_as(&device, sample_format, quick, render.clone()).or_else(|_| build_output_as(&device, sample_format, config, render))?
        } else {
            build_output_as(&device, sample_format, config, render)?
        };
        stream.play().map_err(|e| format!("cannot start the speakers: {e}"))?;
        let name = device.description().map(|d| d.name().to_owned()).unwrap_or_default();
        Ok(Self { _stream: stream, format, name })
    }

    /// A short rising tone, to hear where a device goes. Keep the `Output` for about a second.
    pub fn chime(device: Option<&str>) -> Result<Self, String> {
        Self::open(device, |format| {
            let (rate, channels) = (f64::from(format.rate.max(1)), usize::from(format.channels.max(1)));
            let mut at = 0u64;
            Box::new(move |out: &mut [f32]| {
                for frame in out.chunks_mut(channels) {
                    let t = at as f64 / rate;
                    // A rise and a fall over 0.6 seconds, so it does not click.
                    let envelope = (1.0 - (t / 0.6 - 1.0).abs()).clamp(0.0, 1.0);
                    let tone = (t * 660.0 * std::f64::consts::TAU).sin() * envelope * 0.25;
                    frame.fill(tone as f32);
                    at += 1;
                }
            })
        })
    }
}

/// An open microphone. Dropping it closes it.
pub struct Input {
    _stream: Stream,
    pub format: Format,
    pub name: String,
}

fn build_input<T: SizedSample + Send + 'static>(device: &cpal::Device, config: StreamConfig, take: Take) -> Result<Stream, String>
where
    f32: FromSample<T>,
{
    let mut scratch: Vec<f32> = Vec::new();
    device
        .build_input_stream(
            config,
            move |data: &[T], _| {
                scratch.clear();
                scratch.extend(data.iter().map(|s| <f32 as FromSample<T>>::from_sample_(*s)));
                let mut take = take.lock().unwrap_or_else(PoisonError::into_inner);
                take(&scratch);
            },
            |e| tracing::warn!(error = %e, "microphone error"),
            None,
        )
        .map_err(|e| format!("cannot open the microphone: {e}"))
}

fn build_input_as(device: &cpal::Device, sample_format: SampleFormat, config: StreamConfig, take: Take) -> Result<Stream, String> {
    match sample_format {
        SampleFormat::F32 => build_input::<f32>(device, config, take),
        SampleFormat::I16 => build_input::<i16>(device, config, take),
        SampleFormat::U16 => build_input::<u16>(device, config, take),
        SampleFormat::I32 => build_input::<i32>(device, config, take),
        SampleFormat::U8 => build_input::<u8>(device, config, take),
        other => Err(format!("the microphone uses a sample format this app does not know ({other:?})")),
    }
}

impl Input {
    /// Opens `device` (the default when `None` or gone) at its own rate. `make` gets the format and returns what takes the samples (interleaved).
    pub fn open(device: Option<&str>, make: impl FnOnce(Format) -> Box<dyn FnMut(&[f32]) + Send>) -> Result<Self, String> {
        Self::open_with(device, 0, make)
    }

    /// Like [`Input::open`], with at least `at_least` channels where the device offers them (so a microphone with two inputs is heard on both even when its
    /// default is one); `make` is told how many it got.
    pub fn open_with(device: Option<&str>, at_least: u16, make: impl FnOnce(Format) -> Box<dyn FnMut(&[f32]) + Send>) -> Result<Self, String> {
        let opened = guarded("opening the microphone", || Some(Self::open_inner(device, at_least, false, make)));
        opened.unwrap_or_else(|| Err("the sound system failed while opening the microphone".to_owned()))
    }

    /// Like [`Input::open_with`] for a live conversation: the smallest buffer the device will take (about 5 ms), with its own if it will not take that.
    pub fn open_live(device: Option<&str>, at_least: u16, make: impl FnOnce(Format) -> Box<dyn FnMut(&[f32]) + Send>) -> Result<Self, String> {
        let opened = guarded("opening the microphone", || Some(Self::open_inner(device, at_least, true, make)));
        opened.unwrap_or_else(|| Err("the sound system failed while opening the microphone".to_owned()))
    }

    fn open_inner(device: Option<&str>, at_least: u16, live: bool, make: impl FnOnce(Format) -> Box<dyn FnMut(&[f32]) + Send>) -> Result<Self, String> {
        let device = find(false, device).ok_or("no microphone was found")?;
        let default = device.default_input_config().map_err(|e| format!("cannot read the microphone's settings: {e}"))?;
        let supported = if default.channels() >= at_least { default } else { device.supported_input_configs().ok().and_then(|c| with_channels(c, at_least, default.sample_rate())).unwrap_or(default) };
        let format = Format { rate: supported.sample_rate(), channels: supported.channels() };
        let (sample_format, config) = (supported.sample_format(), supported.config());
        let take: Take = Arc::new(Mutex::new(make(format)));
        let stream = if live {
            let mut quick = config;
            quick.buffer_size = cpal::BufferSize::Fixed(quick_buffer(supported.buffer_size(), format.rate));
            build_input_as(&device, sample_format, quick, take.clone()).or_else(|_| build_input_as(&device, sample_format, config, take))?
        } else {
            build_input_as(&device, sample_format, config, take)?
        };
        stream.play().map_err(|e| format!("cannot start the microphone (is access allowed?): {e}"))?;
        let name = device.description().map(|d| d.name().to_owned()).unwrap_or_default();
        Ok(Self { _stream: stream, format, name })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_and_opening_never_panic_without_a_sound_system() {
        // On a machine with no sound (a build server) these are errors or empty lists, not panics.
        let _ = devices(&[]);
        let _ = Output::open(Some("nonsense"), |_| Box::new(|out: &mut [f32]| out.fill(0.0)));
        let _ = Input::open(Some("nonsense:also"), |_| Box::new(|_: &[f32]| {}));
    }
}

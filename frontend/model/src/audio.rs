//! Where sound goes, and how loud each person in a call is. Kept on this computer (in the settings file) and sent to the call while it runs.
//!
//! Sound leaves the app on three outputs, each of which can be a different device: the interface (clicks and chimes), voice (the people in a call) and media
//! (videos and music). On top of that every person in a call can have a volume of their own and, if wanted, an output of their own, so that one person
//! can be sent to a different place than the rest (a virtual audio cable, say) and be turned down or muted without touching anyone else.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// One of the app's sound outputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Bus {
    Interface,
    Voice,
    Media,
}

impl Bus {
    pub const ALL: [Bus; 3] = [Bus::Interface, Bus::Voice, Bus::Media];

    pub const fn label(self) -> &'static str {
        match self {
            Bus::Interface => "Interface sounds",
            Bus::Voice => "Voice chat",
            Bus::Media => "Videos and music",
        }
    }

    pub const fn hint(self) -> &'static str {
        match self {
            Bus::Interface => "Where the app's own clicks and chimes play.",
            Bus::Voice => "Where the people in a call are heard. Each person can be sent somewhere else from their right-click menu in the call.",
            Bus::Media => "Where videos and music play. The player's own output button changes this too.",
        }
    }
}

/// How many speakers an output has and where they are. The channel order of the stream is the usual one (front left and right, then centre and low-frequency
/// for 5.1 and 7.1, then the rear and side pair).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Speakers {
    /// What the device says it has.
    #[default]
    Auto,
    Mono,
    Stereo,
    /// Two channels worn on the ears: voices placed around you are rendered for headphones (time and level differences between the ears).
    Headphones,
    /// Front and rear pairs.
    Quad,
    /// Front pair, centre, bass, rear pair.
    Surround51,
    /// Front pair, centre, bass, rear pair, side pair.
    Surround71,
}

impl Speakers {
    pub const ALL: [Speakers; 7] = [Speakers::Auto, Speakers::Mono, Speakers::Stereo, Speakers::Headphones, Speakers::Quad, Speakers::Surround51, Speakers::Surround71];

    pub const fn label(self) -> &'static str {
        match self {
            Speakers::Auto => "Automatic",
            Speakers::Mono => "Mono",
            Speakers::Stereo => "Stereo speakers",
            Speakers::Headphones => "Headphones (3D)",
            Speakers::Quad => "Quadraphonic (4.0)",
            Speakers::Surround51 => "Surround 5.1",
            Speakers::Surround71 => "Surround 7.1",
        }
    }

    pub const fn hint(self) -> &'static str {
        match self {
            Speakers::Auto => "Uses as many channels as the device reports.",
            Speakers::Mono => "One speaker.",
            Speakers::Stereo => "Left and right.",
            Speakers::Headphones => "Two channels, with people placed around you rendered for the ears so you can hear where they are.",
            Speakers::Quad => "Front left and right, rear left and right.",
            Speakers::Surround51 => "Front left and right, centre, bass, rear left and right.",
            Speakers::Surround71 => "Front left and right, centre, bass, rear left and right, side left and right.",
        }
    }

    /// How many channels to ask the device for; `None` for automatic.
    pub const fn channels(self) -> Option<u16> {
        match self {
            Speakers::Auto => None,
            Speakers::Mono => Some(1),
            Speakers::Stereo | Speakers::Headphones => Some(2),
            Speakers::Quad => Some(4),
            Speakers::Surround51 => Some(6),
            Speakers::Surround71 => Some(8),
        }
    }

    /// The layout a device with this many channels has (the usual one for the count; a count with no usual layout is treated as stereo).
    pub const fn from_channels(channels: u16) -> Speakers {
        match channels {
            1 => Speakers::Mono,
            4 => Speakers::Quad,
            6 => Speakers::Surround51,
            8 => Speakers::Surround71,
            _ => Speakers::Stereo,
        }
    }

    /// The same, with `Auto` turned into what a device of `device_channels` channels is.
    pub const fn resolved(self, device_channels: u16) -> Speakers {
        match self {
            Speakers::Auto => Speakers::from_channels(device_channels),
            other => other,
        }
    }

    /// The channels of the layout (a stream carries at least this many; headphones are two).
    pub const fn channel_count(self) -> u16 {
        match self {
            Speakers::Auto | Speakers::Stereo | Speakers::Headphones => 2,
            Speakers::Mono => 1,
            Speakers::Quad => 4,
            Speakers::Surround51 => 6,
            Speakers::Surround71 => 8,
        }
    }
}

/// Which of a microphone's channels are heard, and how.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MicChannels {
    /// Follows the voice format: both sides of a two-channel microphone for a format made for music (lossless, Opus for music), all channels mixed into one for the
    /// rest. A microphone with one channel is one channel either way.
    #[default]
    Auto,
    /// All of them mixed into one.
    Mix,
    /// The first two as left and right (what a stereo or dual-channel microphone makes).
    Stereo,
    /// Just one, counting from 0 (a dual-channel microphone with only one input plugged in, or one input of an audio interface).
    Only(u8),
}

impl MicChannels {
    pub fn label(self) -> String {
        match self {
            MicChannels::Auto => "Automatic (stereo for music formats, mixed for voice)".to_owned(),
            MicChannels::Mix => "All channels mixed into one".to_owned(),
            MicChannels::Stereo => "Stereo (channels 1 and 2)".to_owned(),
            MicChannels::Only(n) => format!("Channel {} only", u16::from(n) + 1),
        }
    }
}

/// How a voice is encoded for the call. Every one of these is Opus (RFC 6716), which is what lets everyone decode what anyone sends without being told: the
/// packet describes itself, so the choice is the sender's alone and can change in the middle of a call. They differ in what the encoder is tuned for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VoiceFormat {
    /// Opus tuned for speech, with forward error correction for lost packets: the one for talking.
    #[default]
    OpusVoice,
    /// Opus tuned for music and everything that is not a voice, full band, with no speech tricks: the one for sharing an instrument or a song.
    OpusMusic,
    /// Opus with the least delay it can have (about 8 ms against 26), at some cost in quality for the same bitrate: the one for playing together in time.
    OpusLowDelay,
    /// FLAC: nothing is thrown away, every sample arrives exactly as the microphone made it (16 bits, 48 kHz). For musicians who need to hear each other as they
    /// are. It has no bitrate to choose (it is what the sound needs, about 0.3 to 1.5 megabits a second for each person sending, five to fifteen times a voice call), is
    /// sent in 5 ms pieces for the least delay of all, and is used in a channel only when whoever manages it has allowed it.
    FlacMusicians,
}

/// What a bitrate buys in one format, in kilobits per second for the whole stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FormatSpec {
    /// The lowest the encoder is allowed to go.
    pub min: u32,
    /// The top of each band: up to `low.1` is low, up to `medium.1` is medium, more is good.
    pub low: (u32, u32),
    pub medium: (u32, u32),
    pub good: (u32, u32),
    /// The most that fits in one datagram of the call's media path with room to spare.
    pub max: u32,
    pub default: u32,
    /// What each band sounds like, in words.
    pub words: [&'static str; 3],
}

/// How good a bitrate is for a format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    /// Under the usable range of the format.
    TooLow,
    Low,
    Medium,
    Good,
}

impl Tier {
    pub const fn label(self) -> &'static str {
        match self {
            Tier::TooLow => "Too low to use well",
            Tier::Low => "Low quality",
            Tier::Medium => "Medium quality",
            Tier::Good => "Good quality",
        }
    }
}

pub use cryptiom_constants::frontend::model::audio::MAX_KBPS;
pub use cryptiom_constants::frontend::model::audio::MIN_KBPS;

impl VoiceFormat {
    pub const ALL: [VoiceFormat; 4] = [VoiceFormat::OpusVoice, VoiceFormat::OpusMusic, VoiceFormat::OpusLowDelay, VoiceFormat::FlacMusicians];

    /// How many samples a channel one packet of this format carries, at 48 kHz: 960 is 20 ms, the size Opus is most efficient at; 240 is 5 ms, which costs more
    /// packets and bandwidth and takes 15 ms less off the delay. The microphone is read in pieces of this size, so it is also how long a word waits to be sent.
    pub const fn frame_samples(self) -> usize {
        match self {
            VoiceFormat::OpusVoice | VoiceFormat::OpusMusic => 960,
            VoiceFormat::OpusLowDelay | VoiceFormat::FlacMusicians => 240,
        }
    }

    /// The delay this format adds before the sound can leave this computer, in milliseconds: the piece it waits for plus what the encoder looks ahead (Opus 6.5 ms
    /// in its speech and music modes, 2.5 ms in its restricted low-delay mode; lossless looks ahead at nothing). The rest of the way adds the sound system's
    /// buffers, the network, and the buffer that smooths the arrival of packets at the other end.
    pub fn encoder_delay_ms(self) -> f32 {
        self.frame_samples() as f32 / 48.0
            + match self {
                VoiceFormat::OpusVoice | VoiceFormat::OpusMusic => 6.5,
                VoiceFormat::OpusLowDelay => 2.5,
                VoiceFormat::FlacMusicians => 0.0,
            }
    }

    /// Whether the format is for music, so a two-channel microphone is sent as two channels unless the person chose otherwise (see [`MicChannels::Auto`]).
    pub const fn keeps_stereo(self) -> bool {
        matches!(self, VoiceFormat::FlacMusicians | VoiceFormat::OpusMusic)
    }

    /// Whether nothing is thrown away: there is no bitrate to choose, and a channel has to allow it.
    pub const fn is_lossless(self) -> bool {
        matches!(self, VoiceFormat::FlacMusicians)
    }

    pub const fn label(self) -> &'static str {
        match self {
            VoiceFormat::OpusVoice => "Opus, for voice (recommended)",
            VoiceFormat::OpusMusic => "Opus, for music",
            VoiceFormat::OpusLowDelay => "Opus, lowest delay",
            VoiceFormat::FlacMusicians => "FLAC for Musicians (lossless)",
        }
    }

    pub const fn hint(self) -> &'static str {
        match self {
            VoiceFormat::OpusVoice => "Tuned for speech, and covers a lost packet from the next one. About 26 ms of delay in the encoder, in packets of 20 ms (the most efficient size).",
            VoiceFormat::OpusMusic => "Tuned for music and any sound that is not a voice, full band. About 26 ms of delay in the encoder. Use it to share an instrument or a song; it needs more bitrate than speech does.",
            VoiceFormat::OpusLowDelay => "The least delay Opus can have: about 8 ms in the encoder, in packets of 5 ms, which is four times the packets (and some more data) of the others. For games and for playing together in time. A bit worse than the others at the same bitrate, and a lost packet is not covered.",
            VoiceFormat::FlacMusicians => "Lossless: every sample arrives exactly as the microphone made it, with about 5 ms of delay in the encoder. It uses five to fifteen times the data of a voice call (about 0.3 to 1.5 megabits a second for each person sending, and the same for each person listening to them), so it needs a fast connection on both sides. A lost packet is a gap; nothing covers it. It is only used in a voice channel whose managers have allowed it; elsewhere you send Opus for music instead.",
        }
    }

    /// What a bitrate does in this format. (The bands follow the listening tests Opus was published with: speech is clear from about 32 kbit/s and indistinguishable
    /// from the original by about 64; music is audibly compressed below about 96 and close to transparent from about 128 for stereo.)
    pub const fn spec(self) -> FormatSpec {
        match self {
            VoiceFormat::OpusVoice => FormatSpec {
                min: 8,
                low: (8, 24),
                medium: (25, 48),
                good: (49, MAX_KBPS),
                max: MAX_KBPS,
                default: 96,
                words: [
                    "Understandable, like a phone call: dull and a little tinny. Saves data on a slow connection.",
                    "Clear speech. Full band at the top of the range. Fine for most calls.",
                    "Natural, as good as the microphone. 64 is already indistinguishable from the original for most voices; more only helps a stereo microphone or a very good one.",
                ],
            },
            VoiceFormat::OpusMusic => FormatSpec {
                min: 32,
                low: (32, 95),
                medium: (96, 159),
                good: (160, MAX_KBPS),
                max: MAX_KBPS,
                default: 192,
                words: [
                    "Audibly compressed: highs are smeared. Enough to follow a song.",
                    "Pleasant for casual listening; cymbals and strings lose some air.",
                    "Close to transparent. 128 to 160 is where most people stop hearing a difference; 192 and above is for stereo and a critical ear.",
                ],
            },
            VoiceFormat::OpusLowDelay => FormatSpec {
                min: 24,
                low: (24, 47),
                medium: (48, 95),
                good: (96, MAX_KBPS),
                max: MAX_KBPS,
                default: 128,
                words: [
                    "Coarse: the delay is bought with quality, and it shows at this rate.",
                    "Fine for talking and for rhythm; fine detail is lost.",
                    "Clean for the delay. The delay is the same at any bitrate; more bitrate only improves the sound.",
                ],
            },
            // Lossless has no bitrate to choose: the numbers are not used.
            VoiceFormat::FlacMusicians => FormatSpec { min: 0, low: (0, 0), medium: (0, 0), good: (0, 0), max: 0, default: 0, words: ["", "", ""] },
        }
    }

    /// How good `kbps` is in this format.
    pub fn tier(self, kbps: u32) -> Tier {
        if self.is_lossless() {
            return Tier::Good;
        }
        let spec = self.spec();
        if kbps < spec.min {
            Tier::TooLow
        } else if kbps <= spec.low.1 {
            Tier::Low
        } else if kbps <= spec.medium.1 {
            Tier::Medium
        } else {
            Tier::Good
        }
    }

    /// A bitrate to offer for a tier: the middle of low, the middle of medium, and the default (which is in good).
    pub fn preset(self, tier: Tier) -> u32 {
        if self.is_lossless() {
            return 0;
        }
        let spec = self.spec();
        match tier {
            Tier::TooLow | Tier::Low => (spec.low.0 + spec.low.1) / 2,
            Tier::Medium => (spec.medium.0 + spec.medium.1) / 2,
            Tier::Good => spec.default,
        }
    }
}

/// How much data a bitrate is, in megabytes an hour of someone talking (the media path adds about 7% in encryption and framing).
pub fn megabytes_per_hour(kbps: u32) -> f32 {
    kbps as f32 * 1000.0 / 8.0 * 3600.0 * 1.07 / 1_000_000.0
}

pub use cryptiom_constants::frontend::model::audio::MAX_PERCENT;

/// What this computer does for one person in a call.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Person {
    /// Their volume in hundredths of a percent, so it can be typed with decimals and still compare equal (10000 is 100%). Zero means the default, 100%,
    /// unless `silenced`.
    centi: u32,
    /// Heard at no volume at all: a mute that remembers the volume it was.
    pub silenced: bool,
    /// The device this person is sent to; `None` is the voice output.
    pub output: Option<String>,
    /// Where they are heard from when voices are placed around you, in degrees (0 ahead, 90 to the right, 180 behind, -90 to the left); `None` is placed
    /// automatically, in a slice of the half circle in front of the listener, with everyone else.
    pub azimuth: Option<i16>,
}

impl Person {
    /// The volume in percent: 100 unless it was changed.
    pub fn percent(&self) -> f32 {
        if self.centi == 0 { 100.0 } else { self.centi as f32 / 100.0 }
    }

    /// Sets the volume. Anything not above zero or not a number is ignored (zero is a mute: use `silenced`).
    pub fn set_percent(&mut self, percent: f32) {
        if percent.is_finite() && percent > 0.0 {
            self.centi = (percent.min(MAX_PERCENT) * 100.0).round().max(1.0) as u32;
        }
    }

    /// What the sound is multiplied by: 1.0 is the original.
    pub fn gain(&self) -> f32 {
        if self.silenced { 0.0 } else { self.percent() / 100.0 }
    }

    /// Whether anything differs from the defaults (a person who has nothing set is not kept in the settings).
    pub fn is_default(&self) -> bool {
        *self == Person::default()
    }
}

/// Every output and microphone choice, and the settings of people in calls. `None` is the system's default device.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Audio {
    pub interface: Option<String>,
    pub voice: Option<String>,
    pub media: Option<String>,
    pub microphone: Option<String>,
    /// A second input mixed into what you send, for a soundboard or a music program that plays to a virtual cable: when it is on, `soundboard_device` is read
    /// (`None` is the system's default) and heard by the call along with the microphone. Muting mutes both.
    pub soundboard: bool,
    pub soundboard_device: Option<String>,
    /// Which of the microphone's channels are used.
    pub microphone_channels: MicChannels,
    /// The noise gate: your microphone is sent only while its level is above `gate_db` (decibels below full scale), and a moment after. `gate_off` turns it off,
    /// and everything is sent. A `gate_db` of 0 is not chosen yet and means the default, -42 dB.
    pub gate_off: bool,
    pub gate_db: i16,
    /// How long the gate stays open after the sound falls below the level, in milliseconds (`None` is the default, 300 ms).
    pub gate_hold_ms: Option<u32>,
    /// Whether when you are speaking is left visible to the servers that carry your voice. By default it is not: the voice is encoded at a constant rate and, while the
    /// gate is shut, what is sent is encoded silence, so every packet looks like every other. That costs the bandwidth of a call that never goes quiet.
    pub reveal_speaking: bool,
    /// Voice isolation of the main microphone (see `isolation`).
    pub isolation: crate::isolation::Isolation,
    /// How many speakers the voice and media outputs have (the interface output is only ever tested).
    pub voice_speakers: Speakers,
    pub media_speakers: Speakers,
    /// People in a call are heard from different places around you, not all from the middle.
    pub spatial_voice: bool,
    /// How this computer's voice is encoded, and at what bitrate in kilobits per second for the whole stream (0 is the format's own default).
    pub voice_format: VoiceFormat,
    pub voice_kbps: u32,
    /// By account (the hex id).
    pub people: BTreeMap<String, Person>,
}

/// Where the noise gate starts out, in decibels below full scale (about a quiet voice at a close microphone).
pub const DEFAULT_GATE_DB: i16 = -42;
/// How long the gate stays open after the sound falls below the level, unless chosen otherwise, in milliseconds; and the longest it can be asked to.
pub const DEFAULT_GATE_HOLD_MS: u32 = 300;
pub const MAX_GATE_HOLD_MS: u32 = 10_000;
/// The quietest and loudest levels the gate can be set to.
pub const GATE_RANGE_DB: (i16, i16) = (-90, -1);

/// A level (root-mean-square, 0 to 1) in decibels below full scale; silence is -100.
pub fn level_db(rms: f32) -> f32 {
    if rms <= 1e-5 { -100.0 } else { 20.0 * rms.log10() }
}

impl Audio {
    /// The level the noise gate opens at, in decibels, or `None` with the gate off.
    pub fn gate(&self) -> Option<i16> {
        (!self.gate_off).then(|| if self.gate_db == 0 { DEFAULT_GATE_DB } else { self.gate_db.clamp(GATE_RANGE_DB.0, GATE_RANGE_DB.1) })
    }

    /// How long the gate stays open once the sound has dropped below its level.
    pub fn gate_hold(&self) -> std::time::Duration {
        std::time::Duration::from_millis(u64::from(self.gate_hold_ms.unwrap_or(DEFAULT_GATE_HOLD_MS).min(MAX_GATE_HOLD_MS)))
    }

    /// The bitrate to encode at, in kilobits per second: what was chosen, kept inside what the format allows, or the format's default.
    /// How the microphone's channels are used for what is sent: the person's choice, with Automatic settled by the voice format (a lossless or music format sends a
    /// two-channel microphone as two, the voice formats mix it into one). Stereo asks the device for two channels and uses what it has if it has fewer.
    pub fn mic_mode(&self) -> MicChannels {
        match self.microphone_channels {
            MicChannels::Auto if self.voice_format.keeps_stereo() => MicChannels::Stereo,
            MicChannels::Auto => MicChannels::Mix,
            chosen => chosen,
        }
    }

    pub fn voice_bitrate(&self) -> u32 {
        // Lossless has none.
        if self.voice_format.is_lossless() {
            return 0;
        }
        let spec = self.voice_format.spec();
        if self.voice_kbps == 0 { spec.default } else { self.voice_kbps.clamp(spec.min.max(MIN_KBPS), spec.max) }
    }

    pub fn speakers(&self, bus: Bus) -> Speakers {
        match bus {
            Bus::Voice => self.voice_speakers,
            Bus::Media => self.media_speakers,
            Bus::Interface => Speakers::Stereo,
        }
    }

    pub fn output(&self, bus: Bus) -> Option<&str> {
        match bus {
            Bus::Interface => self.interface.as_deref(),
            Bus::Voice => self.voice.as_deref(),
            Bus::Media => self.media.as_deref(),
        }
    }

    pub fn set_output(&mut self, bus: Bus, device: Option<String>) {
        match bus {
            Bus::Interface => self.interface = device,
            Bus::Voice => self.voice = device,
            Bus::Media => self.media = device,
        }
    }

    /// What is set for this person (the defaults if nothing).
    pub fn person(&self, account: &str) -> Person {
        self.people.get(account).cloned().unwrap_or_default()
    }

    /// Keeps `person` for `account`, or forgets the account when it is back to the defaults.
    pub fn set_person(&mut self, account: &str, person: Person) {
        if person.is_default() {
            self.people.remove(account);
        } else {
            self.people.insert(account.to_owned(), person);
        }
    }
}

/// A volume typed as a number of percent: `150`, `150%`, `87.5 %`, `1,5` (a comma counts as a point). `None` unless it is a number above zero.
pub fn parse_percent(text: &str) -> Option<f32> {
    let cleaned: String = text.trim().trim_end_matches('%').trim().replace(',', ".");
    let value: f32 = cleaned.parse().ok()?;
    (value.is_finite() && value > 0.0).then_some(value.min(MAX_PERCENT))
}

/// A volume written the way it is typed: `100`, `87.5`.
pub fn percent_text(percent: f32) -> String {
    let rounded = (percent * 100.0).round() / 100.0;
    if (rounded - rounded.round()).abs() < f32::EPSILON { format!("{}", rounded.round() as i64) } else { format!("{rounded}") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_percents_are_read_loosely_and_must_be_above_zero() {
        assert_eq!(parse_percent("150"), Some(150.0));
        assert_eq!(parse_percent(" 87.5 % "), Some(87.5));
        assert_eq!(parse_percent("1,5"), Some(1.5));
        assert_eq!(parse_percent("450%"), Some(450.0), "past the slider's 200% is allowed");
        assert_eq!(parse_percent("0"), None);
        assert_eq!(parse_percent("-5"), None);
        assert_eq!(parse_percent("loud"), None);
        assert_eq!(parse_percent("inf"), None);
        assert_eq!(parse_percent("99999999"), Some(MAX_PERCENT));
    }

    #[test]
    fn a_person_is_at_a_hundred_percent_until_changed_and_a_mute_keeps_the_volume() {
        let mut p = Person::default();
        assert_eq!((p.percent(), p.gain()), (100.0, 1.0));
        p.set_percent(37.5);
        assert!((p.gain() - 0.375).abs() < 1e-6);
        p.silenced = true;
        assert_eq!(p.gain(), 0.0);
        assert_eq!(p.percent(), 37.5);
        p.silenced = false;
        p.set_percent(0.0);
        p.set_percent(f32::NAN);
        assert_eq!(p.percent(), 37.5, "zero and nonsense change nothing");
    }

    #[test]
    fn people_at_the_defaults_are_not_kept() {
        let mut a = Audio::default();
        let mut p = Person::default();
        p.set_percent(150.0);
        a.set_person("abc", p);
        assert_eq!(a.person("abc").percent(), 150.0);
        a.set_person("abc", Person::default());
        assert!(a.people.is_empty());
    }

    #[test]
    fn the_settings_survive_a_round_trip_and_old_files_without_them_load() {
        let mut a = Audio { voice: Some("pulseaudio:cable".into()), ..Audio::default() };
        let mut p = Person { output: Some("pulseaudio:other".into()), ..Person::default() };
        p.set_percent(12.5);
        a.set_person("abc", p);
        let json = serde_json::to_string(&a).unwrap_or_default();
        assert_eq!(serde_json::from_str::<Audio>(&json).ok(), Some(a));
        assert_eq!(serde_json::from_str::<Audio>("{}").ok(), Some(Audio::default()));
    }

    #[test]
    fn layouts_know_their_channels_and_old_settings_load_with_the_defaults() {
        assert_eq!(Speakers::Surround71.channels(), Some(8));
        assert_eq!(Speakers::Auto.channels(), None);
        assert_eq!(Speakers::Auto.resolved(6), Speakers::Surround51);
        assert_eq!(Speakers::Auto.resolved(3), Speakers::Stereo, "no usual layout for three: stereo");
        assert_eq!(Speakers::Headphones.resolved(2), Speakers::Headphones);
        let old: Audio = serde_json::from_str(r#"{"voice":"x"}"#).unwrap_or_default();
        assert_eq!((old.voice_speakers, old.microphone_channels, old.spatial_voice), (Speakers::Auto, MicChannels::Auto, false));
        assert_eq!(MicChannels::Only(1).label(), "Channel 2 only");
    }

    #[test]
    fn automatic_channels_follow_the_voice_format() {
        let mut a = Audio::default();
        assert_eq!(a.microphone_channels, MicChannels::Auto);
        a.voice_format = VoiceFormat::FlacMusicians;
        assert_eq!(a.mic_mode(), MicChannels::Stereo, "lossless sends both sides if there are two");
        a.voice_format = VoiceFormat::OpusMusic;
        assert_eq!(a.mic_mode(), MicChannels::Stereo);
        a.voice_format = VoiceFormat::OpusVoice;
        assert_eq!(a.mic_mode(), MicChannels::Mix, "voice is mixed into one");
        a.voice_format = VoiceFormat::FlacMusicians;
        a.microphone_channels = MicChannels::Mix;
        assert_eq!(a.mic_mode(), MicChannels::Mix, "a choice is a choice, whatever the format");
        a.microphone_channels = MicChannels::Stereo;
        a.voice_format = VoiceFormat::OpusVoice;
        assert_eq!(a.mic_mode(), MicChannels::Stereo);
    }

    #[test]
    fn bitrates_are_graded_per_format_and_kept_inside_what_the_format_allows() {
        let voice = VoiceFormat::OpusVoice;
        assert_eq!(voice.tier(6), Tier::TooLow);
        assert_eq!((voice.tier(8), voice.tier(24), voice.tier(25), voice.tier(48), voice.tier(49), voice.tier(384)), (Tier::Low, Tier::Low, Tier::Medium, Tier::Medium, Tier::Good, Tier::Good));
        assert_eq!(VoiceFormat::OpusMusic.tier(64), Tier::Low, "64 is plenty for a voice and little for music");
        assert_eq!(voice.tier(64), Tier::Good);
        for format in VoiceFormat::ALL.into_iter().filter(|f| !f.is_lossless()) {
            let spec = format.spec();
            assert!(spec.low.1 + 1 == spec.medium.0 && spec.medium.1 + 1 == spec.good.0, "the bands meet: {format:?}");
            assert!((spec.min..=spec.max).contains(&spec.default) && format.tier(spec.default) == Tier::Good, "the default is a good one: {format:?}");
            for tier in [Tier::Low, Tier::Medium, Tier::Good] {
                assert_eq!(format.tier(format.preset(tier)), tier, "{format:?} {tier:?}");
            }
        }
        let mut a = Audio::default();
        assert_eq!((a.voice_format, a.voice_bitrate()), (VoiceFormat::OpusVoice, 96), "Opus for voice at a high bitrate unless changed");
        a.voice_kbps = 100_000;
        assert_eq!(a.voice_bitrate(), MAX_KBPS);
        a.voice_kbps = 2;
        assert_eq!(a.voice_bitrate(), 8);
        a.voice_format = VoiceFormat::OpusMusic;
        assert_eq!(a.voice_bitrate(), 32, "music has a higher floor");
        assert!((megabytes_per_hour(64) - 30.8).abs() < 0.5);
        a.voice_format = VoiceFormat::FlacMusicians;
        assert_eq!((a.voice_bitrate(), VoiceFormat::FlacMusicians.tier(7)), (0, Tier::Good), "lossless has no bitrate to choose");
    }

    #[test]
    fn the_formats_know_how_long_they_hold_a_word_back() {
        let ms = |f: VoiceFormat| f.encoder_delay_ms();
        assert_eq!((ms(VoiceFormat::OpusVoice), ms(VoiceFormat::OpusLowDelay), ms(VoiceFormat::FlacMusicians)), (26.5, 7.5, 5.0));
        // A packet is 20 ms or 5 ms, nothing else: the microphone is read in these pieces.
        assert!(VoiceFormat::ALL.iter().all(|f| matches!(f.frame_samples(), 960 | 240)));
        assert!(VoiceFormat::OpusLowDelay.encoder_delay_ms() < VoiceFormat::OpusVoice.encoder_delay_ms());
    }

    #[test]
    fn percents_are_written_as_they_are_typed() {
        assert_eq!(percent_text(100.0), "100");
        assert_eq!(percent_text(87.5), "87.5");
    }
}

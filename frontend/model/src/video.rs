//! Webcams: which camera, how big and how fast, and how the picture is encoded. Kept on this computer (in the settings file) and given to a call while it runs.
//!
//! Two things are chosen separately. *How* a picture is encoded: by the graphics card or the processor (hardware is the default: it leaves the processor free and
//! keeps a call smooth). And *what* it is encoded as: a list of formats in the order they are liked. Everyone in a call can decode every format, so no one has to agree
//! on one; each sender uses the first in its list that it can encode the way it was asked to, and falls back to the processor, then to the next format, when it cannot.

use serde::{Deserialize, Serialize};

/// What a picture is encoded as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VideoFormat {
    /// H.264: the most widely done in hardware.
    H264,
    /// AV1: smaller for the same quality, harder on a processor.
    Av1,
    /// H.265 (HEVC): only graphics cards encode it here.
    Hevc,
    /// A series of JPEG pictures: large, but every computer can make it at once and it never needs earlier frames.
    Mjpeg,
}

impl VideoFormat {
    pub const ALL: [VideoFormat; 4] = [VideoFormat::H264, VideoFormat::Av1, VideoFormat::Hevc, VideoFormat::Mjpeg];

    pub const fn label(self) -> &'static str {
        match self {
            VideoFormat::H264 => "H.264",
            VideoFormat::Av1 => "AV1",
            VideoFormat::Hevc => "H.265 (HEVC)",
            VideoFormat::Mjpeg => "Motion JPEG",
        }
    }

    pub const fn hint(self) -> &'static str {
        match self {
            VideoFormat::H264 => "The most graphics cards can do. Good quality for the size.",
            VideoFormat::Av1 => "The smallest for the quality, so the best on a slow connection. Hard on a processor without a graphics card to help.",
            VideoFormat::Hevc => "Done by graphics cards only; there is no processor encoder for it.",
            VideoFormat::Mjpeg => "Always works, and shows at once after a lost packet, but uses several times the bandwidth.",
        }
    }

    /// What it is called on the wire.
    pub const fn id(self) -> u8 {
        match self {
            VideoFormat::H264 => 1,
            VideoFormat::Av1 => 2,
            VideoFormat::Hevc => 3,
            VideoFormat::Mjpeg => 4,
        }
    }

    pub const fn from_id(id: u8) -> Option<Self> {
        Some(match id {
            1 => VideoFormat::H264,
            2 => VideoFormat::Av1,
            3 => VideoFormat::Hevc,
            4 => VideoFormat::Mjpeg,
            _ => return None,
        })
    }
}

/// Who makes the picture into video.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EncoderPreference {
    /// The graphics card (or the video engine of the processor) where there is one that can; the processor where there is not.
    #[default]
    Hardware,
    /// The processor, even when a graphics card could.
    Software,
}

impl EncoderPreference {
    pub const fn label(self) -> &'static str {
        match self {
            EncoderPreference::Hardware => "Graphics card (hardware)",
            EncoderPreference::Software => "Processor (software)",
        }
    }
}

/// How the picture is encoded, in the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Engine {
    Hardware,
    Software,
}

/// How big the picture sent is (its height; the width follows the camera's shape).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Resolution {
    P360,
    #[default]
    P480,
    P720,
    P1080,
}

impl Resolution {
    pub const ALL: [Resolution; 4] = [Resolution::P360, Resolution::P480, Resolution::P720, Resolution::P1080];

    pub const fn height(self) -> u32 {
        match self {
            Resolution::P360 => 360,
            Resolution::P480 => 480,
            Resolution::P720 => 720,
            Resolution::P1080 => 1080,
        }
    }

    /// The listed size nearest in height (what a bitrate is chosen by).
    pub fn nearest(height: u32) -> Resolution {
        *Resolution::ALL.iter().min_by_key(|r| r.height().abs_diff(height)).unwrap_or(&Resolution::P480)
    }

    pub const fn label(self) -> &'static str {
        match self {
            Resolution::P360 => "360p",
            Resolution::P480 => "480p",
            Resolution::P720 => "720p",
            Resolution::P1080 => "1080p",
        }
    }

    /// What a good picture of this size takes at 30 frames a second, in kilobits a second.
    const fn kbps_at_30(self) -> u32 {
        match self {
            Resolution::P360 => 700,
            Resolution::P480 => 1_000,
            Resolution::P720 => 2_000,
            Resolution::P1080 => 4_000,
        }
    }
}

pub const MIN_FPS: u8 = 5;
pub const MAX_FPS: u8 = 60;
pub const DEFAULT_FPS: u8 = 30;
pub const MIN_KBPS: u32 = 100;
pub const MAX_KBPS: u32 = 12_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Video {
    /// The camera by its id (`None` is the first one found).
    pub camera: Option<String>,
    pub resolution: Resolution,
    /// An exact size (width, height), for a camera that takes any size in a range (a virtual one): it is used in place of `resolution`.
    pub size: Option<(u32, u32)>,
    /// Frames a second; 0 is the default.
    pub fps: u8,
    /// Kilobits a second; 0 is what suits the size and the frame rate.
    pub kbps: u32,
    pub encoder: EncoderPreference,
    /// The formats, the best liked first. A format missing from the list is not used.
    pub formats: Vec<VideoFormat>,
    /// Show your own picture the way a mirror does.
    pub mirror_preview: bool,
    /// Ask the camera not to slow down in dim light to let more in (many do). Off leaves the camera to do as it likes. Either way the rate shown is what the camera really
    /// gives, up to the one set.
    pub steady_fps: bool,
}

impl Default for Video {
    fn default() -> Self {
        Self { camera: None, resolution: Resolution::default(), size: None, fps: 0, kbps: 0, encoder: EncoderPreference::default(), formats: VideoFormat::ALL.to_vec(), mirror_preview: true, steady_fps: false }
    }
}

impl Video {
    pub fn frames_per_second(&self) -> u8 {
        if self.fps == 0 { DEFAULT_FPS } else { self.fps.clamp(MIN_FPS, MAX_FPS) }
    }

    /// How often pictures are looked for: once for each one the camera is set to give (1000 ms over the rate), though never faster than 250 times a second.
    pub fn picture_pace(&self) -> std::time::Duration {
        std::time::Duration::from_secs_f32((1.0 / f32::from(self.frames_per_second())).max(0.004))
    }

    /// The bitrate to encode at, in kilobits a second.
    pub fn bitrate_kbps(&self) -> u32 {
        if self.kbps != 0 {
            return self.kbps.clamp(MIN_KBPS, MAX_KBPS);
        }
        (self.resolution.kbps_at_30() * u32::from(self.frames_per_second()) / 30).clamp(MIN_KBPS, MAX_KBPS)
    }

    /// The formats to use, in order: the ones listed, each once. Empty only if the list was, which means no video is sent.
    pub fn format_order(&self) -> Vec<VideoFormat> {
        let mut seen = Vec::new();
        for f in &self.formats {
            if !seen.contains(f) {
                seen.push(*f);
            }
        }
        seen
    }

    /// Every way of encoding to try, in the order to try them: the engine that was asked for with each format in turn, then the other engine with each. So hardware first
    /// means the first listed format a graphics card can do; software first, the first the processor can.
    pub fn plan(&self) -> Vec<(VideoFormat, Engine)> {
        let (first, second) = match self.encoder {
            EncoderPreference::Hardware => (Engine::Hardware, Engine::Software),
            EncoderPreference::Software => (Engine::Software, Engine::Hardware),
        };
        let formats = self.format_order();
        formats.iter().map(|f| (*f, first)).chain(formats.iter().map(|f| (*f, second))).collect()
    }

    /// Moves a format up or down the list by one place (a format not in the list is added at the end first).
    pub fn move_format(&mut self, format: VideoFormat, up: bool) {
        if !self.formats.contains(&format) {
            self.formats.push(format);
        }
        let Some(at) = self.formats.iter().position(|f| *f == format) else { return };
        let to = if up { at.saturating_sub(1) } else { (at + 1).min(self.formats.len().saturating_sub(1)) };
        self.formats.swap(at, to);
    }

    pub fn set_format_used(&mut self, format: VideoFormat, used: bool) {
        self.formats.retain(|f| *f != format);
        if used {
            self.formats.push(format);
        }
    }
}

/// The frame rates offered, highest first.
pub const FRAME_RATES: [u8; 4] = [60, 30, 24, 15];

/// A picture size and a frame rate, as the settings list them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Mode {
    pub resolution: Resolution,
    pub fps: u8,
    /// An exact size, for a camera that takes any size in a range.
    pub size: Option<(u32, u32)>,
}

/// The shapes and sizes offered for a camera that takes any size: 16:9 (the usual), 21:9 and 32:9 (ultrawide), as (width, height).
pub const SIZE_PRESETS: [(u32, u32); 14] = [
    (3840, 2160),
    (2560, 1440),
    (1920, 1080),
    (1280, 720),
    (854, 480),
    (640, 360),
    (3440, 1440),
    (2560, 1080),
    (1680, 720),
    (1120, 480),
    (5120, 1440),
    (3840, 1080),
    (2560, 720),
    (1706, 480),
];

/// What shape a size is, in words.
pub fn shape_of(width: u32, height: u32) -> String {
    let ratio = f64::from(width) / f64::from(height.max(1));
    for (name, r) in [("16:9", 16.0 / 9.0), ("21:9", 21.0 / 9.0), ("32:9", 32.0 / 9.0), ("4:3", 4.0 / 3.0), ("1:1", 1.0), ("9:16", 9.0 / 16.0)] {
        if (ratio - r).abs() < 0.02 * r {
            return name.to_owned();
        }
    }
    "custom".to_owned()
}

fn order(modes: &mut Vec<Mode>) {
    modes.sort_by(|a, b| {
        let (ah, bh) = (a.size.map_or(a.resolution.height(), |s| s.1), b.size.map_or(b.resolution.height(), |s| s.1));
        let (aw, bw) = (a.size.map_or(0, |s| s.0), b.size.map_or(0, |s| s.0));
        bh.cmp(&ah).then(bw.cmp(&aw)).then(b.fps.cmp(&a.fps))
    });
    modes.dedup();
}

impl Mode {
    /// Every size at every frame rate, the tallest picture first and, among equal sizes, the fastest first.
    pub fn all() -> Vec<Mode> {
        let mut out: Vec<Mode> = Resolution::ALL.iter().flat_map(|r| FRAME_RATES.iter().map(move |f| Mode { resolution: *r, fps: *f, size: None })).collect();
        order(&mut out);
        out
    }

    /// The label as the settings show the mode in use: the exact size when one was chosen, else the listed size.
    pub fn label_or_plain(self, video: &Video) -> String {
        if video.size.is_some() { self.label() } else { Mode { size: None, ..self }.label() }
    }

    pub fn label(self) -> String {
        match self.size {
            None => format!("{} at {} fps", self.resolution.label(), self.fps),
            Some((w, h)) => format!("{w}\u{d7}{h} ({}) at {} fps", shape_of(w, h), self.fps),
        }
    }
}

impl Video {
    /// The size and frame rate in use.
    pub fn mode(&self) -> Mode {
        Mode { resolution: self.resolution, fps: self.frames_per_second(), size: self.size }
    }

    /// The mode in use with its exact size filled in: a size not chosen as a size is the 16:9 one of its height, which is how a camera that takes any size is opened for it.
    pub fn mode_wide(&self) -> Mode {
        let now = self.mode();
        Mode { size: now.size.or_else(|| Some(((now.resolution.height() * 16 / 9 + 1) & !1, now.resolution.height()))), ..now }
    }

    pub fn set_mode(&mut self, mode: Mode) {
        self.resolution = mode.resolution;
        self.fps = mode.fps;
        self.size = mode.size;
    }

    /// How tall the picture sent is.
    pub fn send_height(&self) -> u32 {
        self.size.map_or(self.resolution.height(), |s| s.1)
    }

    /// A size of the user's own choosing, kept inside what the camera takes and made even (as pictures must be). `None` if it is not a size at all.
    pub fn custom_size(width: u32, height: u32, min: (u32, u32), max: (u32, u32)) -> Option<(u32, u32)> {
        if width == 0 || height == 0 {
            return None;
        }
        Some((width.clamp(min.0.max(2), max.0.max(2)) & !1, height.clamp(min.1.max(2), max.1.max(2)) & !1))
    }

    /// The modes a camera can really give (its own sizes and rates, as (height, frames a second)): each size we send, at each rate the camera has at that size or a taller
    /// one (a taller picture is made smaller). Falls back to every mode when the camera did not say. The one in use stays listed.
    pub fn modes_supported(&self, native: &[(u32, u32)]) -> Vec<Mode> {
        if native.is_empty() {
            return self.modes_listed();
        }
        let mut out: Vec<Mode> = Resolution::ALL
            .iter()
            .flat_map(|r| native.iter().filter(move |(h, _)| *h >= r.height()).filter_map(move |(_, f)| u8::try_from(*f).ok().filter(|f| (MIN_FPS..=MAX_FPS).contains(f))).map(move |fps| Mode { resolution: *r, fps, size: None }))
            .collect();
        order(&mut out);
        out
    }

    /// The mode in `modes` nearest the one in use, when the one in use is not among them (a camera that cannot do 1080p at 60 can do 1080p at 30): the same size at the fastest
    /// rate it has that is not faster; failing that the nearest size below, and failing that the first.
    pub fn nearest_in(&self, modes: &[Mode]) -> Option<Mode> {
        let now = self.mode_wide();
        let tall = |m: &Mode| m.size.map_or(m.resolution.height(), |s| s.1);
        let wide = |m: &Mode| m.size.map_or(0, |s| s.0);
        let (now_h, now_w) = (tall(&now), wide(&now));
        // The size: the same, else the nearest below, else the smallest there is.
        let size = modes.iter().map(|m| (tall(m), wide(m))).filter(|s| *s <= (now_h, now_w)).max().or_else(|| modes.iter().map(|m| (tall(m), wide(m))).min())?;
        let here: Vec<&Mode> = modes.iter().filter(|m| (tall(m), wide(m)) == size).collect();
        // The rate: the fastest that is not faster than the one in use, else the slowest.
        let rate = here.iter().map(|m| m.fps).filter(|f| *f <= now.fps).max().or_else(|| here.iter().map(|m| m.fps).min())?;
        here.into_iter().find(|m| m.fps == rate).copied()
    }

    /// The modes for a camera that takes any size between `min` and `max`: the common sizes in 16:9, 21:9 and 32:9 that fit, each at the usual frame rates. The one in use
    /// (a custom size, say) stays listed.
    pub fn modes_in_range(&self, min: (u32, u32), max: (u32, u32)) -> Vec<Mode> {
        let mut out: Vec<Mode> = SIZE_PRESETS
            .iter()
            .filter(|(w, h)| (min.0..=max.0).contains(w) && (min.1..=max.1).contains(h))
            .flat_map(|(w, h)| FRAME_RATES.iter().map(move |f| Mode { resolution: Resolution::nearest(*h), fps: *f, size: Some((*w, *h)) }))
            .collect();
        let now = self.mode_wide();
        if !out.contains(&now) {
            out.push(now);
        }
        order(&mut out);
        out
    }

    /// The modes to list: all of them, and the one in use too if it is an odd one (a rate saved by an older version).
    pub fn modes_listed(&self) -> Vec<Mode> {
        let mut all = Mode::all();
        let now = self.mode();
        if !all.contains(&now) {
            all.push(now);
            order(&mut all);
        }
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_camera_that_takes_any_size_offers_the_common_shapes_that_fit_and_a_custom_size_stays_listed() {
        let v = Video::default();
        let modes = v.modes_in_range((2, 1), (8192, 8192));
        let labels: Vec<String> = modes.iter().map(|m| m.label()).collect();
        assert_eq!(labels.first().map(String::as_str), Some("3840\u{d7}2160 (16:9) at 60 fps"));
        assert!(labels.iter().any(|l| l.starts_with("2560\u{d7}1080 (21:9)")) && labels.iter().any(|l| l.starts_with("3840\u{d7}1080 (32:9)")));
        let height = |m: &Mode| m.size.map_or(m.resolution.height(), |s| s.1);
        assert!(modes.windows(2).all(|w| height(&w[0]) >= height(&w[1])), "tallest first");
        // A narrower camera gets only what fits; a custom size is kept and shown.
        assert!(v.modes_in_range((2, 1), (1920, 1080)).iter().all(|m| m.size.is_some_and(|(w, h)| w <= 1920 && h <= 1080)));
        let size = Video::custom_size(1001, 563, (2, 1), (1920, 1080));
        assert_eq!(size, Some((1000, 562)), "made even");
        assert_eq!(Video::custom_size(9000, 9000, (2, 1), (1920, 1080)), Some((1920, 1080)), "kept in range");
        assert_eq!(Video::custom_size(0, 5, (2, 1), (1920, 1080)), None);
        let mut custom = Video::default();
        custom.set_mode(Mode { resolution: Resolution::nearest(562), fps: 24, size: size });
        assert!(custom.modes_in_range((2, 1), (1920, 1080)).contains(&custom.mode()));
        assert_eq!(custom.send_height(), 562);
        assert_eq!(shape_of(1000, 562), "16:9");
        assert_eq!(shape_of(1000, 300), "custom");
    }

    #[test]
    fn a_camera_lists_only_what_it_can_do_tallest_and_fastest_first() {
        // 720p at 30 and 60, and 480p at 30 and 15.
        let native = [(480, 30), (480, 15), (720, 30), (720, 60)];
        let v = Video { resolution: Resolution::P360, fps: 30, ..Video::default() };
        let labels: Vec<String> = v.modes_supported(&native).iter().map(|m| m.label()).collect();
        assert_eq!(labels, ["720p at 60 fps", "720p at 30 fps", "480p at 60 fps", "480p at 30 fps", "480p at 15 fps", "360p at 60 fps", "360p at 30 fps", "360p at 15 fps"]);
        assert!(!labels.iter().any(|l| l.starts_with("1080p")), "never bigger than the camera makes");
        assert_eq!(v.modes_supported(&[]), v.modes_listed(), "unknown: everything");
        // One the camera cannot do is not listed, and the nearest it can is found: 1080p does not exist here, so 720p at the rate it has.
        let odd = Video { resolution: Resolution::P1080, fps: 24, ..Video::default() };
        let listed = v.modes_supported(&native);
        assert!(!listed.contains(&odd.mode()));
        assert_eq!(odd.nearest_in(&listed).map(|m| m.label()).as_deref(), Some("720p at 30 fps"));
        let sixty = Video { resolution: Resolution::P720, fps: 60, ..Video::default() };
        let only_thirty = [(720, 30), (480, 30)];
        assert_eq!(sixty.nearest_in(&sixty.modes_supported(&only_thirty)).map(|m| m.label()).as_deref(), Some("720p at 30 fps"));
    }

    #[test]
    fn every_size_and_rate_is_listed_tallest_first_and_fastest_first_among_equals() {
        let all = Mode::all();
        assert_eq!(all.len(), Resolution::ALL.len() * FRAME_RATES.len());
        assert_eq!(all.first().map(|m| m.label()).as_deref(), Some("1080p at 60 fps"));
        assert_eq!(all.last().map(|m| m.label()).as_deref(), Some("360p at 15 fps"));
        assert!(all.windows(2).all(|w| (w[0].resolution.height(), w[0].fps) > (w[1].resolution.height(), w[1].fps)));
        // An odd saved rate still shows, in its place, and is the one selected.
        let v = Video { resolution: Resolution::P720, fps: 45, ..Video::default() };
        let listed = v.modes_listed();
        let at = listed.iter().position(|m| *m == v.mode()).unwrap();
        assert_eq!((listed[at - 1].fps, listed[at + 1].fps), (60, 30));
        let mut v = Video::default();
        v.set_mode(Mode { resolution: Resolution::P1080, fps: 24, size: None });
        assert_eq!((v.resolution, v.fps), (Resolution::P1080, 24));
    }

    #[test]
    fn hardware_is_preferred_by_default_and_every_format_is_listed() {
        let v = Video::default();
        assert_eq!(v.encoder, EncoderPreference::Hardware);
        assert_eq!(v.format_order(), VideoFormat::ALL.to_vec());
        assert!(v.mirror_preview);
        assert_eq!((v.frames_per_second(), v.bitrate_kbps()), (30, 1_000));
    }

    #[test]
    fn the_plan_tries_the_preferred_engine_with_every_format_before_the_other() {
        let mut v = Video { formats: vec![VideoFormat::Av1, VideoFormat::H264], ..Video::default() };
        assert_eq!(v.plan(), vec![(VideoFormat::Av1, Engine::Hardware), (VideoFormat::H264, Engine::Hardware), (VideoFormat::Av1, Engine::Software), (VideoFormat::H264, Engine::Software)]);
        v.encoder = EncoderPreference::Software;
        assert_eq!(v.plan().first(), Some(&(VideoFormat::Av1, Engine::Software)));
        assert_eq!(v.plan().get(2), Some(&(VideoFormat::Av1, Engine::Hardware)));
        v.formats.clear();
        assert!(v.plan().is_empty(), "no formats, no video");
    }

    #[test]
    fn a_format_listed_twice_is_used_once_and_the_list_can_be_reordered() {
        let mut v = Video { formats: vec![VideoFormat::H264, VideoFormat::Mjpeg, VideoFormat::H264], ..Video::default() };
        assert_eq!(v.format_order(), vec![VideoFormat::H264, VideoFormat::Mjpeg]);
        v.formats = vec![VideoFormat::H264, VideoFormat::Av1, VideoFormat::Mjpeg];
        v.move_format(VideoFormat::Mjpeg, true);
        assert_eq!(v.formats, vec![VideoFormat::H264, VideoFormat::Mjpeg, VideoFormat::Av1]);
        v.move_format(VideoFormat::H264, true);
        assert_eq!(v.formats.first(), Some(&VideoFormat::H264), "the top stays the top");
        v.set_format_used(VideoFormat::Mjpeg, false);
        assert!(!v.formats.contains(&VideoFormat::Mjpeg));
        v.set_format_used(VideoFormat::Hevc, true);
        assert_eq!(v.formats.last(), Some(&VideoFormat::Hevc));
    }

    #[test]
    fn bitrate_follows_size_and_rate_and_is_kept_within_what_makes_sense() {
        let v = Video { resolution: Resolution::P720, fps: 60, ..Video::default() };
        assert_eq!(v.bitrate_kbps(), 4_000);
        assert_eq!(Video { fps: 1, ..Video::default() }.frames_per_second(), MIN_FPS);
        assert_eq!(Video { kbps: 1, ..Video::default() }.bitrate_kbps(), MIN_KBPS);
        assert_eq!(Video { kbps: 999_999, ..Video::default() }.bitrate_kbps(), MAX_KBPS);
        assert_eq!(Video { resolution: Resolution::P1080, fps: 60, ..Video::default() }.bitrate_kbps(), 8_000);
    }

    #[test]
    fn formats_have_wire_ids_that_read_back_and_a_saved_file_may_leave_anything_out() {
        for f in VideoFormat::ALL {
            assert_eq!(VideoFormat::from_id(f.id()), Some(f));
        }
        assert_eq!(VideoFormat::from_id(0), None);
        let back: Video = serde_json::from_str("{}").unwrap();
        assert_eq!(back, Video::default());
        let some: Video = serde_json::from_str(r#"{"encoder":"Software","resolution":"P720","formats":["Mjpeg"]}"#).unwrap();
        assert_eq!((some.encoder, some.resolution, some.formats.clone()), (EncoderPreference::Software, Resolution::P720, vec![VideoFormat::Mjpeg]));
        assert_eq!(serde_json::from_str::<Video>(&serde_json::to_string(&some).unwrap()).unwrap(), some);
    }
}

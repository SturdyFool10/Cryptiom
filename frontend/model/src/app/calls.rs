//! A voice call as the window draws it.

use super::*;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParticipantSnap {
    pub account: String,
    pub name: String,
    pub muted: bool,
    pub deafened: bool,
    /// A moderator muted or deafened them.
    pub server_muted: bool,
    pub server_deafened: bool,
    pub priority: bool,
    /// Broadcasting: the red LIVE mark.
    pub live: bool,
    /// Their camera is on.
    pub camera: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallSnap {
    pub guild: String,
    pub channel: String,
    pub muted: bool,
    pub deafened: bool,
    pub error: Option<String>,
    /// Hex accounts heard speaking just now.
    pub speaking: Vec<String>,
    /// The MLS epoch the call's media keys come from.
    pub epoch: u64,
    /// How the connections of the call are doing.
    pub quality: CallQuality,
    /// When the call began, in Unix microseconds by this computer's clock (0 if not known). The server keeps the start; the length is this computer's to work out.
    pub started_micros: i64,
    /// This device has a camera on in the call.
    pub camera: bool,
    /// How the camera is encoding (hardware or software, and in what format), once it has started.
    pub camera_encoder: Option<String>,
    /// Why the camera stopped, when it did.
    pub camera_error: Option<String>,
}

/// What the camera test's picture is called among the pictures of a call.
pub const TEST_CAMERA_FACE: &str = "camera-test";

/// The pixels of one picture of a person in a call: held in memory only, wiped when the last holder lets go, and never written anywhere.
#[derive(Clone)]
pub struct Pixels(std::sync::Arc<zeroize::Zeroizing<Vec<u8>>>);

impl Pixels {
    pub fn new(rgba: zeroize::Zeroizing<Vec<u8>>) -> Self {
        Self(std::sync::Arc::new(rgba))
    }

    pub fn rgba(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for Pixels {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Pixels({} bytes)", self.0.len())
    }
}

impl PartialEq for Pixels {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Pixels {}

/// A new picture of someone in the call (or of this person, as a preview), for the window to put on a texture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallPicture {
    /// Hex account of whom it shows.
    pub account: String,
    pub width: u32,
    pub height: u32,
    pub rgba: Pixels,
    /// The size of the whole picture, where `width` and `height` are of what is sent here (the camera test's is made smaller to be drawn small).
    pub full: (u32, u32),
    /// Changes whenever the picture is replaced.
    pub number: u64,
}

/// What one camera offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CameraOffers {
    /// Its own sizes and rates, as (height, frames a second).
    Modes(Vec<(u32, u32)>),
    /// Any size between two (a virtual camera): as (width, height).
    AnySize { min: (u32, u32), max: (u32, u32) },
}

/// What this computer can do about video: its cameras, and which (format, engine) pairs start.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VideoAbilities {
    /// (id, name) of each camera.
    pub cameras: Vec<(String, String)>,
    pub works: Vec<(crate::video::VideoFormat, crate::video::Engine, bool)>,
    /// By camera id: what each camera says it can do, as (height, frames a second). A camera that would not say is not listed.
    pub modes: Vec<(String, CameraOffers)>,
    /// Why the cameras could not be listed, if they could not.
    pub error: Option<String>,
}

/// How the call is doing, as far as this computer can tell: what the voice server reports about itself and about what reaches it, what reaches this computer,
/// and whether this computer keeps up with the work.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallQuality {
    /// The voice server is too busy to pass everything on in time.
    pub relay_overloaded: bool,
    /// This computer is too slow to decode and play the call on time.
    pub computer_behind: bool,
    /// What share of what the voice server sends to this computer does not arrive, in thousandths.
    pub down_loss: u16,
    /// By hex account (this device's own under its own account): what share of what each person sends does not reach the voice server, in thousandths. Only those losing any.
    pub up_loss: Vec<(String, u16)>,
    /// The bitrate of the call, in kilobits per second (0 for lossless).
    pub bitrate_kbps: u32,
    /// The format this computer is sending in just now (after the channel's rules: lossless falls back to Opus where the channel does not allow it).
    pub format: crate::audio::VoiceFormat,
    /// In how many channels the microphone is sent (1 mono, 2 stereo); 0 before the first frame.
    pub send_channels: u8,
    /// What share of what this computer sends does not reach the voice server, in thousandths.
    pub my_up_loss: u16,
    /// How different the two channels this computer sends are, in thousandths (0: the same on both sides, a mono sound; 1000: nothing in common); `None` for one channel.
    pub send_width: Option<u16>,
    /// How many of the people who have sounded in the last few seconds arrive in stereo (their two sides differ), and how many arrive the same on both sides.
    pub heard_stereo: u8,
    pub heard_mono: u8,
}

impl CallQuality {
    /// Why there is a warning next to `account` in the call, one line each (none when all is well). `is_me` is whether they are this person.
    pub fn reasons(&self, account: &str, is_me: bool) -> Vec<String> {
        let mut out = Vec::new();
        let rate = if self.bitrate_kbps == 0 { String::new() } else { format!(" at {} kbit/s", self.bitrate_kbps) };
        if self.relay_overloaded {
            out.push("The voice server cannot keep up, so the call may stutter or drop out for everyone.".to_owned());
        }
        if self.computer_behind {
            out.push("Your computer cannot keep up with the call: it is too slow to decode and play the sound on time. A lower bitrate or closing other programs may help.".to_owned());
        }
        if self.down_loss >= LOSS_WARNING_PERMILLE {
            out.push(format!("Your connection is losing {}% of what the call sends you: not enough download bandwidth for the call{rate}, or a poor connection.", self.down_loss / 10));
        }
        if let Some((_, loss)) = self.up_loss.iter().find(|(a, loss)| a == account && *loss >= LOSS_WARNING_PERMILLE) {
            out.push(if is_me {
                format!("Your connection is losing {}% of what you send: not enough upload bandwidth for the call{rate}, or a poor connection. Others hear you break up.", loss / 10)
            } else {
                format!("Their connection is losing {}% of what they send: not enough upload bandwidth for the call{rate}, or a poor connection. They break up when you hear them.", loss / 10)
            });
        }
        out
    }
}

//! Voice isolation: taking the background out of what the microphone hears before it is sent.
//!
//! Two filters, each with its own knobs, which can be used alone or one after the other (RNNoise first, then DeepFilterNet): **RNNoise**, a small recurrent
//! network (Xiph.Org, BSD-3) that is quick and light; and **DeepFilterNet** (DeepFilterNet3, MIT or Apache-2.0), a larger network that separates speech from
//! noise much better and costs more. Both run on 10 ms blocks of 48 kHz sound, only on the main microphone: the soundboard input and sounds played into the
//! call are not touched. Numbers are whole (percent, decibels, thousandths) so settings compare and save exactly.

use serde::{Deserialize, Serialize};

/// What the filters work in: 10 ms of 48 kHz sound.
pub const HOP_SAMPLES: usize = 480;

/// How the mask of DeepFilterNet is reduced across channels (it matters for a microphone with more than one). Each channel on its own is the default: the channels of a
/// stereo microphone are different sounds (two voices, a voice and a room), and one noise mask for both would take from one what only the other has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaskReduce {
    /// Each channel keeps its own mask.
    #[default]
    None,
    /// The channels share the mask of the one that is loudest in speech.
    Max,
    /// The channels share the average mask.
    Mean,
}

impl MaskReduce {
    pub const ALL: [MaskReduce; 3] = [MaskReduce::None, MaskReduce::Mean, MaskReduce::Max];

    pub const fn label(self) -> &'static str {
        match self {
            MaskReduce::None => "Each channel on its own",
            MaskReduce::Max => "Follow the strongest channel",
            MaskReduce::Mean => "Average of the channels",
        }
    }
}

/// RNNoise and its knobs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RnNoise {
    pub on: bool,
    /// How much of the filtered sound is used against the original, in percent (100 is all of it, 0 changes nothing).
    pub strength: u8,
    /// A speech gate: a block that RNNoise is less than this sure is speech (percent; 0 is off) is turned down by `gate_floor_db`.
    pub speech_gate: u8,
    /// How far a block that is not speech is turned down, in decibels.
    pub gate_floor_db: u8,
    /// A gain applied after filtering, in decibels (-12 to 12), because the filter leaves a voice a little quieter.
    pub makeup_db: i8,
}

impl Default for RnNoise {
    fn default() -> Self {
        Self { on: false, strength: 100, speech_gate: 0, gate_floor_db: 30, makeup_db: 0 }
    }
}

/// The highest the two ceilings can be set: at this level no frame is ever clean enough to skip a stage, so every stage runs on every frame.
pub const MAX_DB_THRESH: i8 = 60;

/// What the two ceilings were before every stage ran all the time (so a settings file that still has them was never changed by hand).
const OLD_ERB_DEFAULT: i8 = 30;
const OLD_DF_DEFAULT: i8 = 20;

/// DeepFilterNet and its knobs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeepFilter {
    pub on: bool,
    /// The most it may turn the noise down, in decibels (100 is no limit; a lower number keeps some of the room, which sounds more natural).
    pub atten_lim_db: u8,
    /// A post-filter that takes away more of what is left of the noise in quiet parts, at a small cost to the voice.
    pub post_filter: bool,
    /// How strong the post-filter is, in thousandths (20 is the usual).
    pub post_filter_beta: u16,
    /// Below this level of speech against noise (decibels) the frame is treated as noise only.
    pub min_db_thresh: i8,
    /// Above this level the enhancement of the spectrum's envelope (ERB) stage is skipped: the frame is clean enough.
    pub max_db_erb_thresh: i8,
    /// Above this level the deep filtering stage is skipped.
    pub max_db_df_thresh: i8,
    pub reduce_mask: MaskReduce,
}

impl DeepFilter {
    #[cfg(test)]
    fn clamped_pair(&self) -> (i8, i8) {
        let c = Isolation { deep: *self, ..Isolation::default() }.clamped();
        (c.deep.max_db_erb_thresh, c.deep.max_db_df_thresh)
    }
}

impl Default for DeepFilter {
    fn default() -> Self {
        Self { on: true, atten_lim_db: 100, post_filter: false, post_filter_beta: 20, min_db_thresh: -10, max_db_erb_thresh: MAX_DB_THRESH, max_db_df_thresh: MAX_DB_THRESH, reduce_mask: MaskReduce::None }
    }
}

/// Voice isolation as a whole.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Isolation {
    /// Isolate the main microphone (nothing else). Off by default: it costs processor time and a little delay.
    pub enabled: bool,
    pub rnnoise: RnNoise,
    pub deep: DeepFilter,
}

impl Isolation {
    /// Whether any filter will run.
    pub fn active(&self) -> bool {
        self.enabled && (self.rnnoise.on || self.deep.on)
    }

    /// Settings saved when the ceilings were still at their old defaults (30 and 20 dB, where a clean frame skips a stage) go to the new ones (60: nothing is skipped). A
    /// ceiling the person set to anything else is kept.
    pub fn upgraded(mut self) -> Self {
        if self.deep.max_db_erb_thresh == OLD_ERB_DEFAULT && self.deep.max_db_df_thresh == OLD_DF_DEFAULT {
            self.deep.max_db_erb_thresh = MAX_DB_THRESH;
            self.deep.max_db_df_thresh = MAX_DB_THRESH;
        }
        self
    }

    /// The same settings with every number held to what the filters accept.
    pub fn clamped(mut self) -> Self {
        self.rnnoise.strength = self.rnnoise.strength.min(100);
        self.rnnoise.speech_gate = self.rnnoise.speech_gate.min(100);
        self.rnnoise.gate_floor_db = self.rnnoise.gate_floor_db.min(80);
        self.rnnoise.makeup_db = self.rnnoise.makeup_db.clamp(-12, 12);
        self.deep.atten_lim_db = self.deep.atten_lim_db.min(100);
        self.deep.post_filter_beta = self.deep.post_filter_beta.min(300);
        self.deep.min_db_thresh = self.deep.min_db_thresh.clamp(-30, 0);
        self.deep.max_db_erb_thresh = self.deep.max_db_erb_thresh.clamp(0, 60);
        self.deep.max_db_df_thresh = self.deep.max_db_df_thresh.clamp(0, 60);
        self
    }

    /// About how much delay the filters add before the sound can leave this computer, in milliseconds: a block for each, and DeepFilterNet looks 20 ms ahead.
    pub fn delay_ms(&self) -> u32 {
        if !self.active() {
            return 0;
        }
        (if self.rnnoise.on { 10 } else { 0 }) + (if self.deep.on { DEEP_DELAY_MS } else { 0 })
    }
}

/// DeepFilterNet3's delay: its 10 ms block and two blocks of look-ahead (the low-latency build has none of the look-ahead).
pub const DEEP_DELAY_MS: u32 = 30;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolation_starts_off_and_asks_for_deepfilternet_when_turned_on() {
        let i = Isolation::default();
        assert!(!i.enabled && !i.active());
        assert!(Isolation { enabled: true, ..i }.active());
        assert_eq!(Isolation { enabled: true, ..i }.delay_ms(), 30);
        assert_eq!(i.delay_ms(), 0);
        assert_eq!(Isolation { enabled: true, rnnoise: RnNoise { on: true, ..RnNoise::default() }, ..i }.delay_ms(), 40);
    }

    #[test]
    fn every_stage_runs_on_every_frame_by_default() {
        let d = DeepFilter::default();
        assert_eq!((d.max_db_erb_thresh, d.max_db_df_thresh), (60, 60));
        assert_eq!(d.clamped_pair(), (60, 60), "and 60 is inside what is accepted");
        let mut old = Isolation::default();
        old.deep.max_db_erb_thresh = 30;
        old.deep.max_db_df_thresh = 20;
        assert_eq!(old.upgraded().deep.max_db_df_thresh, 60, "the old defaults move up");
        old.deep.max_db_df_thresh = 25;
        assert_eq!(old.upgraded().deep.max_db_df_thresh, 25, "a chosen ceiling stays");
    }

    #[test]
    fn each_channel_is_cleaned_on_its_own_by_default() {
        assert_eq!(Isolation::default().deep.reduce_mask, MaskReduce::None);
        assert_eq!(MaskReduce::default(), MaskReduce::None);
        assert_eq!(MaskReduce::ALL[0], MaskReduce::None, "and it is the first choice in the list");
        // A file that says nothing about it gets the default; one that chose to share a mask keeps the choice.
        let nothing: DeepFilter = serde_json::from_str("{}").unwrap();
        assert_eq!(nothing.reduce_mask, MaskReduce::None);
        let shared: DeepFilter = serde_json::from_str(r#"{"reduce_mask":"mean"}"#).unwrap();
        assert_eq!(shared.reduce_mask, MaskReduce::Mean);
    }

    #[test]
    fn settings_from_an_older_file_and_wild_numbers_are_held_to_range() {
        let none: Isolation = serde_json::from_str("{}").unwrap();
        assert_eq!(none, Isolation::default());
        let wild = Isolation { enabled: true, rnnoise: RnNoise { strength: 250, makeup_db: 90, ..RnNoise::default() }, deep: DeepFilter { atten_lim_db: 250, min_db_thresh: 40, ..DeepFilter::default() } }.clamped();
        assert_eq!((wild.rnnoise.strength, wild.rnnoise.makeup_db, wild.deep.atten_lim_db, wild.deep.min_db_thresh), (100, 12, 100, 0));
    }
}

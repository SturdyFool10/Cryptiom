//! Constants of `cryptiom-detect` (frontend/detect), by the module they were in.

pub mod classes {
    /// The classes whose scores decide what is hidden, for the log.
    pub const DECIDING: [&str; 7] = ["MALE_GENITALIA_EXPOSED", "FEMALE_GENITALIA_EXPOSED", "FEMALE_BREAST_EXPOSED", "BUTTOCKS_EXPOSED", "ANUS_EXPOSED", "FEMALE_BREAST_COVERED", "BUTTOCKS_COVERED"];
    /// A box is a candidate at this score (NudeNet's own).
    pub const CANDIDATE_SCORE: f32 = 0.2;
    /// Boxes this much on top of each other are one thing (NudeNet's own).
    pub const NMS_IOU: f32 = 0.45;
    /// How sure the model must be before an exposed body part counts.
    pub const EXPOSED_MIN: f32 = 0.45;
    /// The model is least sure of male genitals (it was trained on far fewer of them, and the 320 pixel input shrinks them to a few pixels), so
    /// a lower score counts for them. It hides a few more harmless pictures, which is the safer way to be wrong.
    pub const MALE_GENITALIA_MIN: f32 = 0.25;
    pub const MALE_GENITALIA: &str = "MALE_GENITALIA_EXPOSED";
    /// How sure it must be that a body part is there, under clothing, before that counts towards skimpy clothing.
    pub const COVERED_MIN: f32 = 0.60;
    /// How sure it must be of an uncovered belly for that to count towards skimpy clothing.
    pub const BELLY_MIN: f32 = 0.45;
}
pub mod infer {
    /// The input of the small (320n) model: a square this many pixels on a side.
    pub const SIDE: usize = 320;
    /// The input of the large (640m) model.
    pub const LARGE_SIDE: usize = 640;
}
pub mod safety {
    /// The model's input is a square this many pixels on a side.
    pub const SIDE: usize = 224;
    /// How likely the model must think gore is before a picture counts as gore.
    pub const GORE_MIN: f32 = 0.65;
}

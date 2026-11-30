//! The second look: is the picture gore? A small classifier (OwenElliott/image-safety-classifier-xs, MIT) that says how likely a picture is
//! to be safe, NSFW or NSFL (gore). Only the last matters here; the body parts are [`crate::Detector`]'s job.
//!
//! Its author says the gore class is the weakest of the three because there are far fewer such pictures to learn from, so the bar for
//! calling something gore is set high: a wrong "gore" hides an ordinary picture behind a spoiler, which is a nuisance, but the person can
//! always look.

use std::path::Path;

use image::imageops::FilterType;
use tract_onnx::prelude::*;

use crate::DetectError;
use crate::infer::{Plan, load_plan};

/// The model's input is a square this many pixels on a side.
const SIDE: usize = 224;
/// How likely the model must think gore is before a picture counts as gore.
pub const GORE_MIN: f32 = 0.65;

/// How likely the model thinks a picture is each kind, from 0 to 1.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Odds {
    pub nsfl: f32,
    pub nsfw: f32,
    pub sfw: f32,
}

impl Odds {
    /// Reads the model's three numbers, in its order: NSFL, NSFW, SFW.
    pub fn from_output(values: &[f32]) -> Option<Self> {
        match values {
            [nsfl, nsfw, sfw] => Some(Self { nsfl: *nsfl, nsfw: *nsfw, sfw: *sfw }),
            _ => None,
        }
    }

    pub fn is_gore(&self) -> bool {
        self.nsfl >= GORE_MIN
    }
}

/// A loaded gore classifier.
pub struct Safety {
    plan: Plan,
}

impl Safety {
    pub fn load(path: &Path) -> Result<Self, DetectError> {
        Ok(Self { plan: load_plan(path, SIDE)? })
    }

    /// How likely the picture (PNG, JPEG, GIF or WebP bytes) is each kind.
    pub fn odds(&self, picture: &[u8]) -> Result<Odds, DetectError> {
        let rgb = image::load_from_memory(picture).map_err(|e| DetectError::Picture(e.to_string()))?.to_rgb8();
        self.odds_rgb(&rgb)
    }

    /// [`Safety::odds`] for a picture already decoded (one frame of an animation).
    pub fn odds_rgb(&self, rgb: &image::RgbImage) -> Result<Odds, DetectError> {
        // The model takes the whole picture squeezed to its size, with values 0 to 255 (it scales them itself).
        let small = image::imageops::resize(rgb, SIDE as u32, SIDE as u32, FilterType::Triangle);
        let mut planes = vec![0.0f32; 3 * SIDE * SIDE];
        for (x, y, pixel) in small.enumerate_pixels() {
            for (channel, value) in pixel.0.iter().enumerate() {
                if let Some(slot) = planes.get_mut(channel * SIDE * SIDE + y as usize * SIDE + x as usize) {
                    *slot = f32::from(*value);
                }
            }
        }
        let tensor = tract_ndarray::Array4::from_shape_vec((1, 3, SIDE, SIDE), planes).map_err(|e| DetectError::Run(e.to_string()))?.into_tensor();
        let outputs = self.plan.run(tvec!(tensor.into())).map_err(|e| DetectError::Run(e.to_string()))?;
        let output = outputs.first().ok_or_else(|| DetectError::Run("the model gave no output".to_owned()))?;
        let view = output.to_array_view::<f32>().map_err(|e| DetectError::Run(e.to_string()))?;
        let values: Vec<f32> = view.iter().copied().collect();
        Odds::from_output(&values).ok_or_else(|| DetectError::Run(format!("the model gave {} numbers, not 3", values.len())))
    }

    /// Whether the picture shows gore.
    pub fn is_gore(&self, picture: &[u8]) -> Result<bool, DetectError> {
        Ok(self.odds(picture)?.is_gore())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_numbers_in_the_models_order_and_a_high_bar_for_gore() {
        let odds = Odds::from_output(&[0.7, 0.2, 0.1]).unwrap();
        assert_eq!((odds.nsfl, odds.nsfw, odds.sfw), (0.7, 0.2, 0.1));
        assert!(odds.is_gore());
        assert!(!Odds::from_output(&[0.5, 0.1, 0.4]).unwrap().is_gore(), "likely, but not sure enough to hide a picture");
        assert!(Odds::from_output(&[0.1, 0.9]).is_none() && Odds::from_output(&[]).is_none());
    }

    /// The real model on a plain portrait: it must say safe. `CRYPTIOM_SAFETY_MODEL=... CRYPTIOM_TEST_PORTRAIT=... cargo test -p cryptiom-detect -- --ignored`.
    #[test]
    #[ignore = "needs the model file and a portrait"]
    fn the_real_model_calls_a_portrait_safe() {
        let model = std::env::var("CRYPTIOM_SAFETY_MODEL").expect("set CRYPTIOM_SAFETY_MODEL");
        let portrait = std::fs::read(std::env::var("CRYPTIOM_TEST_PORTRAIT").expect("set CRYPTIOM_TEST_PORTRAIT")).unwrap();
        let safety = Safety::load(Path::new(&model)).unwrap();
        let odds = safety.odds(&portrait).unwrap();
        println!("odds: {odds:?}");
        assert!(odds.sfw > 0.8 && !odds.is_gore(), "{odds:?}");
        assert!(safety.odds(b"not a picture").is_err());
    }
}

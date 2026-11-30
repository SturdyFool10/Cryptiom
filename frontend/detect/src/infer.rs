//! Running the model on a picture.

use std::path::Path;

use image::RgbImage;
use tract_onnx::prelude::*;

use crate::classes::{self, CANDIDATE_SCORE, NMS_IOU};
use crate::{DetectError, Feature};

/// The input of the small (320n) model: a square this many pixels on a side.
pub const SIDE: usize = 320;
/// The input of the large (640m) model.
pub const LARGE_SIDE: usize = 640;

/// How many places in the picture the model may have found something: one per cell at each of its three scales (8, 16 and 32 pixels).
const fn places(side: usize) -> usize {
    (side / 8) * (side / 8) + (side / 16) * (side / 16) + (side / 32) * (side / 32)
}

pub(crate) type Plan = SimplePlan<TypedFact, Box<dyn TypedOp>, Graph<TypedFact, Box<dyn TypedOp>>>;

/// What a person may hide in a picture, and the best score of each class that decides it.
pub type Inspection = (Vec<Feature>, Vec<(&'static str, f32)>);

/// A loaded model. Loading takes a moment; looking at a picture after that takes a fraction of a second.
pub struct Detector {
    plan: Plan,
    /// The model's input is a square this many pixels on a side.
    side: usize,
}

impl Detector {
    /// Loads the model file at `path`.
    pub fn load(path: &Path) -> Result<Self, DetectError> {
        Self::load_sized(path, SIDE)
    }

    /// Loads a model whose input is a square `side` pixels on a side ([`SIDE`] for 320n, [`LARGE_SIDE`] for 640m).
    pub fn load_sized(path: &Path, side: usize) -> Result<Self, DetectError> {
        Ok(Self { plan: load_plan(path, side)?, side })
    }

    /// The model's raw output for an input already made by [`letterbox_to`] (`3 * side * side` numbers): for comparing this engine with another one.
    #[doc(hidden)]
    pub fn raw_output(&self, input: Vec<f32>) -> Result<Vec<f32>, DetectError> {
        let tensor = tract_ndarray::Array4::from_shape_vec((1, 3, self.side, self.side), input).map_err(|e| DetectError::Run(e.to_string()))?.into_tensor();
        let outputs = self.plan.run(tvec!(tensor.into())).map_err(|e| DetectError::Run(e.to_string()))?;
        let output = outputs.first().ok_or_else(|| DetectError::Run("the model gave no output".to_owned()))?;
        let view = output.to_array_view::<f32>().map_err(|e| DetectError::Run(e.to_string()))?;
        Ok(view.iter().copied().collect())
    }

    /// The model's raw output for a picture: `4 + CLASSES` rows of [`PLACES`] numbers.
    fn run(&self, rgb: &RgbImage) -> Result<Vec<f32>, DetectError> {
        let flat = self.raw_output(letterbox_to(rgb, self.side))?;
        // A different model, or a different size, would read as "nothing found": say so instead.
        let expected = (4 + classes::CLASSES) * places(self.side);
        if flat.len() != expected {
            return Err(DetectError::Run(format!("the model's output has {} numbers, not the {expected} expected", flat.len())));
        }
        Ok(flat)
    }

    /// Everything the model found in the picture (PNG, JPEG, GIF or WebP bytes), each with how sure it is.
    pub fn detections(&self, picture: &[u8]) -> Result<Vec<classes::Detection>, DetectError> {
        self.detections_in(&decode(picture)?)
    }

    /// [`Detector::detections`] for a picture that is already decoded.
    pub fn detections_in(&self, rgb: &RgbImage) -> Result<Vec<classes::Detection>, DetectError> {
        Ok(classes::suppress(classes::decode(&self.run(rgb)?, places(self.side), CANDIDATE_SCORE), NMS_IOU))
    }

    /// For each class, the highest score the model gave it anywhere in the picture, however low, and the box (in the model's input square).
    /// For finding out whether the model saw something faintly or not at all.
    pub fn best_scores(&self, rgb: &RgbImage) -> Result<Vec<(usize, f32, [f32; 4])>, DetectError> {
        Ok(self.best_of(&self.run(rgb)?))
    }

    fn best_of(&self, flat: &[f32]) -> Vec<(usize, f32, [f32; 4])> {
        let n = places(self.side);
        let at = |row: usize, place: usize| flat.get(row * n + place).copied().unwrap_or(0.0);
        (0..classes::CLASSES)
            .map(|class| {
                let place = (0..n).max_by(|a, b| at(4 + class, *a).total_cmp(&at(4 + class, *b))).unwrap_or(0);
                (class, at(4 + class, place), [at(0, place), at(1, place), at(2, place), at(3, place)])
            })
            .collect()
    }

    /// What a person may hide in the picture, and (for the log) the best score the model gave each class that decides it, from one run of the
    /// model. The scores say how close a miss was.
    pub fn inspect(&self, picture: &[u8]) -> Result<Inspection, DetectError> {
        self.inspect_rgb(&decode(picture)?)
    }

    /// [`Detector::inspect`] for a picture already decoded (one frame of an animation).
    pub fn inspect_rgb(&self, rgb: &RgbImage) -> Result<Inspection, DetectError> {
        let flat = self.run(rgb)?;
        let found = classes::suppress(classes::decode(&flat, places(self.side), CANDIDATE_SCORE), NMS_IOU);
        let scores = self.best_of(&flat).into_iter().filter_map(|(class, score, _)| Some((*classes::LABELS.get(class)?, score))).filter(|(label, _)| classes::DECIDING.contains(label)).collect();
        Ok((classes::features(&found), scores))
    }

    /// Everything in the picture that a person may choose to hide.
    pub fn look(&self, picture: &[u8]) -> Result<Vec<Feature>, DetectError> {
        Ok(classes::features(&self.detections(picture)?))
    }
}

/// A picture as the model should see it: decoded, turned the way its file says it is meant to be viewed (a phone photo is often stored on its
/// side with a note to turn it; OpenCV, which NudeNet used, applies the note, and the model finds people less well when they lie sideways),
/// and as red, green and blue.
pub(crate) fn decode(picture: &[u8]) -> Result<RgbImage, DetectError> {
    use image::ImageDecoder;
    let bad = |e: image::ImageError| DetectError::Picture(e.to_string());
    let mut decoder = image::ImageReader::new(std::io::Cursor::new(picture)).with_guessed_format().map_err(|e| DetectError::Picture(e.to_string()))?.into_decoder().map_err(bad)?;
    let orientation = decoder.orientation().unwrap_or(image::metadata::Orientation::NoTransforms);
    let mut decoded = image::DynamicImage::from_decoder(decoder).map_err(bad)?;
    decoded.apply_orientation(orientation);
    Ok(decoded.to_rgb8())
}

/// Loads an ONNX model that takes one picture, `side` pixels square, as `[1, 3, side, side]` numbers.
pub(crate) fn load_plan(path: &Path, side: usize) -> Result<Plan, DetectError> {
    (|| -> TractResult<Plan> {
        let onnx = tract_onnx::onnx().with_ignore_output_shapes(true);
        let mut proto = onnx.proto_model_for_path(path)?;
        // The files carry shape hints for every step (like `floor(height/2 - 1/2) + 1`) that tract cannot read and does not need: the
        // input size is fixed below and it works the rest out.
        if let Some(graph) = proto.graph.as_mut() {
            graph.value_info.clear();
        }
        onnx.model_for_proto_model(&proto)?.with_input_fact(0, f32::fact([1, 3, side, side]).into())?.into_optimized()?.into_runnable()
    })()
    .map_err(|e| DetectError::Model(e.to_string()))
}

/// The picture as the model wants it: padded with black on the right and bottom to a square, shrunk to [`SIDE`], as red, green and blue
/// planes of numbers from 0 to 1.
///
/// The shrinking is plain bilinear sampling that does not average away what lies between its samples, exactly like OpenCV's default
/// `resize`, which is what NudeNet (and the pictures it was trained on) used. A smoother, "better" shrink would blur small things in a big
/// picture, which the model has never seen, and it finds them less. The padded square is not made: reading outside the picture gives black.
pub fn letterbox(picture: &RgbImage) -> Vec<f32> {
    letterbox_to(picture, SIDE)
}

/// [`letterbox`] for a model whose input is `target` pixels square.
pub fn letterbox_to(picture: &RgbImage, target: usize) -> Vec<f32> {
    let (w, h) = picture.dimensions();
    let side = w.max(h).max(1);
    let scale = side as f32 / target as f32;
    // Where output pixel `o` samples the square: the two source pixels either side of it and how far between them (OpenCV's rule: centers
    // aligned, and the first and last pixels repeated rather than blended with nothing).
    let axis = |o: usize| -> (u32, u32, f32) {
        let f = (o as f32 + 0.5) * scale - 0.5;
        let mut i = f.floor();
        let mut t = f - i;
        if i < 0.0 {
            (i, t) = (0.0, 0.0);
        }
        let last = (side - 1) as f32;
        if i >= last {
            (i, t) = (last, 0.0);
        }
        (i as u32, (i as u32 + 1).min(side - 1), t)
    };
    let get = |x: u32, y: u32, channel: usize| -> f32 {
        if x < w && y < h { picture.get_pixel(x, y).0.get(channel).copied().map_or(0.0, f32::from) } else { 0.0 }
    };
    let columns: Vec<(u32, u32, f32)> = (0..target).map(axis).collect();
    let mut planes = vec![0.0f32; 3 * target * target];
    for (y, &(y0, y1, ty)) in columns.iter().enumerate() {
        for (x, &(x0, x1, tx)) in columns.iter().enumerate() {
            for channel in 0..3 {
                let top = get(x0, y0, channel) * (1.0 - tx) + get(x1, y0, channel) * tx;
                let bottom = get(x0, y1, channel) * (1.0 - tx) + get(x1, y1, channel) * tx;
                if let Some(slot) = planes.get_mut(channel * target * target + y * target + x) {
                    *slot = (top * (1.0 - ty) + bottom * ty) / 255.0;
                }
            }
        }
    }
    planes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_picture_is_padded_to_a_square_and_scaled_to_the_models_size() {
        // A white picture twice as wide as it is tall: the top half of the square is picture, the bottom half is padding.
        let wide = RgbImage::from_pixel(40, 20, image::Rgb([255, 255, 255]));
        let planes = letterbox(&wide);
        assert_eq!(planes.len(), 3 * SIDE * SIDE);
        let red = |x: usize, y: usize| planes[y * SIDE + x];
        assert!(red(10, 10) > 0.99, "picture");
        assert!(red(10, SIDE - 10) < 0.01, "padding");
        assert!(planes.iter().all(|v| (0.0..=1.0).contains(v)));
    }

    #[test]
    fn shrinking_samples_like_opencv_and_does_not_blur_what_lies_between_samples() {
        // An exact halving (640 to 320) averages each 2x2 block, as OpenCV's bilinear does.
        let big = RgbImage::from_fn(640, 640, |x, y| image::Rgb([((x % 2) * 200) as u8, ((y % 2) * 100) as u8, 50]));
        let planes = letterbox(&big);
        assert!((planes[0] - 100.0 / 255.0).abs() < 1e-5 && (planes[SIDE * SIDE] - 50.0 / 255.0).abs() < 1e-5);
        // A one pixel black line in a white picture, six times wider than the model's input: a sample either lands on it or misses it. A smoothing
        // shrink would have turned it into a grey line everywhere.
        let mut lines = RgbImage::from_pixel(1920, 1920, image::Rgb([255, 255, 255]));
        for y in 0..1920 {
            lines.put_pixel(961, y, image::Rgb([0, 0, 0]));
        }
        let planes = letterbox(&lines);
        assert!(planes.iter().take(SIDE).all(|v| *v == 1.0 || *v < 0.6), "pure white or a clear dip, nothing in between but the blend of one sample");
        assert!(planes.iter().take(3 * SIDE * SIDE).all(|v| (0.0..=1.0).contains(v)));
        // A constant picture stays constant, and the padding is black however big the picture is.
        let flat = RgbImage::from_pixel(1000, 300, image::Rgb([200, 100, 50]));
        let planes = letterbox(&flat);
        let at = |c: usize, x: usize, y: usize| planes[c * SIDE * SIDE + y * SIDE + x];
        assert!((at(0, 100, 20) - 200.0 / 255.0).abs() < 1e-5 && (at(2, 300, 50) - 50.0 / 255.0).abs() < 1e-5);
        assert!(at(0, 100, 200) == 0.0, "below the picture is padding");
    }

    #[test]
    fn a_picture_is_decoded_and_garbage_is_refused() {
        let mut png = Vec::new();
        RgbImage::from_pixel(7, 3, image::Rgb([1, 2, 3])).write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png).unwrap();
        let decoded = decode(&png).unwrap();
        assert_eq!(decoded.dimensions(), (7, 3));
        assert!(decode(b"not a picture").is_err());
    }

    #[test]
    fn a_one_pixel_picture_does_not_break_it() {
        assert_eq!(letterbox(&RgbImage::from_pixel(1, 1, image::Rgb([9, 9, 9]))).len(), 3 * SIDE * SIDE);
    }

    /// The real model on a plain picture. Needs the model file: `CRYPTIOM_NUDENET_MODEL=/path/to/320n.onnx cargo test -p cryptiom-detect -- --ignored`.
    #[test]
    #[ignore = "needs the model file"]
    fn the_real_model_finds_nothing_in_a_plain_picture() {
        let path = std::env::var("CRYPTIOM_NUDENET_MODEL").expect("set CRYPTIOM_NUDENET_MODEL to the model file");
        let detector = Detector::load(Path::new(&path)).unwrap();
        let mut png = Vec::new();
        let sky = RgbImage::from_fn(200, 120, |x, y| image::Rgb([(x % 255) as u8, 120, (y % 255) as u8]));
        sky.write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png).unwrap();
        assert_eq!(detector.look(&png).unwrap(), vec![]);
        assert!(detector.look(b"not a picture").is_err());
    }

    /// A plain portrait photograph (the astronaut test picture, public domain): the model must see a face, which shows that the classes,
    /// the picture's colors and its scaling are all read the way the model expects, and nothing on the list of things to hide.
    /// `CRYPTIOM_NUDENET_MODEL=... CRYPTIOM_TEST_PORTRAIT=/path/astronaut.png cargo test -p cryptiom-detect -- --ignored`.
    #[test]
    #[ignore = "needs the model file and a portrait"]
    fn the_real_model_sees_a_face_in_a_portrait_and_nothing_to_hide() {
        let model = std::env::var("CRYPTIOM_NUDENET_MODEL").expect("set CRYPTIOM_NUDENET_MODEL");
        let portrait = std::fs::read(std::env::var("CRYPTIOM_TEST_PORTRAIT").expect("set CRYPTIOM_TEST_PORTRAIT")).unwrap();
        let detector = Detector::load(Path::new(&model)).unwrap();
        let found = detector.detections(&portrait).unwrap();
        let names: Vec<&str> = found.iter().map(|d| classes::LABELS[d.class]).collect();
        println!("found: {names:?}");
        assert!(names.iter().any(|n| n.starts_with("FACE_")), "no face in {names:?}");
        assert_eq!(classes::features(&found), vec![], "{names:?}");
    }
}

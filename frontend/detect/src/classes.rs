//! What the model's numbers mean: its classes, finding the boxes it is sure of, and mapping them to what a person chooses to hide.

use cryptiom_client_model::censor::Feature;

/// The model's classes, in its output order.
pub const LABELS: [&str; 18] = [
    "FEMALE_GENITALIA_COVERED",
    "FACE_FEMALE",
    "BUTTOCKS_EXPOSED",
    "FEMALE_BREAST_EXPOSED",
    "FEMALE_GENITALIA_EXPOSED",
    "MALE_BREAST_EXPOSED",
    "ANUS_EXPOSED",
    "FEET_EXPOSED",
    "BELLY_COVERED",
    "FEET_COVERED",
    "ARMPITS_COVERED",
    "ARMPITS_EXPOSED",
    "FACE_MALE",
    "BELLY_EXPOSED",
    "MALE_GENITALIA_EXPOSED",
    "ANUS_COVERED",
    "FEMALE_BREAST_COVERED",
    "BUTTOCKS_COVERED",
];

/// The classes whose scores decide what is hidden, for the log.
pub const DECIDING: [&str; 7] = ["MALE_GENITALIA_EXPOSED", "FEMALE_GENITALIA_EXPOSED", "FEMALE_BREAST_EXPOSED", "BUTTOCKS_EXPOSED", "ANUS_EXPOSED", "FEMALE_BREAST_COVERED", "BUTTOCKS_COVERED"];

/// A box is a candidate at this score (NudeNet's own).
pub const CANDIDATE_SCORE: f32 = 0.2;
/// Boxes this much on top of each other are one thing (NudeNet's own).
pub const NMS_IOU: f32 = 0.45;
/// The model's output: 4 box numbers and a score per class, for each of this many places in the picture.
pub const CLASSES: usize = LABELS.len();

/// How sure the model must be before an exposed body part counts.
pub const EXPOSED_MIN: f32 = 0.45;
/// The model is least sure of male genitals (it was trained on far fewer of them, and the 320 pixel input shrinks them to a few pixels), so
/// a lower score counts for them. It hides a few more harmless pictures, which is the safer way to be wrong.
pub const MALE_GENITALIA_MIN: f32 = 0.25;
const MALE_GENITALIA: &str = "MALE_GENITALIA_EXPOSED";
/// How sure it must be that a body part is there, under clothing, before that counts towards skimpy clothing.
pub const COVERED_MIN: f32 = 0.60;
/// How sure it must be of an uncovered belly for that to count towards skimpy clothing.
pub const BELLY_MIN: f32 = 0.45;

/// One thing the model found.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Detection {
    pub class: usize,
    pub score: f32,
    /// Centre x, centre y, width, height, in the model's 320-pixel square.
    pub bbox: [f32; 4],
}

/// The boxes in a model output laid out as `[4 + CLASSES][places]` (rows of values, one row per box number and then per class), keeping the
/// best class of each place that scores at least `min`.
pub fn decode(output: &[f32], places: usize, min: f32) -> Vec<Detection> {
    let rows = 4 + CLASSES;
    if places == 0 || output.len() < rows * places {
        return Vec::new();
    }
    let at = |row: usize, place: usize| output.get(row * places + place).copied().unwrap_or(0.0);
    let mut found = Vec::new();
    for place in 0..places {
        let (mut best, mut score) = (0usize, 0.0f32);
        for class in 0..CLASSES {
            let s = at(4 + class, place);
            if s > score {
                (best, score) = (class, s);
            }
        }
        let bbox = [at(0, place), at(1, place), at(2, place), at(3, place)];
        if score >= min {
            found.push(Detection { class: best, score, bbox });
        }
        // Male genitals are often the second guess of a place (behind thighs, belly or buttocks), where only the best class would be kept.
        if let Some(male) = LABELS.iter().position(|l| *l == MALE_GENITALIA) {
            let male_score = at(4 + male, place);
            if best != male && male_score >= min.max(MALE_GENITALIA_MIN) {
                found.push(Detection { class: male, score: male_score, bbox });
            }
        }
    }
    found
}

fn iou(a: &[f32; 4], b: &[f32; 4]) -> f32 {
    let corners = |d: &[f32; 4]| (d[0] - d[2] / 2.0, d[1] - d[3] / 2.0, d[0] + d[2] / 2.0, d[1] + d[3] / 2.0);
    let (ax0, ay0, ax1, ay1) = corners(a);
    let (bx0, by0, bx1, by1) = corners(b);
    let overlap = (ax1.min(bx1) - ax0.max(bx0)).max(0.0) * (ay1.min(by1) - ay0.max(by0)).max(0.0);
    let union = a[2] * a[3] + b[2] * b[3] - overlap;
    if union <= 0.0 { 0.0 } else { overlap / union }
}

/// The strongest of each group of boxes that mostly cover the same place (whatever their class, like the original).
pub fn non_max_suppression(mut found: Vec<Detection>, iou_limit: f32) -> Vec<Detection> {
    found.sort_by(|a, b| b.score.total_cmp(&a.score));
    let mut kept: Vec<Detection> = Vec::new();
    for d in found {
        if kept.iter().all(|k| iou(&k.bbox, &d.bbox) <= iou_limit) {
            kept.push(d);
        }
    }
    kept
}

/// [`non_max_suppression`] where male genitals are judged only against each other: a stronger box of another kind (a belly, a thigh)
/// over the same place must not remove them.
pub fn suppress(found: Vec<Detection>, iou_limit: f32) -> Vec<Detection> {
    let male = |d: &Detection| label(d) == MALE_GENITALIA;
    let (males, others): (Vec<Detection>, Vec<Detection>) = found.into_iter().partition(male);
    let mut kept = non_max_suppression(others, iou_limit);
    kept.extend(non_max_suppression(males, iou_limit));
    kept
}

fn label(d: &Detection) -> &'static str {
    LABELS.get(d.class).copied().unwrap_or("")
}

/// What a person can choose to hide that these detections show.
///
/// Exposed genitals, breasts and buttocks are what they say. Skimpy clothing is the model's reading of a lot of skin and little clothing:
/// two or more of breasts, buttocks and genitals that it is sure are there under clothing, or one of them with an uncovered belly. It is a
/// judgement and the least reliable of the four.
pub fn features(found: &[Detection]) -> Vec<Feature> {
    let has = |names: &[&str], min: f32| found.iter().any(|d| d.score >= min && names.contains(&label(d)));
    let mut out = Vec::new();
    if has(&["FEMALE_GENITALIA_EXPOSED"], EXPOSED_MIN) || has(&[MALE_GENITALIA], MALE_GENITALIA_MIN) {
        out.push(Feature::Genitals);
    }
    if has(&["FEMALE_BREAST_EXPOSED"], EXPOSED_MIN) {
        out.push(Feature::FemaleBreasts);
    }
    if has(&["BUTTOCKS_EXPOSED", "ANUS_EXPOSED"], EXPOSED_MIN) {
        out.push(Feature::ExposedButtocks);
    }
    let covered = ["FEMALE_BREAST_COVERED", "BUTTOCKS_COVERED", "FEMALE_GENITALIA_COVERED"].into_iter().filter(|n| has(&[n], COVERED_MIN)).count();
    if covered >= 2 || (covered >= 1 && has(&["BELLY_EXPOSED"], BELLY_MIN)) {
        out.push(Feature::SkimpyClothing);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An output with the given (place, class, score, box) boxes in it and nothing else.
    fn output(places: usize, boxes: &[(usize, usize, f32, [f32; 4])]) -> Vec<f32> {
        let mut o = vec![0.0; (4 + CLASSES) * places];
        for (place, class, score, b) in boxes {
            for (k, v) in b.iter().enumerate() {
                o[k * places + place] = *v;
            }
            o[(4 + class) * places + place] = *score;
        }
        o
    }

    fn class(name: &str) -> usize {
        LABELS.iter().position(|l| *l == name).unwrap()
    }

    #[test]
    fn the_labels_are_the_models_eighteen() {
        assert_eq!(LABELS.len(), 18);
        assert_eq!(class("FEMALE_BREAST_EXPOSED"), 3);
        assert_eq!(class("BUTTOCKS_COVERED"), 17);
    }

    #[test]
    fn only_places_that_score_enough_are_kept_with_their_best_class() {
        let out = output(5, &[(1, class("FACE_FEMALE"), 0.9, [10.0, 10.0, 4.0, 4.0]), (3, class("BELLY_EXPOSED"), 0.1, [1.0, 1.0, 1.0, 1.0])]);
        let found = decode(&out, 5, CANDIDATE_SCORE);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].class, found[0].score, found[0].bbox), (class("FACE_FEMALE"), 0.9, [10.0, 10.0, 4.0, 4.0]));
        assert!(decode(&out[..10], 5, 0.0).is_empty(), "a short output is nothing, not a crash");
        assert!(decode(&out, 0, 0.0).is_empty());
    }

    #[test]
    fn boxes_over_the_same_place_are_one() {
        let a = Detection { class: 3, score: 0.9, bbox: [50.0, 50.0, 20.0, 20.0] };
        let b = Detection { class: 3, score: 0.7, bbox: [51.0, 50.0, 20.0, 20.0] };
        let far = Detection { class: 2, score: 0.6, bbox: [200.0, 200.0, 20.0, 20.0] };
        let kept = non_max_suppression(vec![b, far, a], NMS_IOU);
        assert_eq!(kept, vec![a, far]);
    }

    #[test]
    fn exposed_parts_map_to_what_a_person_hides() {
        let d = |name: &str, score: f32| Detection { class: class(name), score, bbox: [0.0; 4] };
        assert_eq!(features(&[d("FEMALE_GENITALIA_EXPOSED", 0.8)]), [Feature::Genitals]);
        assert_eq!(features(&[d("MALE_GENITALIA_EXPOSED", 0.5)]), [Feature::Genitals]);
        assert_eq!(features(&[d("FEMALE_BREAST_EXPOSED", 0.6)]), [Feature::FemaleBreasts]);
        assert_eq!(features(&[d("ANUS_EXPOSED", 0.6)]), [Feature::ExposedButtocks]);
        assert_eq!(features(&[d("BUTTOCKS_EXPOSED", 0.6), d("FEMALE_BREAST_EXPOSED", 0.6)]), [Feature::FemaleBreasts, Feature::ExposedButtocks]);
        // Not sure enough, and the things that are not on the list at all.
        assert!(features(&[d("FEMALE_BREAST_EXPOSED", 0.3)]).is_empty());
        assert!(features(&[d("MALE_BREAST_EXPOSED", 0.99), d("FACE_FEMALE", 0.99), d("FEET_EXPOSED", 0.99), d("ARMPITS_EXPOSED", 0.99)]).is_empty(), "a bare male chest is not a feature");
    }

    #[test]
    fn male_genitals_count_at_a_lower_score_than_the_rest() {
        let d = |name: &str, score: f32| Detection { class: class(name), score, bbox: [0.0; 4] };
        assert_eq!(features(&[d("MALE_GENITALIA_EXPOSED", 0.3)]), [Feature::Genitals]);
        assert!(features(&[d("MALE_GENITALIA_EXPOSED", 0.22)]).is_empty(), "still not just anything");
        assert!(features(&[d("FEMALE_GENITALIA_EXPOSED", 0.3)]).is_empty(), "the others keep their score");
    }

    #[test]
    fn male_genitals_are_kept_when_they_are_a_places_second_guess_and_when_another_kind_of_box_covers_them() {
        let male = class("MALE_GENITALIA_EXPOSED");
        // A place whose best guess is buttocks (0.6) but which also scores 0.3 for male genitals.
        let mut out = output(2, &[(0, class("BUTTOCKS_EXPOSED"), 0.6, [50.0, 50.0, 20.0, 20.0])]);
        out[(4 + male) * 2] = 0.3;
        let found = decode(&out, 2, CANDIDATE_SCORE);
        assert!(found.iter().any(|d| d.class == male && d.score == 0.3), "{found:?}");
        // A stronger belly box on top of the same place does not remove it.
        let belly = Detection { class: class("BELLY_EXPOSED"), score: 0.9, bbox: [50.0, 50.0, 20.0, 20.0] };
        let genitals = Detection { class: male, score: 0.3, bbox: [50.0, 52.0, 18.0, 18.0] };
        let kept = suppress(vec![belly, genitals], NMS_IOU);
        assert!(kept.contains(&belly) && kept.contains(&genitals), "{kept:?}");
        // Two boxes of male genitals over one place are still one.
        let twice = suppress(vec![genitals, Detection { score: 0.28, ..genitals }], NMS_IOU);
        assert_eq!(twice.len(), 1);
    }

    #[test]
    fn skimpy_clothing_needs_more_than_one_covered_part() {
        let d = |name: &str, score: f32| Detection { class: class(name), score, bbox: [0.0; 4] };
        assert!(features(&[d("FEMALE_BREAST_COVERED", 0.9)]).is_empty(), "ordinary clothes");
        assert_eq!(features(&[d("FEMALE_BREAST_COVERED", 0.9), d("BUTTOCKS_COVERED", 0.7)]), [Feature::SkimpyClothing]);
        assert_eq!(features(&[d("FEMALE_BREAST_COVERED", 0.9), d("BELLY_EXPOSED", 0.6)]), [Feature::SkimpyClothing]);
        assert!(features(&[d("FEMALE_BREAST_COVERED", 0.5), d("BUTTOCKS_COVERED", 0.5)]).is_empty(), "not sure enough");
        assert!(features(&[d("BELLY_EXPOSED", 0.9)]).is_empty());
    }
}

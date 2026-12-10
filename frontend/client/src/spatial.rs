//! Where people are put around the listener. The placing itself (panning between the speakers of a layout, rendering for headphones) is the engine's
//! (`sturdy::audio` spatial voices); this is only the choice of an angle.
//!
//! Angles are degrees seen from above: 0 is straight ahead, 90 to the right, 180 behind, -90 to the left.

/// The half circle in front of the listener, from 90 degrees left to 90 right, that people are spread over.
pub const FRONT_ARC: f32 = 180.0;

/// The most a person's slice is ever wide, in degrees, however few people are in the call: one person alone is not spread over the whole front.
pub const MAX_SLICE: f32 = 15.0;

/// How far apart the middles of the slices are: the front arc shared equally (`180 / count`). This is what decides where each person is.
fn spacing(count: usize) -> f32 {
    FRONT_ARC / count.max(1) as f32
}

/// How wide a person's slice is: their share of the front arc, but never more than [`MAX_SLICE`]. People keep the places the whole arc gives them (see
/// [`auto_azimuth`]); it is only their own slice, which a stereo voice's two sides are kept inside, that is held to this.
pub fn slice_width(count: usize) -> f32 {
    spacing(count).min(MAX_SLICE)
}

/// The middle of the slice of the `index`-th of `count` people, when nobody chose where they are: the front arc is divided into `count` equal parts, one each, from the
/// left, and the person is in the middle of theirs.
pub fn auto_azimuth(index: usize, count: usize) -> f32 {
    -FRONT_ARC / 2.0 + (index.min(count.saturating_sub(1)) as f32 + 0.5) * spacing(count)
}

/// How far either side of the middle of their slice the left and the right of a stereo voice are put: a quarter of the slice, so the two sides sit inside it and
/// never on top of the neighbours'.
pub fn stereo_offset(count: usize) -> f32 {
    slice_width(count) / 4.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn people_share_the_half_circle_in_front_in_equal_slices() {
        // Where people are does not depend on how wide a slice may be: one person is straight ahead, two are 45 degrees either side, three at -60, 0 and 60.
        assert_eq!(auto_azimuth(0, 1), 0.0);
        assert_eq!((auto_azimuth(0, 2), auto_azimuth(1, 2)), (-45.0, 45.0));
        assert_eq!((auto_azimuth(0, 3), auto_azimuth(1, 3), auto_azimuth(2, 3)), (-60.0, 0.0, 60.0));
        // However many, the places are the middles of equal parts of the arc, so they fill it evenly and never leave it.
        for n in 1..=24 {
            let step = 180.0 / n as f32;
            let (first, last) = (auto_azimuth(0, n) - step / 2.0, auto_azimuth(n - 1, n) + step / 2.0);
            assert!((first + 90.0).abs() < 1e-3 && (last - 90.0).abs() < 1e-3, "{n} people fill the arc: {first}..{last}");
        }
        // A slice is never wider than 15 degrees: a few people have 15, and with many it is their share (12 or more people share 180 degrees in 15 or less).
        assert_eq!((slice_width(1), slice_width(2), slice_width(11), slice_width(12), slice_width(24)), (15.0, 15.0, 15.0, 15.0, 7.5));
        // A stereo voice's sides are a quarter of the slice either side of its middle: inside it, and no further apart than 7.5 degrees.
        assert_eq!((stereo_offset(1), stereo_offset(24)), (3.75, 1.875));
        assert!((1..=24).all(|n| stereo_offset(n) * 2.0 <= slice_width(n) / 2.0 + 1e-6));
    }
}

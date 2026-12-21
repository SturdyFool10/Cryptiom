//! Floating elements the interface lays over others the same way in many places.

use super::*;

/// A floating element laid on `corner` of `target` (its own `corner` on the target's, so it sits inside it), moved by `offset` and drawn at `z`, that takes no clicks: a badge, a ring,
/// a wash, a plate over text.
pub(super) fn overlay(target: FloatTarget, corner: AttachPoint, offset: Vec2, z: i16) -> Floating {
    let mut floating = Floating::new(target);
    floating.element_attach_point = corner;
    floating.parent_attach_point = corner;
    floating.offset = offset;
    floating.z_index = z;
    floating.capture_pointer = false;
    floating
}

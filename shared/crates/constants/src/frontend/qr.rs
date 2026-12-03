//! Constants of `cryptiom-client-qr` (frontend/qr), by the module they were in.

/// Pixels per module in the finished image, and the width of the empty border in modules.
pub const MODULE_PX: u32 = 10;
pub const QUIET_MODULES: usize = 2;
/// The drawing is made this many times larger and then averaged down.
pub const SUPERSAMPLE: u32 = 4;
/// How round the corners are, as a fraction of a module.
pub const ROUNDNESS: f32 = 0.40;
/// Cubic Bezier constant for a quarter circle.
pub const K: f32 = 0.5523;

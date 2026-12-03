//! Every named constant of the app, in one place: sizes, limits, timings, thresholds and fixed strings, grouped by the crate and module they belong to.
//!
//! A constant lives here as `cryptiom_constants::<area>::<crate>::<module>::NAME`; the module it came from re-exports it under its old name, so code that used it
//! (and paths to it from other crates) did not change. Add new constants here, with the crate they belong to, not in the module that uses them.
//!
//! This crate depends on nothing, so anything may use it.

pub mod backend;
pub mod frontend;
pub mod shared;

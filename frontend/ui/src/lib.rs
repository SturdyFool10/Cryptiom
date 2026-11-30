//! Cryptiom user interface, built on SturdyEngine 5's Clay-style immediate-mode UI.
//!
//! State and behaviour live in `cryptiom-client-model` (tested without a GPU); this crate only draws
//! it and turns clicks and keys into `Action`s.

pub mod better_blur;
mod chrome;
pub mod exec;
mod fonts;
pub mod graphics;
mod paste;
mod text_settings;
mod view;

pub use chrome::MIN_SIZE;
pub use view::{ClientView, install, wanted_cursor};

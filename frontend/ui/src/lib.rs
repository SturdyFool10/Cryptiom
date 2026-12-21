//! Cryptiom user interface, built on SturdyEngine 5's Clay-style immediate-mode UI.
//!
//! State and behaviour live in `client-model` (tested without a GPU); this crate only draws
//! it and turns clicks and keys into `Action`s.

pub use ui_base::{better_blur, exec, graphics};
use ui_base::{chrome, fonts, paste, text_settings};
mod view;

pub use chrome::MIN_SIZE;
pub use view::{ClientView, install, wanted_cursor};

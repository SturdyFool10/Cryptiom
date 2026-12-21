//! The parts of the interface that are not a screen: the window chrome's size, the fonts, the saved text and graphics settings, desktop blur, pasting and running
//! programs. The screens (`ui`) are built on them.

pub mod better_blur;
pub mod chrome;
pub mod exec;
pub mod fonts;
pub mod graphics;
pub mod paste;
pub mod text_settings;

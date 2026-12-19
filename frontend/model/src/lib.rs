//! Engine-independent client state: the app shell, the unified search and themes.
//!
//! Nothing here touches the GPU or the network, so all of it is unit-tested. `cryptiom-ui` renders it.

pub mod app;
pub mod audio;
pub mod censor;
pub mod clock;
pub mod displayed_time;
pub mod emoji;
pub mod graphics;
pub mod humantime;
pub mod isolation;
pub mod layout;
pub mod links;
pub mod members;
pub mod natural_language;
pub mod reply;
pub mod typing;
pub mod video;
pub mod search;
pub mod settings_search;
pub mod shell;
pub mod spoiler;
pub mod theme;
pub mod window;

pub use search::{Composer, Directory, Hit, HitKind, MessageIndex, Suggestion, Tag};
pub use shell::{Action, AddChoice, Destination, Effect, RailItem, RailLayout, SettingsPage, Shell};
pub use theme::{Color, Palette, Theme, ThemeSpec, ThemeStore};

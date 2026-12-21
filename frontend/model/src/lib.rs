//! Engine-independent client state: the app shell, the unified search and themes.
//!
//! Nothing here touches the GPU or the network, so all of it is unit-tested. `ui` renders it.

pub mod app;
pub mod audio;
pub use frontend_emoji as emoji;
pub use frontend_text::spoiler;
pub use frontend_text::censor;
pub use frontend_text::natural_language;
pub use frontend_text::links;
pub use frontend_text::reply;
pub use frontend_text::typing;
pub use frontend_time::humantime;
pub use frontend_time::displayed_time;
pub use frontend_time::clock;
pub mod graphics;
pub mod isolation;
pub mod layout;
pub mod members;
pub mod video;
pub mod search;
pub mod settings_search;
pub mod shell;
pub use frontend_theme as theme;
pub mod window;

pub use search::{Composer, Directory, Hit, HitKind, MessageIndex, Suggestion, Tag};
pub use shell::{Action, AddChoice, Destination, Effect, RailItem, RailLayout, SettingsPage, Shell};
pub use theme::{Color, Palette, Theme, ThemeSpec, ThemeStore};

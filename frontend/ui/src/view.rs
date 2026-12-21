//! Draws the shell: the left rail, the search dropover, the sidebar and the content area.

use std::collections::{HashMap, HashSet};

use crate::exec::{self, EventReceiver as Receiver, Sender};

use client_model::app::{AccountEntry, CallSnap, Command, Event, MessageSnap, Protection, Snapshot, clock, human_size, short, unread};

use client_model::search::{Directory, Hit, HitKind, Suggestion};

use client_model::shell::{ADD_CHOICES, Action, AddChoice, Destination, Effect, RailItem, Shell, rail_layout};

use client_model::theme::{Rgba, Theme};

mod channels;
mod nameplate;
mod console_page;
mod call_screen;

mod debug_overlay;

mod viewer;

mod videoplayer;

mod musicplayer;

mod soundpanel;

mod permcard;

mod info;

mod graphics_page;

mod settings_index;

mod composer;
mod composer_mentions;

mod emoji;

mod toasts;

mod encryption;

mod layout;

mod manage;
mod member_admin;
mod server_info;
mod notifications;

mod floating;
mod mention_plates;
mod mentionrich;

mod mentions;

mod replies;

mod applications;

mod events;

mod expressions;

mod serverprofile;

mod team;

use team::TeamEdit;

mod serversettings;

mod previews;

mod roles;

mod threads;

mod menu;

mod settings;

mod spoilers;

mod modal;

mod profile;

mod typography;

mod themes;

mod theme_editor;

use sturdy::glam::{Vec2, Vec4};

use sturdy::Key;

use sturdy::interaction::UiLayer;

use crate::text_settings;

use crate::chrome;

use icons::Icon;

use sturdy::assets::RendererTextureHandle;

use sturdy::ui_kit::AnimatedImage;

use sturdy::ui::{self, AlignX, AlignY, AttachPoint, Border, ChildAlignment, Clip, CornerRadius, Direction, ElementDesc, FloatTarget, Floating, Padding, Sizing, TextStyle, Ui};

use sturdy::widgets::{ScrollAreaState, TextEditState, TextInputStyle, ToggleState, ToggleStyle};

use constants::frontend::ui::view::RAIL_W;

use constants::frontend::ui::view::{SIDEBAR_MIN_W, SIDEBAR_W};

use constants::frontend::ui::view::CALL_BUTTON_MIN;

use constants::frontend::ui::view::ICON;

mod call_ui;
mod camera_ui;
mod conversation;
mod forms;
mod navigation;
mod platform;
mod search;
mod shell;
mod state;
mod style;
mod widgets;

#[allow(unused_imports)]
pub use self::state::*;
#[allow(unused_imports)]
pub use self::widgets::*;
use self::floating::overlay;
#[allow(unused_imports)]
pub use self::style::*;
#[allow(unused_imports)]
pub use self::platform::*;

//! The messages between the UI and the client controller, and the data the UI draws.
//!
//! The UI never talks to a server. It sends [`Command`]s and draws the latest [`Snapshot`]; a worker
//! thread owns the client and answers with [`Event`]s. Keeping this boundary plain data makes the whole
//! flow testable without a window.

use crate::search::{ChannelEntry, ConversationEntry, Directory, MessageHit, MessageIndex, PersonEntry, ServerEntry};

/// Rights on an identity server (the same bits the server uses).
pub mod team_rights {
    pub const APPROVE: u64 = 1 << 0;
    pub const ACCOUNTS: u64 = 1 << 1;
    pub const CODES: u64 = 1 << 2;
    pub const TEAM: u64 = 1 << 3;
    pub const ADMIN: u64 = 1 << 4;
    pub const ALL: u64 = (1 << 5) - 1;
    /// (bit, name) in the order they are listed.
    pub const LIST: [(u64, &str); 4] = [(APPROVE, "Approve registrations"), (ACCOUNTS, "Suspend and delete accounts"), (CODES, "Make registration codes"), (TEAM, "Manage the team and its roles")];
}

pub use cryptiom_constants::frontend::model::app::LOSS_WARNING_PERMILLE;

pub use cryptiom_constants::frontend::model::app::EXPIRY_CHOICES;

pub use cryptiom_constants::frontend::model::app::USE_CHOICES;

pub use cryptiom_constants::frontend::model::app::PREVIEW_ASK_BYTES;

pub use cryptiom_constants::frontend::model::app::VOICE_KBPS;

use cryptiom_constants::frontend::model::app::DATED_AFTER_MICROS;

pub use cryptiom_constants::frontend::model::app::REPORT_REASONS;

mod accounts;
mod crown_facing;
mod calls;
mod clock;
mod command;
mod guild_snap;
mod name_gradient;
mod messages;
pub mod perm;
mod pings;
mod reports;
mod snapshot;
mod team;

pub use self::accounts::*;
pub use self::crown_facing::CrownFacing;
pub use self::calls::*;
pub use self::clock::*;
pub use self::command::*;
pub use self::guild_snap::*;
pub use self::name_gradient::*;
pub use self::messages::*;
pub use self::pings::*;
pub use self::reports::*;
pub use self::snapshot::*;
pub use self::team::*;

#[cfg(test)]
mod tests;

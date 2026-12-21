//! The worker thread that owns the client. The UI sends [`Command`]s and gets [`Event`]s back; nothing the
//! UI does can block on the network or on key derivation.

use std::path::PathBuf;
use sturdy::sync::Mutex as AsyncMutex;
use ui::exec::{self, EventReceiver, EventSender as Sender, Receiver, Sender as CommandSender, channel, event_channel};
// The passkey crate talks over ordinary channels; these two are its ends.
use std::sync::mpsc::{Receiver as StdReceiver, Sender as StdSender};
use std::time::Duration;
use frontend_client::Client;
use shared_core::MutexExt;
use client_model::emoji;
use client_model::app::{NotifyLevel, PingKind, PingSnap, CardSnap, DeviceSnap, SafetyState, KeyedSnap, WebhookSnap, CallSnap, MemberSnap, RoleSnap, ParticipantSnap, ChannelSnap, LayoutKind, LayoutSnap, Command, DmSnap, Event, FileSnap, GuildSnap, InviteSnap, MessageSnap, DisclosureSnap, PersonSnap, Protection, ReactionSnap, ReportItemSnap, ReportSnap, SendMode, SentReportSnap, Snapshot, Status, TeamMemberSnap, TeamRoleSnap, TeamSnap, WaitingSnap, RegistrationSnap, PasskeyPolicySnap, safe_file_name};
use frontend_client::StoredMessage;
use constants::frontend::app::controller::{CALL_TICK, POLL_EVERY};
use constants::frontend::app::controller::TYPING_LOOK_EVERY;

mod commands;
mod context;
mod handlers;
mod snapshots;
mod steps;
mod util;

#[allow(unused_imports)]
pub(crate) use self::commands::*;
#[allow(unused_imports)]
pub(crate) use self::context::*;
#[allow(unused_imports)]
pub(crate) use self::snapshots::*;
#[allow(unused_imports)]
pub(crate) use self::steps::*;
#[allow(unused_imports)]
pub(crate) use self::util::*;

#[cfg(test)]
mod tests;

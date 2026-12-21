//! The client's protocol library: talks to Identity and Guild Servers.
//!
//! Runtime-agnostic and blocking: the UI calls it from a worker task, so it needs no async runtime and
//! no engine. Every connection is pinned to the server's installation key and the binding is verified
//! before anything sensitive is sent (RFC 0001 section 6.3).

pub mod call;
pub mod card;
pub mod client;
pub mod dm;
pub mod guild;
pub mod identity;
pub mod keyring;
pub mod pairing;
pub(crate) mod push;
pub mod peers;
pub mod profile;
pub mod recovery;

pub use client::applications::{ApplicationForm, ApplicationView};
pub use client::pings::{GuildPings, PingListener, PingNote, PingTick};
pub use client::reports::{Disclosure, ReportItemView, ReportView};
pub use client::{TeamView, EventView, MAX_SERVER_DESCRIPTION, MAX_SERVER_NAME, MAX_SERVER_TRAIT, MAX_SERVER_TRAITS, ServerProfile, ExpressionView, LayoutView, NewChannel, DeviceView, CallView, ChannelView, Client, GuildAdmin, RoleSpec, GuildView, InviteView, KeyedView, SafetyStatus, SafetyView, MemberView, ParticipantView, RoleView, SendMode, Update};
pub use guild::{ChannelSession, MediaGrant, Participant, ChannelSnapshot, GuildServer, GuildSession, InviteSettings, Message, Presence, MessageKind, Outgoing, Sealing, RawReport, mls_device};
pub use passkeys::{MadePasskey, PasskeyCreate, PasskeyProvider, PasskeySign, SignedPasskey};
pub use frontend_isolation::set_runner as set_task_runner;
pub use client_base::{ClientError, Result, passkeys, transport, restricted, filecache, picture, levels, spatial};
pub use client_media::{audio, media, sound, video_call};

static SHUTDOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The program is ending: a call stops at its next tick (leaving the relay, closing the microphone and the speakers), and the voice filters' jobs end. Called when the
/// engine shuts down, so that nothing of a call can outlive the window.
pub fn request_shutdown() {
    SHUTDOWN.store(true, std::sync::atomic::Ordering::Relaxed);
    frontend_isolation::shut_down();
}

/// Whether [`request_shutdown`] has been called.
pub fn shutting_down() -> bool {
    SHUTDOWN.load(std::sync::atomic::Ordering::Relaxed)
}
pub use peers::PeerKeys;
pub use profile::{ChannelEntry, DmEntry, StoredFile, StoredReaction, GuildEntry, Profile, ProfileStore, StoredMessage, StoredReport};
pub use identity::{Registration, DeviceIdentity, DmItem, IdentityServer, LoginOutcome, PasskeyStep, RegisterOptions, Tokens};
pub use transport::{PinnedTls, Response, Transport};

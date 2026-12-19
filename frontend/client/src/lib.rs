//! The client's protocol library: talks to Identity and Guild Servers.
//!
//! Runtime-agnostic and blocking: the UI calls it from a worker task, so it needs no async runtime and
//! no engine. Every connection is pinned to the server's installation key and the binding is verified
//! before anything sensitive is sent (RFC 0001 section 6.3).

pub mod audio;
pub mod call;
pub mod card;
pub mod client;
pub mod dm;
pub mod filecache;
pub mod guild;
pub mod identity;
pub mod keyring;
pub mod levels;
pub mod media;
pub mod pairing;
pub(crate) mod push;
pub mod passkeys;
pub mod peers;
pub mod picture;
pub mod profile;
pub mod recovery;
pub mod sound;
pub mod spatial;
pub mod restricted;
pub mod transport;
pub mod video_call;

pub use client::applications::{ApplicationForm, ApplicationView};
pub use client::pings::{GuildPings, PingListener, PingNote, PingTick};
pub use client::reports::{Disclosure, ReportItemView, ReportView};
pub use client::{TeamView, EventView, MAX_SERVER_DESCRIPTION, MAX_SERVER_NAME, MAX_SERVER_TRAIT, MAX_SERVER_TRAITS, ServerProfile, ExpressionView, LayoutView, NewChannel, DeviceView, CallView, ChannelView, Client, GuildAdmin, RoleSpec, GuildView, InviteView, KeyedView, SafetyStatus, SafetyView, MemberView, ParticipantView, RoleView, SendMode, Update};
pub use guild::{ChannelSession, MediaGrant, Participant, ChannelSnapshot, GuildServer, GuildSession, InviteSettings, Message, Presence, MessageKind, Outgoing, Sealing, RawReport, mls_device};
pub use passkeys::{MadePasskey, PasskeyCreate, PasskeyProvider, PasskeySign, SignedPasskey};
pub use cryptiom_isolation::set_runner as set_task_runner;

static SHUTDOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The program is ending: a call stops at its next tick (leaving the relay, closing the microphone and the speakers), and the voice filters' jobs end. Called when the
/// engine shuts down, so that nothing of a call can outlive the window.
pub fn request_shutdown() {
    SHUTDOWN.store(true, std::sync::atomic::Ordering::Relaxed);
    cryptiom_isolation::shut_down();
}

/// Whether [`request_shutdown`] has been called.
pub fn shutting_down() -> bool {
    SHUTDOWN.load(std::sync::atomic::Ordering::Relaxed)
}
pub use peers::PeerKeys;
pub use profile::{ChannelEntry, DmEntry, StoredFile, StoredReaction, GuildEntry, Profile, ProfileStore, StoredMessage, StoredReport};
pub use identity::{Registration, DeviceIdentity, DmItem, IdentityServer, LoginOutcome, PasskeyStep, RegisterOptions, Tokens};
pub use transport::{PinnedTls, Response, Transport};

use cryptiom_core::ErrorCode;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("network: {0}")]
    Network(String),
    /// The server answered with a protocol error.
    #[error("{code}: {message}")]
    Server { status: u16, code: ErrorCode, message: String },
    #[error("this is not the server we pinned: {0}")]
    WrongServer(&'static str),
    #[error("the server sent something we cannot read: {0}")]
    BadReply(String),
    #[error("{0}")]
    Local(String),
    /// The server wants a few questions answered before it considers a new account.
    #[error("this server asks some questions first")]
    ApplicationNeeded(Vec<String>),
}

impl ClientError {
    /// A sentence for the person, not the log.
    pub fn user_message(&self) -> String {
        match self {
            Self::Network(_) => "Can't reach the server. Check your connection and the server address.".into(),
            Self::WrongServer(_) => "This server is not the one you added. It may be impersonating it, so the connection was refused.".into(),
            Self::Server { code: ErrorCode::RateLimited, .. } => "Too many attempts. Wait a moment and try again.".into(),
            Self::Server { code: ErrorCode::Unauthenticated | ErrorCode::InvalidSession, .. } => "You've been signed out. Sign in again.".into(),
            Self::Server { code: ErrorCode::ClockSkew, .. } => "Your device's clock is wrong. Fix the time and try again.".into(),
            Self::Server { message, .. } if !message.is_empty() => message.clone(),
            Self::Server { .. } => "The server refused that.".into(),
            Self::Local(m) => m.clone(),
            Self::ApplicationNeeded(_) => "This server asks a few questions before it considers a new account. Answer them below and try again.".into(),
            Self::BadReply(_) => "Something went wrong talking to the server.".into(),
        }
    }
}

pub type Result<T> = std::result::Result<T, ClientError>;

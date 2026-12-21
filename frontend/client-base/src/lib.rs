//! What the rest of the client is built on: the error type, the pinned connection, the passkey seam, and the small parts of it that stand alone (restricted
//! files, the file cache, pictures, sound levels and spatial placement).

pub mod transport;
pub mod passkeys;
pub mod restricted;
pub mod filecache;
pub mod picture;
pub mod levels;
pub mod spatial;

use shared_core::ErrorCode;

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

impl ClientError {
    /// Whether the connection should be made again: the network failed, or the server no longer knows the session.
    pub fn needs_reconnect(&self) -> bool {
        matches!(
            self,
            Self::Network(_)
                | Self::Server {
                    code: ErrorCode::Unauthenticated | ErrorCode::InvalidSession,
                    ..
                }
        )
    }
}

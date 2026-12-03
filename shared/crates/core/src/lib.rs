//! Identifiers, `UtcMicros`, protocol error codes, `GuildScope`.
//!
//! RFC 0001 sections 4.3, 5.2, 5.3 and 6.4. Everything here is shared by clients and servers.

pub mod error;
pub mod head;
pub mod hex;
pub mod ids;
pub mod safe;
pub mod scope;
pub mod time;

pub use error::{ErrorCode, ProtocolError};
pub use head::Head;
pub use safe::{MutexExt, RwLockExt, array_of, be_u64, prefix, suffix};
pub use ids::{AccountRef, ChannelId, DeviceId, GuildId, InstallationId, IssuerId, MessageId, SubjectId, account_text, normalize_realm_address, parse_account_text};
pub use scope::GuildScope;
pub use time::UtcMicros;

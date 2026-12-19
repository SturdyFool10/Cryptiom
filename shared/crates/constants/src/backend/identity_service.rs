//! Constants of `cryptiom-identity-service` (backend/crates/identity-service), by the module they were in.

/// The id of every account's password credential (there is one per account).
pub const PASSWORD_CREDENTIAL_ID: &[u8] = b"password";
/// A signed-in password has this long to be completed with its passkey.
pub const MFA_TTL: i64 = 5 * 60 * 1_000_000;
/// Most sign-ins waiting for a passkey at once, so a flood of correct passwords cannot grow memory without bound.
pub const MAX_PENDING_MFA: usize = 10_000;
pub const RESERVATION_TTL: i64 = 10 * 60 * 1_000_000;
pub const TICKET_TTL: i64 = 15 * 60 * 1_000_000;
pub const ASSERTION_TTL: i64 = 5 * 60 * 1_000_000;
pub mod dm {
    /// Unread messages are kept this long.
    pub const RETENTION_MICROS: i64 = 30 * 86_400 * 1_000_000;
    /// A message that could not be relayed after this many attempts is parked for an operator.
    pub const MAX_RELAY_ATTEMPTS: u32 = 80;
    pub const OP_SEND: u8 = 20;
    pub const OP_INCOMING: u8 = 21;
}
pub mod pairing {
    pub const PAIRING_TTL_MICROS: i64 = 10 * 60 * 1_000_000;
    pub const MAX_SLOT_BYTES: usize = 256 * 1024;
}
pub mod passkeys {
    /// Most origins a server accepts, and how long an id or an origin may be.
    pub const MAX_ORIGINS: usize = 8;
    pub const MAX_NAME_CHARS: usize = 253;
    pub const KEY: &str = "passkeys.policy";
}
pub mod pings {
    /// The most pings kept for one person; the oldest go first.
    pub const KEEP_PER_ACCOUNT: usize = 500;
    /// How long a ping is kept.
    pub const KEEP_MICROS: i64 = 7 * 24 * 3600 * 1_000_000;
    /// The most pings one guild can put in a person's mailbox in a minute.
    pub const PER_GUILD_PER_MINUTE: u32 = 120;
    /// A person counts as online this long after their device last called in (it calls in at least every 30 seconds while it is running).
    pub const ONLINE_FOR_MICROS: i64 = 60 * 1_000_000;
}
pub mod registration {
    /// Most questions an application form may ask, and how long a question or an answer may be.
    pub const MAX_QUESTIONS: usize = 8;
    pub const MAX_QUESTION_CHARS: usize = 200;
    pub const MAX_ANSWER_CHARS: usize = 500;
    /// A code made with this many uses never runs out.
    pub const UNLIMITED_USES: u32 = u32::MAX;
    /// What a switch to public or approval registration asks of a newcomer when the configuration did not say: a little proof of work
    /// (a second or so on a laptop) and a daily cap per network.
    pub const DEFAULT_POW_BITS: u32 = 4;
    pub const DEFAULT_PER_PREFIX_PER_DAY: u32 = 20;
    pub const DEFAULT_MAX_PENDING: usize = 200;
    pub const MODE_KEY: &str = "registration.mode";
    pub const QUESTIONS_KEY: &str = "registration.questions";
}
pub mod certs {
    /// A computer whose certificate ran out can still sign in (with its password) for this long after, so that one that was off for months can renew it and carry on.
    /// A certificate that was revoked, or has been out of date longer than this, cannot: that computer is added again.
    pub const EXPIRED_SIGN_IN_GRACE_MICROS: i64 = 2 * 365 * 86_400 * 1_000_000;
}
pub mod team {
    pub const MAX_ROLES: usize = 50;
    pub const MAX_ROLE_NAME: usize = 32;
}

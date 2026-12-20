//! Constants of `cryptiom-guild-state` (shared/crates/guild-state), by the module they were in.

pub mod event {
    /// Most questions an application form may ask, and the longest a question or an answer may be.
    pub const MAX_QUESTIONS: usize = 10;
    pub const MAX_QUESTION_BYTES: usize = 300;
    pub const MAX_ANSWER_BYTES: usize = 3000;
    /// The longest an answer may be before it is sealed (sealed, it is longer: a nonce, a tag, and base64).
    pub const MAX_ANSWER_PLAIN: usize = 2000;
    /// The longest a nickname may be, in characters.
    pub const MAX_NICKNAME_CHARS: usize = 32;
    /// Most roles a temporary change may add or remove.
    pub const MAX_TIMED_ROLES: usize = 16;
    /// The most events of an account key log a move may carry (the whole event stays under the size cap).
    pub const MAX_MOVE_LOG: usize = 32;
    /// The longest link to the server a guild moved to (an enrollment: address, key and root certificate).
    pub const MAX_MOVE_LINK: usize = 4096;
    /// The most standby servers a guild lists.
    pub const MAX_FALLBACKS: usize = 4;
    /// Most device copies of the name key one event carries (a bigger guild is covered by several events), and most copies kept for one device.
    pub const MAX_NAME_WRAPS: usize = 48;
    pub const MAX_NAME_WRAPS_PER_DEVICE: usize = 4;
    /// The largest sealed key ring in one copy.
    pub const MAX_NAME_WRAP_BYTES: usize = 1024;
    pub const MAX_EVENT_LEN: usize = 16 * 1024;
    /// Most channels one move event may place.
    pub const MAX_CHANNEL_MOVES: usize = 500;
    /// Most channels a rotation proof may list.
    pub const MAX_ROTATIONS: usize = 1000;
}
pub mod model {
    /// Limits of a scheduled event.
    pub const MAX_EVENT_TITLE: usize = 100;
    pub const MAX_EVENT_DESCRIPTION: usize = 1000;
    pub const MAX_EVENTS: usize = 100;
    /// Longest an expression's name may be.
    pub const MAX_EXPRESSION_NAME: usize = 32;
    pub const MAX_WEBHOOK_NAME: usize = 80;
}
pub mod channel {
    /// The shortest a channel's messages may be set to live, in seconds (a channel whose messages expire).
    pub const EXPIRE_MIN_SECS: u32 = 60;
    /// A channel's messages must be set to live for less than this long: six months, counted as 30-day months.
    pub const EXPIRE_LIMIT_SECS: u32 = 6 * 30 * 24 * 3600;
}
pub mod state {
    /// The longest a timeout or other temporary change may run (as on Discord).
    pub const MAX_TIMED_MICROS: i64 = 28 * 24 * 3600 * 1_000_000;
    pub const MAX_TIMED_PER_MEMBER: usize = 8;
}

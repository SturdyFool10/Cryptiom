//! Reports of messages, as moderators and reporters see them.


/// One reported message, as the moderator's own checks found it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportItemSnap {
    /// Hex message id, the same id the message has in its channel.
    pub message: String,
    pub channel_name: String,
    pub sender: String,
    pub sender_name: String,
    /// Unix microseconds, when the server accepted it.
    pub at: i64,
    pub text: Option<String>,
    /// True when the original sender's signature was verified through the chain of trust.
    pub verified: bool,
    /// Every check: its name, whether it passed, and why not.
    pub checks: Vec<(String, bool, Option<String>)>,
    pub statement: Option<String>,
}

/// A report addressed to you, with everything in it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportSnap {
    pub id: String,
    pub guild: String,
    pub guild_name: String,
    pub reporter: String,
    pub reporter_name: String,
    pub reporter_verified: bool,
    /// Unix microseconds.
    pub at: i64,
    pub reason: String,
    pub note: Option<String>,
    pub reported: Vec<ReportItemSnap>,
    pub context: Vec<ReportItemSnap>,
    pub openable: bool,
}

/// A report you sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SentReportSnap {
    pub guild_name: String,
    pub channel_name: String,
    /// Unix microseconds.
    pub at: i64,
    pub reason: String,
    pub note: String,
    pub message: String,
    pub sender_name: String,
    pub preview: String,
}

/// A message made visible by a report, and how far it can be trusted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DisclosureSnap {
    /// Green: the original sender's signature was verified. Otherwise red.
    pub verified: bool,
    /// Why it is not verified.
    pub detail: String,
    pub reporter: String,
}

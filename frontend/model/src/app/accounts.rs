//! Computers, passkeys and pairing, as the window shows them.

use super::*;

/// One computer of this account.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceSnap {
    pub id: String,
    pub this_computer: bool,
    /// Unix seconds.
    pub added_at: i64,
    pub revoked: bool,
}

impl DeviceSnap {
    /// "This computer", or "Another computer, added 3 days ago", with "(revoked)" when it has been stopped.
    pub fn describe(&self, now: i64) -> String {
        if self.this_computer {
            return "This computer".into();
        }
        let age = duration_words((now - self.added_at).max(0));
        format!("Another computer, added {age} ago{}", if self.revoked { " (revoked)" } else { "" })
    }
}

/// The text of the recovery-codes file: one code per line, nothing else, so it pastes cleanly into a password manager.
pub fn recovery_file_text(codes: &[String]) -> String {
    let mut out = codes.join("\n");
    out.push('\n');
    out
}

/// How an account's passkey is reached, when signing in on a new computer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PasskeyChoice {
    /// The account has no passkey.
    #[default]
    None,
    /// A security key.
    Key,
    /// A phone, by QR code.
    Phone,
}

/// Adding another computer to this account, as the existing computer sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairingUpdate {
    /// Type this on the other computer.
    Code(String),
    Done(String),
    Failed(String),
}

/// What a passkey ceremony needs the person to see or do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasskeyUpdate {
    /// Words for the person (touch the key, approve on the phone...).
    Message(String),
    /// Show this text as a QR code for a phone to scan.
    Qr { url: String },
    /// Take the QR code away (the phone was found).
    HideQr,
    /// The key wants its PIN: answer with `Command::PasskeyPin`.
    NeedPin,
    /// Finished; the text says what happened.
    Done(String),
    /// Did not work; the text says why and what to try.
    Failed(String),
}

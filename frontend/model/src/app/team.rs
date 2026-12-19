//! The identity server's team and its registration rules, as the window shows them.

use super::*;

/// The team that runs the identity server this account is on, as far as this account may see it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TeamSnap {
    pub owner: bool,
    pub rights: u64,
    pub roles: Vec<TeamRoleSnap>,
    pub members: Vec<TeamMemberSnap>,
    /// Registrations waiting for approval.
    pub pending: Vec<WaitingSnap>,
    /// How people may register now; only for those who make codes.
    pub registration: Option<RegistrationSnap>,
    /// Whether passkeys are on for this server, and for what; only for those who run the team.
    pub passkeys: Option<PasskeyPolicySnap>,
    /// The registration code made last (shown once).
    pub code: Option<String>,
    /// One page of the accounts on the server (for those who manage accounts), how many match what was searched for, what was searched for and from where.
    pub users: Vec<UserSnap>,
    pub users_total: u64,
    pub users_query: String,
    pub users_offset: u64,
}

/// How many accounts a page of the team's list holds.
pub const USERS_PAGE: u64 = 25;

/// An account on the identity server, as the team's list shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserSnap {
    pub account: String,
    pub name: String,
    /// `active`, `suspended`, `deleted` or `pending`.
    pub status: String,
    /// When it registered, in Unix microseconds.
    pub created_micros: i64,
    pub is_owner: bool,
    pub is_me: bool,
}

/// Whether an identity server lets people use passkeys, and for which domain. `suggested_*` is what to offer when they are turned on: the domain of the
/// server's own address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PasskeyPolicySnap {
    pub enabled: bool,
    pub rp_id: String,
    pub origins: Vec<String>,
    pub suggested_id: String,
    pub suggested_origin: String,
}

/// A registration waiting for approval, with what the person answered on the application form.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WaitingSnap {
    pub account: String,
    pub name: String,
    pub answers: Vec<String>,
}

/// How an identity server lets people register: `invite-only`, `public` (no code, no approval) or `approval`, and the application form's
/// questions (none means no form).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegistrationSnap {
    pub mode: String,
    pub questions: Vec<String>,
}

impl TeamSnap {
    pub fn can(&self, right: u64) -> bool {
        self.owner || self.rights & (right | team_rights::ADMIN) != 0
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TeamRoleSnap {
    pub id: String,
    pub name: String,
    pub rights: u64,
    pub rank: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TeamMemberSnap {
    pub account: String,
    pub name: String,
    pub roles: Vec<String>,
}

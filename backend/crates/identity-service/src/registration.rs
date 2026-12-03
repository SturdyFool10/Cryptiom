//! How people may register, which the team can change while the server runs, and the optional application form.
//!
//! The configuration file says how a server starts. The team can then switch it between invite-only (a code), public (anyone, no code and
//! no approval; a small proof of work and a daily cap per network keep bots out) and approval (anyone may ask, and someone on the team
//! lets them in). Approval can come with a short form: up to a handful of questions the applicant answers, which the team reads
//! next to the request. With no questions there is no form.

use super::*;

pub use cryptiom_constants::backend::identity_service::registration::MAX_QUESTIONS;
pub use cryptiom_constants::backend::identity_service::registration::MAX_QUESTION_CHARS;
pub use cryptiom_constants::backend::identity_service::registration::MAX_ANSWER_CHARS;

pub use cryptiom_constants::backend::identity_service::registration::UNLIMITED_USES;

use cryptiom_constants::backend::identity_service::registration::DEFAULT_POW_BITS;
const DEFAULT_POW_PARAMS: Argon2Params = Argon2Params { memory_kib: 64 * 1024, iterations: 2, parallelism: 1 };
use cryptiom_constants::backend::identity_service::registration::DEFAULT_PER_PREFIX_PER_DAY;
use cryptiom_constants::backend::identity_service::registration::DEFAULT_MAX_PENDING;

use cryptiom_constants::backend::identity_service::registration::MODE_KEY;
use cryptiom_constants::backend::identity_service::registration::QUESTIONS_KEY;

/// How new accounts get in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Only with a code the team made.
    InviteOnly,
    /// Anyone, with no code and no approval.
    Public,
    /// Anyone may ask; the team lets them in.
    Approval,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::InviteOnly => "invite-only",
            Mode::Public => "public",
            Mode::Approval => "approval",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "invite-only" => Some(Mode::InviteOnly),
            "public" | "open" => Some(Mode::Public),
            "approval" => Some(Mode::Approval),
            _ => None,
        }
    }
}

/// A registration waiting for the team.
pub struct Waiting {
    pub account: AccountRef,
    pub handle: String,
    pub at: UtcMicros,
    /// What the person answered to the application form, in the order the questions were asked (empty without a form).
    pub answers: Vec<String>,
}

pub(crate) fn answers_key(account: &AccountRef) -> String {
    format!("application.{}", cryptiom_core::hex::encode(account.subject.as_bytes()))
}

fn split_lines(raw: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(raw).split('\n').map(str::to_owned).collect()
}

impl<S: IdentityStore> IdentityService<S> {
    /// The rules in force now: what the team last chose, or else what the configuration says.
    pub fn registration_policy(&self) -> Result<RegistrationPolicy, ProtocolError> {
        let Some(mode) = self.store.setting(MODE_KEY).map_err(store_err)?.and_then(|m| Mode::parse(&String::from_utf8_lossy(&m))) else { return Ok(self.cfg.policy.clone()) };
        // The configuration's proof of work and caps carry over; a server configured as invite-only has none, so it gets the defaults.
        let (pow_bits, pow_params, per_prefix_per_day, max_pending) = match &self.cfg.policy {
            RegistrationPolicy::Open { pow_bits, pow_params, per_prefix_per_day } => (*pow_bits, *pow_params, *per_prefix_per_day, DEFAULT_MAX_PENDING),
            RegistrationPolicy::Approval { pow_bits, pow_params, per_prefix_per_day, max_pending } => (*pow_bits, *pow_params, *per_prefix_per_day, *max_pending),
            RegistrationPolicy::InviteOnly => (DEFAULT_POW_BITS, DEFAULT_POW_PARAMS, DEFAULT_PER_PREFIX_PER_DAY, DEFAULT_MAX_PENDING),
        };
        Ok(match mode {
            Mode::InviteOnly => RegistrationPolicy::InviteOnly,
            Mode::Public => RegistrationPolicy::Open { pow_bits, pow_params, per_prefix_per_day },
            Mode::Approval => RegistrationPolicy::Approval { pow_bits, pow_params, per_prefix_per_day, max_pending },
        })
    }

    /// The questions of the application form (none means no form). Only asked when registration needs approval.
    pub fn application_questions(&self) -> Result<Vec<String>, ProtocolError> {
        Ok(self.store.setting(QUESTIONS_KEY).map_err(store_err)?.map(|q| split_lines(&q)).unwrap_or_default())
    }

    /// Whether `answers` fit the form: one non-blank answer per question, or nothing at all when there is no form.
    pub(crate) fn check_application(&self, answers: &[String]) -> Result<(), ProtocolError> {
        let questions = self.application_questions()?;
        if answers.len() != questions.len() {
            return Err(perr(ErrorCode::Forbidden, "this server asks a few questions before it considers a new account: answer all of them"));
        }
        if answers.iter().any(|a| a.trim().is_empty()) {
            return Err(perr(ErrorCode::Forbidden, "every question on the application needs an answer"));
        }
        if answers.iter().any(|a| a.chars().count() > MAX_ANSWER_CHARS || a.chars().any(char::is_control)) {
            return Err(perr(ErrorCode::Forbidden, "an answer is too long (500 characters at most) or has characters that cannot be shown"));
        }
        Ok(())
    }

    /// How people may register now, and the form's questions. Needs the right to make codes.
    pub fn team_registration(&self, token: &Token) -> Result<(Mode, Vec<String>), ProtocolError> {
        self.team_caller(token, team::perm::MANAGE_INVITES)?;
        let mode = match self.registration_policy()? {
            RegistrationPolicy::InviteOnly => Mode::InviteOnly,
            RegistrationPolicy::Open { .. } => Mode::Public,
            RegistrationPolicy::Approval { .. } => Mode::Approval,
        };
        Ok((mode, self.application_questions()?))
    }

    /// Changes how people may register, and the application form (blank questions are dropped; none means no form). Opening the server
    /// to everyone changes who can come in, so it takes the right to run the team, not just to make codes.
    pub fn team_set_registration(&self, token: &Token, mode: Mode, questions: &[String]) -> Result<(), ProtocolError> {
        self.team_caller(token, team::perm::MANAGE_TEAM)?;
        let questions: Vec<String> = questions.iter().map(|q| q.trim().to_owned()).filter(|q| !q.is_empty()).collect();
        if questions.len() > MAX_QUESTIONS || questions.iter().any(|q| q.chars().count() > MAX_QUESTION_CHARS || q.chars().any(char::is_control)) {
            return Err(perr(ErrorCode::Forbidden, "an application asks up to 8 questions of up to 200 characters each"));
        }
        self.store.set_setting(MODE_KEY, Some(mode.as_str().as_bytes())).map_err(store_err)?;
        let joined = questions.join("\n");
        self.store.set_setting(QUESTIONS_KEY, (!questions.is_empty()).then_some(joined.as_bytes())).map_err(store_err)
    }

    /// The registrations waiting for an admin, with their answers.
    pub fn team_pending(&self, token: &Token) -> Result<Vec<Waiting>, ProtocolError> {
        self.team_caller(token, team::perm::APPROVE_REGISTRATIONS)?;
        self.pending_registrations()?
            .into_iter()
            .map(|(account, handle, at)| Ok(Waiting { answers: self.store.setting(&answers_key(&account)).map_err(store_err)?.map(|a| split_lines(&a)).unwrap_or_default(), account, handle, at }))
            .collect()
    }
}

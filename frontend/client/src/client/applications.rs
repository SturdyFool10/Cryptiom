//! Applying to join a server whose invite needs approval, and reviewing the applications to a server of yours.
//!
//! An applicant answers the server's questions; the request sits in the guild's log until someone who may admit members accepts or turns it
//! down. The applicant's client looks again from time to time and finishes joining once accepted. The answers are part of the log, so the
//! guild's server can read them; the form says so.

use std::time::Instant;

use super::*;
use crate::profile::StoredApplication;

use cryptiom_constants::frontend::client::client::applications::LOOK_AGAIN;

/// What an applicant is asked before they can apply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationForm {
    pub guild_name: String,
    /// What the server says about itself, for the applicant to read.
    pub description: String,
    pub traits: Vec<String>,
    pub questions: Vec<String>,
}

/// One application waiting for review.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationView {
    /// Hex account id.
    pub account: String,
    pub name: String,
    pub answers: Vec<String>,
}

/// What looking at a waiting application found.
enum Verdict {
    Waiting,
    Accepted(u64),
    TurnedDown,
}

impl Client {
    /// For an invite that needs approval: the server's name and questions. `None` when the invite lets people straight in.
    pub fn application_form(&mut self, link: &str) -> Result<Option<ApplicationForm>> {
        let invite_links::Resolved { parsed, server, name, .. } = resolve_invite(link, false)?;
        if self.guilds.iter().any(|g| g.id == parsed.guild) {
            return Err(local("you are already in that guild"));
        }
        let (mut conn, session) = self.connect_guild(&server)?;
        let state = conn.state(&session, &parsed.guild, &mut self.ident, &mut self.peers)?;
        if !state.invite(&parsed.invite_id).is_some_and(|r| r.invite.requires_approval) {
            return Ok(None);
        }
        let about = meta_profile(state.meta());
        Ok(Some(ApplicationForm { guild_name: name.unwrap_or_else(|| meta_name(state.meta())), description: about.description, traits: about.traits, questions: state.application_questions().to_vec() }))
    }

    /// Sends an application with the answers, one per question, and keeps it until it is answered.
    pub fn apply(&mut self, link: &str, answers: Vec<String>) -> Result<()> {
        let resolved = resolve_invite(link, false)?;
        let (parsed, server) = (resolved.parsed.clone(), resolved.server.clone());
        let (mut conn, session) = self.connect_guild(&server)?;
        let state = conn.state(&session, &parsed.guild, &mut self.ident, &mut self.peers)?;
        // The answers are sealed to the people who review applications; the guild's server stores them without being able to read them.
        let (answers, wraps) = self.seal_answers(&state, answers)?;
        conn.request_join(&session, &self.me, &parsed, &state, answers, wraps)?;
        let guild = hex(parsed.guild.as_bytes());
        self.profile.applications.retain(|a| a.guild != guild);
        self.profile.applications.push(StoredApplication { link: resolved.stable_link(), guild, name: resolved.name.clone().unwrap_or_else(|| meta_name(state.meta())) });
        self.save()
    }

    /// Servers you applied to and have not heard back from, by name.
    pub fn waiting_applications(&self) -> Vec<String> {
        self.profile.applications.iter().map(|a| a.name.clone()).collect()
    }

    /// Like [`check_applications`](Self::check_applications), without waiting for the usual interval.
    pub fn recheck_applications(&mut self) -> Result<Vec<GuildId>> {
        self.applications_checked = None;
        self.check_applications()
    }

    /// Looks again at the applications you are waiting on: finishes joining where you were accepted, and says so where you were not.
    /// Returns the guilds you have joined.
    pub fn check_applications(&mut self) -> Result<Vec<GuildId>> {
        if self.profile.applications.is_empty() || self.applications_checked.is_some_and(|t| t.elapsed() < LOOK_AGAIN) {
            return Ok(vec![]);
        }
        self.applications_checked = Some(Instant::now());
        let mut joined = Vec::new();
        for app in self.profile.applications.clone() {
            match self.look_at_application(&app) {
                Ok(Verdict::Waiting) => {}
                Ok(Verdict::Accepted(seq)) => {
                    self.profile.applications.retain(|a| a.guild != app.guild);
                    let (invite, server, _) = parse_share_link(&app.link).map_err(local)?;
                    let parsed = parse_link(&invite).map_err(|_| local("the invite is damaged"))?;
                    let (conn, session) = self.connect_guild(&server)?;
                    let guild = self.enter_guild(conn, session, parsed.guild, server, seq, NameRing::new(parsed.guild))?;
                    self.notices.push(format!("You are in: {} accepted your application.", app.name));
                    joined.push(guild);
                }
                Ok(Verdict::TurnedDown) => {
                    self.profile.applications.retain(|a| a.guild != app.guild);
                    self.notices.push(format!("{} did not accept your application.", app.name));
                    self.save()?;
                }
                // The server may be unreachable for a while; try again next time.
                Err(_) => {}
            }
        }
        Ok(joined)
    }

    fn look_at_application(&mut self, app: &StoredApplication) -> Result<Verdict> {
        let (invite, server, _) = parse_share_link(&app.link).map_err(local)?;
        let parsed = parse_link(&invite).map_err(|_| local("the invite is damaged"))?;
        let (mut conn, session) = self.connect_guild(&server)?;
        let state = conn.state(&session, &parsed.guild, &mut self.ident, &mut self.peers)?;
        let me = self.me.account;
        if state.is_member(&me) {
            let seq = state.admissions().iter().rev().find(|a| a.account == me).map_or(state.head().seq, |a| a.seq);
            return Ok(Verdict::Accepted(seq));
        }
        Ok(if state.applications().any(|(a, _, _)| *a == me) { Verdict::Waiting } else { Verdict::TurnedDown })
    }

    /// Sets the questions people answer when they apply (none turns the form off).
    pub fn set_application_questions(&mut self, guild: &GuildId, questions: Vec<String>) -> Result<()> {
        let questions = questions.into_iter().map(|q| q.trim().to_owned()).filter(|q| !q.is_empty()).collect();
        self.guild_event(guild, EventBody::ApplicationForm { questions })
    }

    /// Lets an applicant in.
    pub fn accept_application(&mut self, guild: &GuildId, member: &str) -> Result<()> {
        let target = Self::account_from_hex(member)?;
        let gi = self.index(guild)?;
        let invite = self.with_conn(gi, |conn, session, c| Ok(conn.state(session, guild, &mut c.ident, &mut c.peers)?.applications().find(|(a, _, _)| **a == target).map(|(_, i, _)| *i)))?;
        self.guild_event(guild, EventBody::AdmissionApprove { target, invite_id: invite })
    }

    /// Turns an applicant down; they may apply again.
    pub fn reject_application(&mut self, guild: &GuildId, member: &str) -> Result<()> {
        let target = Self::account_from_hex(member)?;
        self.guild_event(guild, EventBody::JoinReject { target })
    }
}

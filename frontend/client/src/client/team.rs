//! The identity server's team: who runs it and what each may do.

use super::*;

/// How many users a page of the team's list holds.
pub use cryptiom_client_model::app::USERS_PAGE as TEAM_USERS_PAGE;

impl Client {
    // ---- the identity server's team ----

    pub fn team(&self) -> Option<&TeamView> {
        self.team.as_ref()
    }

    /// True once, if this account was the first on its server (so it is the owner), for the welcome the app shows.
    pub fn take_owner_welcome(&mut self) -> bool {
        std::mem::take(&mut self.owner_welcome)
    }

    /// Asks the identity server what this account may do, and (if it may manage anything) who is on the team and who waits.
    pub fn refresh_team(&mut self) -> Result<()> {
        let access = self.fresh_access()?;
        let (owner, rights) = self.ident.team_me(&access)?;
        if !owner && rights == 0 {
            self.team = None;
            return Ok(());
        }
        let (code, query, offset) = self.team.take().map_or((None, String::new(), 0), |t| (t.code, t.users_query, t.users_offset));
        let mut view = TeamView { owner, rights, code, users_query: query, users_offset: offset, ..Default::default() };
        let can = |bit: u64| owner || rights & (bit | 1 << 4) != 0;
        if can(1 << 3) {
            let (roles, members) = self.ident.team_list(&access)?;
            view.roles = roles.into_iter().map(|(id, name, r, rank)| (hex(&id), name, r, rank)).collect();
            view.members = members.into_iter().map(|(a, name, held)| (a, name, held.iter().map(|h| hex(h)).collect())).collect();
        }
        if can(1 << 1) {
            self.load_users(&access, &mut view)?;
        }
        if can(1 << 0) {
            let waiting = self.ident.team_pending(&access)?;
            view.pending = waiting.into_iter().map(|(a, h, answers)| (hex(&[a.issuer.as_bytes().as_slice(), a.subject.as_bytes().as_slice()].concat()), h, answers)).collect();
        }
        if can(1 << 2) {
            view.registration = Some(self.ident.team_registration(&access)?);
        }
        if can(1 << 3) {
            view.passkeys = Some(self.ident.team_passkeys(&access)?);
        }
        self.team = Some(view);
        Ok(())
    }

    /// The page of users the view asks for (what was searched for, and from where).
    fn load_users(&mut self, access: &str, view: &mut TeamView) -> Result<()> {
        let me = self.me.account;
        let (total, rows) = self.ident.team_users(access, &view.users_query, "", view.users_offset, TEAM_USERS_PAGE)?;
        view.users_total = total;
        view.users = rows
            .into_iter()
            .map(|(a, name, status, created, is_owner)| UserView { account: hex(&[a.issuer.as_bytes().as_slice(), a.subject.as_bytes().as_slice()].concat()), name, status, created_micros: created, is_owner, is_me: a == me })
            .collect();
        Ok(())
    }

    /// Looks at the list of users again: for names containing `query` (nothing: everyone), from the `offset`th.
    pub fn team_users(&mut self, query: &str, offset: u64) -> Result<()> {
        if let Some(t) = &mut self.team {
            t.users_query = query.trim().to_owned();
            t.users_offset = offset;
        }
        self.refresh_team()
    }

    /// Hands the identity server to another account (a username or account id). Only the owner can; the owner cannot end their account before.
    pub fn team_transfer_owner(&mut self, who: &str) -> Result<()> {
        let access = self.fresh_access()?;
        let account = self.team_account(&access, who)?;
        self.ident.team_transfer_owner(&access, account)?;
        self.refresh_team()
    }

    /// Makes a registration code good for `days` days and `uses` uses; it is kept for the screen to show once.
    pub fn team_make_code(&mut self, days: u32, uses: u32) -> Result<()> {
        let access = self.fresh_access()?;
        let code = self.ident.team_invite(&access, days, uses)?;
        self.refresh_team()?;
        if let Some(t) = &mut self.team {
            t.code = Some(code);
        }
        Ok(())
    }

    /// Changes how people may register (`invite-only`, `public` or `approval`) and the application form (no questions: no form).
    pub fn team_set_registration(&mut self, mode: &str, questions: &[String]) -> Result<()> {
        let access = self.fresh_access()?;
        self.ident.team_set_registration(&access, mode, questions)?;
        self.refresh_team()
    }

    /// Turns passkeys on or off for this server, or changes their relying-party id and accepted origins.
    pub fn team_set_passkeys(&mut self, enabled: bool, rp_id: &str, origins: &[String]) -> Result<()> {
        let access = self.fresh_access()?;
        self.ident.team_set_passkeys(&access, enabled, rp_id, origins)?;
        self.refresh_team()
    }

    /// `suspend`, `unsuspend`, `delete`, `approve` or `reject`, on an account given as hex or as a username.
    pub fn team_act(&mut self, who: &str, action: &str) -> Result<()> {
        let access = self.fresh_access()?;
        let account = self.team_account(&access, who)?;
        self.ident.team_act(&access, account, action)?;
        self.refresh_team()
    }

    pub fn team_save_role(&mut self, id: Option<&str>, name: &str, rights: u64, rank: u32) -> Result<()> {
        let access = self.fresh_access()?;
        let id = id.filter(|s| !s.is_empty()).map(unhex::<16>).transpose()?;
        self.ident.team_save_role(&access, id, name, rights, rank)?;
        self.refresh_team()
    }

    pub fn team_remove_role(&mut self, id: &str) -> Result<()> {
        let access = self.fresh_access()?;
        self.ident.team_remove_role(&access, &unhex::<16>(id)?)?;
        self.refresh_team()
    }

    /// Gives a role to, or takes it from, someone named by username or account.
    pub fn team_assign(&mut self, who: &str, role: &str, on: bool) -> Result<()> {
        let access = self.fresh_access()?;
        let account = self.team_account(&access, who)?;
        self.ident.team_assign(&access, account, &unhex::<16>(role)?, on)?;
        self.refresh_team()
    }

    pub(super) fn team_account(&mut self, access: &str, who: &str) -> Result<AccountRef> {
        let who = who.trim();
        if who.len() == 64 && who.chars().all(|c| c.is_ascii_hexdigit()) {
            return Self::account_from_hex(who);
        }
        self.ident.lookup(access, &who.to_lowercase())
    }
}

//! Who is on the server, and ending an account: your own (with your password), or someone else's (by the team), and handing the server to someone else first.
//!
//! Ending an account takes away everything the server holds for it that is not public (see `IdentityStore::purge_account`), ends its sessions, and frees its name. Its key log
//! stays: guilds check what the account signed against it. The account is then inactive to every guild server that asks, so its computers are let go of everywhere. The
//! server's owner cannot end their own account: they hand the server to someone else first.

use super::*;

/// One account on the server, as the team's list shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserRow {
    pub account: AccountRef,
    pub handle: String,
    pub status: AccountStatus,
    pub created_at: UtcMicros,
    /// The one who owns the server.
    pub owner: bool,
}

/// The most rows a page of the list holds.
pub const MAX_USER_PAGE: u64 = 100;
/// The longest text searched for.
const MAX_QUERY_CHARS: usize = 64;

impl<S: IdentityStore> IdentityService<S> {
    /// A page of the accounts on this server, newest first, narrowed to those whose name contains `query` and, if given, to one state. For those who may manage accounts.
    pub fn team_users(&self, token: &Token, query: &str, status: Option<AccountStatus>, offset: u64, limit: u64) -> Result<(Vec<UserRow>, u64), ProtocolError> {
        self.team_caller(token, team::perm::MANAGE_ACCOUNTS)?;
        let query = query.trim();
        if query.chars().count() > MAX_QUERY_CHARS {
            return Err(perr(ErrorCode::Forbidden, "that is too long to search for"));
        }
        let (records, total) = self.store.accounts_page(&self.issuer, query, status, offset, limit.clamp(1, MAX_USER_PAGE)).map_err(store_err)?;
        let owner = self.store.team_owner(&self.issuer).map_err(store_err)?;
        let rows = records.into_iter().map(|r| UserRow { account: AccountRef::new(self.issuer, r.subject), owner: owner.is_some_and(|o| o.subject == r.subject), handle: r.handle, status: r.status, created_at: r.created_at }).collect();
        Ok((rows, total))
    }

    /// Ends the signed-in account for good. The password is asked for again, so a stolen session cannot do it. The server's owner cannot: they give the server to someone
    /// else first (`team_transfer_owner`).
    pub fn delete_own_account(&self, access: &Token, current: &[u8; 32]) -> Result<(), ProtocolError> {
        let info = self.authenticate(access)?;
        self.rate(5, cryptiom_core::prefix(&sha256(info.account.subject.as_bytes())), Limit::new(10, 600, 10))?;
        if self.store.team_owner(&self.issuer).map_err(store_err)? == Some(info.account) {
            return Err(perr(ErrorCode::Forbidden, "you own this server: hand it to someone else before you end your account"));
        }
        let creds = self.store.credentials(&info.account).map_err(store_err)?;
        if let Some(password) = creds.iter().find(|c| c.kind == CredentialKind::Password) {
            let ok = StoredPassword::from_bytes(&password.data).and_then(|s| s.verify(current)).map_err(|e| perr(ErrorCode::Forbidden, &format!("the stored password cannot be read: {e}")))?;
            if !ok {
                return Err(perr(ErrorCode::Unauthenticated, "the password is wrong"));
            }
        }
        self.delete(&info.account)
    }

    /// Hands the server to another account: only the owner may, and only to an active account that is not their own. One step: the server never has two owners or none.
    pub fn team_transfer_owner(&self, token: &Token, target: &AccountRef) -> Result<(), ProtocolError> {
        let who = self.authenticate(token)?.account;
        if self.store.team_owner(&self.issuer).map_err(store_err)? != Some(who) {
            return Err(perr(ErrorCode::Forbidden, "only the owner can hand the server to someone else"));
        }
        if *target == who || target.issuer != self.issuer {
            return Err(perr(ErrorCode::Forbidden, "choose another account on this server"));
        }
        match self.store.account(&target.issuer, &target.subject).map_err(store_err)? {
            Some(r) if r.status == AccountStatus::Active => {}
            _ => return Err(perr(ErrorCode::Forbidden, "the server can be handed only to an account that is active")),
        }
        if !self.store.team_transfer_owner(&self.issuer, &who, target).map_err(store_err)? {
            return Err(perr(ErrorCode::StateConflict, "the server changed hands at the same moment; look again"));
        }
        Ok(())
    }

    /// For the operator, who can reach the server but not the owner (gone, or locked out): hands the server to an active account of this server, whoever owns it now.
    pub fn operator_transfer_owner(&self, to: &AccountRef) -> Result<(), ProtocolError> {
        match self.store.account(&to.issuer, &to.subject).map_err(store_err)? {
            Some(r) if r.status == AccountStatus::Active && to.issuer == self.issuer => {}
            _ => return Err(perr(ErrorCode::Forbidden, "the server can be handed only to an active account of this server")),
        }
        let from = self.store.team_owner(&self.issuer).map_err(store_err)?.ok_or_else(|| perr(ErrorCode::NotFound, "this server has no owner to replace"))?;
        if !self.store.team_transfer_owner(&self.issuer, &from, to).map_err(store_err)? {
            return Err(perr(ErrorCode::StateConflict, "the server changed hands at the same moment; look again"));
        }
        Ok(())
    }
}

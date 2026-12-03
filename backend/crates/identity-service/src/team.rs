//! The team that runs an identity server: its owner, roles and what each role may do.
//!
//! The first account to register is the owner and can do everything; nobody can act on the owner. Everyone else on the team holds
//! roles. A role has a rank (its position) and a set of rights; a person's rank is their highest role's. You may only act on people
//! who rank below you, only hand out roles that rank below you, and only hand out rights you hold yourself. As with the operator's
//! socket, the team can suspend, delete, approve and invite: there is no right to read anything, replace a credential, or touch a key.

use super::*;

/// Rights on an identity server.
pub mod perm {
    /// Admit or turn down accounts waiting in the approval queue.
    pub const APPROVE_REGISTRATIONS: u64 = 1 << 0;
    /// Suspend, restore and delete accounts.
    pub const MANAGE_ACCOUNTS: u64 = 1 << 1;
    /// Make codes that let people register.
    pub const MANAGE_INVITES: u64 = 1 << 2;
    /// Make and change roles, and give them to people.
    pub const MANAGE_TEAM: u64 = 1 << 3;
    /// Everything below the owner's rank.
    pub const ADMINISTRATOR: u64 = 1 << 4;
    pub const ALL: u64 = (1 << 5) - 1;
}

pub use cryptiom_constants::backend::identity_service::team::MAX_ROLES;
use cryptiom_constants::backend::identity_service::team::MAX_ROLE_NAME;

/// What someone may do on this server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Standing {
    pub owner: bool,
    pub permissions: u64,
    /// Higher is above. The owner is above every role.
    pub rank: u64,
}

impl Standing {
    pub fn can(&self, p: u64) -> bool {
        self.owner || self.permissions & (perm::ADMINISTRATOR | p) != 0
    }
}

impl<S: IdentityStore> IdentityService<S> {
    pub fn team_standing(&self, account: &AccountRef) -> Result<Standing, ProtocolError> {
        if self.store.team_owner(&self.issuer).map_err(store_err)? == Some(*account) {
            return Ok(Standing { owner: true, permissions: perm::ALL, rank: u64::MAX });
        }
        let held: Vec<[u8; 16]> = self.store.team_members(&self.issuer).map_err(store_err)?.into_iter().find(|(a, _)| a == account).map(|(_, r)| r).unwrap_or_default();
        let roles = self.store.team_roles().map_err(store_err)?;
        let mine: Vec<_> = roles.iter().filter(|r| held.contains(&r.id)).collect();
        let permissions = mine.iter().fold(0, |p, r| p | r.permissions);
        let rank = mine.iter().map(|r| u64::from(r.position)).max().unwrap_or(0);
        Ok(Standing { owner: false, permissions: if permissions & perm::ADMINISTRATOR != 0 { perm::ALL } else { permissions }, rank })
    }

    /// The caller's own standing, and the account behind the token.
    pub(crate) fn team_caller(&self, token: &Token, needs: u64) -> Result<(AccountRef, Standing), ProtocolError> {
        let who = self.authenticate(token)?.account;
        let standing = self.team_standing(&who)?;
        if !standing.can(needs) {
            return Err(perr(ErrorCode::Forbidden, "your role on this server does not allow that"));
        }
        Ok((who, standing))
    }

    /// What the caller may do here (anyone may ask; most people get nothing).
    pub fn team_me(&self, token: &Token) -> Result<Standing, ProtocolError> {
        let who = self.authenticate(token)?.account;
        self.team_standing(&who)
    }

    /// The roles and who holds them. Needs the right to manage the team.
    #[allow(clippy::type_complexity)]
    pub fn team_list(&self, token: &Token) -> Result<(Option<AccountRef>, Vec<TeamRole>, Vec<(AccountRef, String, Vec<[u8; 16]>)>), ProtocolError> {
        self.team_caller(token, perm::MANAGE_TEAM)?;
        let members = self
            .store
            .team_members(&self.issuer)
            .map_err(store_err)?
            .into_iter()
            .map(|(a, roles)| Ok((a, self.store.account(&a.issuer, &a.subject).map_err(store_err)?.map(|r| r.handle).unwrap_or_default(), roles)))
            .collect::<Result<_, ProtocolError>>()?;
        Ok((self.store.team_owner(&self.issuer).map_err(store_err)?, self.store.team_roles().map_err(store_err)?, members))
    }

    /// Makes a role (`id` None) or changes one. It must rank below the caller and give nothing the caller lacks.
    pub fn team_role_save(&self, token: &Token, id: Option<[u8; 16]>, name: &str, permissions: u64, position: u32) -> Result<[u8; 16], ProtocolError> {
        let (_, me) = self.team_caller(token, perm::MANAGE_TEAM)?;
        let name = name.trim();
        if name.is_empty() || name.chars().count() > MAX_ROLE_NAME || name.chars().any(char::is_control) {
            return Err(perr(ErrorCode::Forbidden, "a role name is 1 to 32 characters"));
        }
        if permissions & !perm::ALL != 0 {
            return Err(perr(ErrorCode::Forbidden, "unknown rights"));
        }
        if !me.owner && (permissions & !me.permissions != 0) {
            return Err(perr(ErrorCode::Forbidden, "you cannot give rights you do not hold"));
        }
        if u64::from(position) >= me.rank {
            return Err(perr(ErrorCode::Forbidden, "a role must rank below your own"));
        }
        let roles = self.store.team_roles().map_err(store_err)?;
        let id = match id {
            Some(id) => {
                let old = roles.iter().find(|r| r.id == id).ok_or_else(|| perr(ErrorCode::NotFound, "no such role"))?;
                if u64::from(old.position) >= me.rank {
                    return Err(perr(ErrorCode::Forbidden, "that role ranks at or above you"));
                }
                id
            }
            None => {
                if roles.len() >= MAX_ROLES {
                    return Err(perr(ErrorCode::StateConflict, "that is as many roles as a server may have"));
                }
                random::array().map_err(|_| perr(ErrorCode::Forbidden, "no randomness"))?
            }
        };
        self.store.team_role_put(&TeamRole { id, name: name.to_owned(), permissions, position }).map_err(store_err)?;
        Ok(id)
    }

    pub fn team_role_remove(&self, token: &Token, id: &[u8; 16]) -> Result<(), ProtocolError> {
        let (_, me) = self.team_caller(token, perm::MANAGE_TEAM)?;
        let role = self.store.team_roles().map_err(store_err)?.into_iter().find(|r| r.id == *id).ok_or_else(|| perr(ErrorCode::NotFound, "no such role"))?;
        if u64::from(role.position) >= me.rank {
            return Err(perr(ErrorCode::Forbidden, "that role ranks at or above you"));
        }
        self.store.team_role_delete(id).map_err(store_err)
    }

    /// Gives a role to someone, or takes it away.
    pub fn team_assign(&self, token: &Token, target: &AccountRef, role: &[u8; 16], on: bool) -> Result<(), ProtocolError> {
        let (_, me) = self.team_caller(token, perm::MANAGE_TEAM)?;
        let found = self.store.team_roles().map_err(store_err)?.into_iter().find(|r| r.id == *role).ok_or_else(|| perr(ErrorCode::NotFound, "no such role"))?;
        if u64::from(found.position) >= me.rank || (!me.owner && found.permissions & !me.permissions != 0) {
            return Err(perr(ErrorCode::Forbidden, "that role ranks at or above you, or gives rights you do not hold"));
        }
        let theirs = self.team_standing(target)?;
        if theirs.owner || theirs.rank >= me.rank {
            return Err(perr(ErrorCode::Forbidden, "that person ranks at or above you"));
        }
        if self.store.account(&target.issuer, &target.subject).map_err(store_err)?.is_none() {
            return Err(perr(ErrorCode::NotFound, "unknown account"));
        }
        self.store.team_assign(target, role, on).map_err(store_err)
    }

    /// The caller may act on `target` for `needs`: the target must not be the owner, the caller, or someone of equal or higher rank.
    fn team_over(&self, token: &Token, needs: u64, target: &AccountRef) -> Result<(), ProtocolError> {
        let (who, me) = self.team_caller(token, needs)?;
        let theirs = self.team_standing(target)?;
        if theirs.owner || (who == *target) || (!me.owner && theirs.rank >= me.rank) {
            return Err(perr(ErrorCode::Forbidden, "that account ranks at or above you"));
        }
        Ok(())
    }

    pub fn team_suspend(&self, token: &Token, target: &AccountRef) -> Result<(), ProtocolError> {
        self.team_over(token, perm::MANAGE_ACCOUNTS, target)?;
        self.suspend(target)
    }

    pub fn team_unsuspend(&self, token: &Token, target: &AccountRef) -> Result<(), ProtocolError> {
        self.team_over(token, perm::MANAGE_ACCOUNTS, target)?;
        self.unsuspend(target)
    }

    pub fn team_delete(&self, token: &Token, target: &AccountRef) -> Result<(), ProtocolError> {
        self.team_over(token, perm::MANAGE_ACCOUNTS, target)?;
        self.delete(target)
    }

    pub fn team_approve(&self, token: &Token, target: &AccountRef) -> Result<(), ProtocolError> {
        self.team_caller(token, perm::APPROVE_REGISTRATIONS)?;
        self.approve_registration(target)
    }

    pub fn team_reject(&self, token: &Token, target: &AccountRef) -> Result<(), ProtocolError> {
        self.team_caller(token, perm::APPROVE_REGISTRATIONS)?;
        self.reject_registration(target)
    }

    /// Makes a registration code and returns it (the server keeps only its hash, so this is the one time it is seen). `days` of 0 is a
    /// code that never expires; `uses` of 0 is a code anyone may use any number of times.
    pub fn team_invite(&self, token: &Token, days: u32, uses: u32) -> Result<String, ProtocolError> {
        self.team_caller(token, perm::MANAGE_INVITES)?;
        if days > 365 || uses > 10_000 {
            return Err(perr(ErrorCode::Forbidden, "a code lasts up to 365 days and has up to 10000 uses, or none of those limits"));
        }
        let raw: [u8; 12] = random::array().map_err(|_| perr(ErrorCode::Forbidden, "no randomness"))?;
        let code = cryptiom_core::hex::encode(&raw);
        let expires = if days == 0 { UtcMicros::from_unix_micros(i64::MAX) } else { UtcMicros::from_unix_micros(self.now().as_unix_micros().saturating_add(i64::from(days) * 86_400_000_000)) };
        self.create_realm_invite(code.as_bytes(), expires, if uses == 0 { registration::UNLIMITED_USES } else { uses })?;
        Ok(code)
    }
}

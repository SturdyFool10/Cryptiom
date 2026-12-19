//! Ending this account, and handing a guild over to someone else.
//!
//! A guild's owner cannot leave it, and so cannot end their account, until they hand it over; the same goes for the identity server's owner. Ending an account is checked in
//! an order that cannot do half of it by mistake: what would refuse it is looked at first, then the password, and only then does this device leave the guilds and the server
//! end the account.

use super::*;

impl Client {
    /// Ends the signed-in account for good: the identity server deletes what it holds for it and ends it (every guild then sees its computers as inactive), after this device
    /// has left every guild it is in. Refused, with nothing done, while this account owns a guild or the identity server, and for a wrong password.
    pub fn delete_my_account(&mut self, password: &str) -> Result<()> {
        let owned: Vec<String> = self.guilds.iter().filter(|g| g.admin.members.iter().any(|m| m.is_me && m.is_owner)).map(|g| if g.name.is_empty() { "a server".to_owned() } else { g.name.clone() }).collect();
        if !owned.is_empty() {
            return Err(local(format!("you own {}: hand {} over to someone else before you end your account", owned.join(", "), if owned.len() == 1 { "it" } else { "each" })));
        }
        let access = self.fresh_access()?;
        if self.ident.team_me(&access).is_ok_and(|(owner, _)| owner) {
            return Err(local("you own the server your account is on: hand it over to someone else before you end your account"));
        }
        // The password is checked here first, so that a wrong one does not leave the guilds before the server refuses it.
        let verifier = self.ident.password_verifier(&self.me.handle, password)?;
        if self.profile.password_verifier.as_deref().is_some_and(|saved| saved != hex(&verifier)) {
            return Err(local("that is not your password"));
        }
        // Out of every guild while the account can still sign in to them: a guild keeps a member until they leave or are removed.
        let guilds: Vec<GuildId> = self.guilds.iter().map(|g| g.id).collect();
        for id in guilds {
            if let Err(e) = self.leave_guild(&id) {
                tracing::debug!(error = %e, "could not leave a guild before ending the account");
            }
        }
        self.notices.clear();
        let access = self.fresh_access()?;
        self.ident.delete_account(&access, &verifier)?;
        if let Some(call) = self.call.take() {
            call.handle.stop();
        }
        Ok(())
    }

    /// Hands a guild to another member (hex account). Only the owner can; the owner cannot leave until they have. The guild's own rules check it again.
    pub fn transfer_guild_ownership(&mut self, guild: &GuildId, member: &str) -> Result<()> {
        let target = Self::account_from_hex(member)?;
        self.guild_event(guild, EventBody::OwnershipTransfer { new_owner: target })
    }
}

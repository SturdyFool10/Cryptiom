//! Ignoring and blocking people.

use super::*;

impl Client {
    // ---- ignoring and blocking ----

    /// People you ignore, as hex account ids.
    pub fn ignored(&self) -> &[String] {
        &self.profile.ignored
    }

    /// People you have blocked, as hex account ids.
    pub fn blocked(&self) -> &[String] {
        &self.profile.blocked
    }

    /// Whether messages from this account are hidden from you (ignored or blocked).
    pub fn is_hidden(&self, account: &str) -> bool {
        self.profile
            .ignored
            .iter()
            .chain(self.profile.blocked.iter())
            .any(|a| a == account)
    }

    /// Hides someone's messages from you. Only you know: nobody is told. From now on your own messages to channels are
    /// sealed so they cannot read them (see `restricted`), and you can undo it with [`unignore`](Self::unignore).
    pub fn ignore(&mut self, account: &str) -> Result<()> {
        if account == self.my_sender_id() {
            return Err(local("you cannot ignore yourself"));
        }
        Self::peer_from_hex(account)?;
        if !self.profile.ignored.iter().any(|a| a == account) {
            self.profile.ignored.push(account.to_owned());
        }
        self.save()
    }

    pub fn unignore(&mut self, account: &str) -> Result<()> {
        self.profile.ignored.retain(|a| a != account);
        self.save()
    }

    /// Blocks someone: their messages are hidden from you like an ignore, your realm refuses their direct messages and tells them
    /// they are blocked, and your own channel messages are sealed so they cannot read them.
    pub fn block(&mut self, account: &str) -> Result<()> {
        if account == self.my_sender_id() {
            return Err(local("you cannot block yourself"));
        }
        let peer = Self::peer_from_hex(account)?;
        let access = self.fresh_access()?;
        self.ident.dm_block(&access, &peer)?;
        if !self.profile.blocked.iter().any(|a| a == account) {
            self.profile.blocked.push(account.to_owned());
        }
        self.save()
    }

    pub fn unblock(&mut self, account: &str) -> Result<()> {
        let peer = Self::peer_from_hex(account)?;
        let access = self.fresh_access()?;
        self.ident.dm_unblock(&access, &peer)?;
        self.profile.blocked.retain(|a| a != account);
        self.save()
    }
}

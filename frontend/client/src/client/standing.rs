//! Whether each guild's server answers, and telling the person when one does not, has no such guild any more, or has moved.
//!
//! A guild is polled on its own: one that cannot be reached never stops the others from being looked at. What is known about each (the last time it answered, since when it has
//! not, whether it said it has no such guild) is kept, and the person is told at the points that matter: not answering for days, gone, moved, and answering again.

use super::*;
use super::live::Reach;

/// How long a server may not answer before the person is told it is more than a hiccup.
const DAYS_BEFORE_WORRYING: i64 = 3;
const DAY_MICROS: i64 = 86_400_000_000;

impl LiveGuild {
    pub(crate) fn standing(&self) -> Standing {
        if let Some(m) = &self.moved {
            return Standing::Moving { to: m.to.clone() };
        }
        if self.reach.gone {
            return Standing::Gone { last_ok: self.reach.last_ok };
        }
        if self.reach.failing_since > 0 {
            return Standing::Unreachable { since: self.reach.failing_since, last_ok: self.reach.last_ok };
        }
        Standing::Fine
    }
}

/// Whether a failure is the server not being there (the network, or a server that cannot answer), or its saying the guild is not there.
enum Why {
    NotAnswering,
    NoSuchGuild,
    Other,
}

fn why(e: &ClientError) -> Why {
    match e {
        ClientError::Network(_) => Why::NotAnswering,
        ClientError::Server { status, .. } if *status >= 500 => Why::NotAnswering,
        ClientError::Server { code: ErrorCode::Unavailable, .. } => Why::NotAnswering,
        ClientError::Server { code: ErrorCode::NotFound, message, .. } if message.contains("unknown guild") => Why::NoSuchGuild,
        _ => Why::Other,
    }
}

impl Client {
    /// The guild's server answered.
    pub(super) fn note_guild_ok(&mut self, gi: usize) {
        let now = UtcMicros::now().as_unix_micros();
        let Some(g) = self.guilds.get_mut(gi) else { return };
        // Waiting to follow a move is not an answer from where the guild is.
        if g.moved.is_some() {
            return;
        }
        let was: Reach = g.reach.clone();
        g.reach = Reach { last_ok: now, failing_since: 0, gone: false, told: 0 };
        if was.told >= 2 {
            let name = if g.name.is_empty() { "A server you are in".to_owned() } else { g.name.clone() };
            self.notices.push(format!("{name} is answering again."));
        }
        // Remembered (once in a while: a guild that always answers does not rewrite the profile every look).
        if now - was.last_ok > 3_600_000_000 {
            let _ = self.save();
        }
    }

    /// Looking at the guild failed: if that is because the server is not there, or says the guild is not, that is kept and the person told at the right points.
    pub(super) fn note_guild_failure(&mut self, gi: usize, e: &ClientError) {
        let now = UtcMicros::now().as_unix_micros();
        let Some(g) = self.guilds.get_mut(gi) else { return };
        let name = if g.name.is_empty() { "A server you are in".to_owned() } else { g.name.clone() };
        match why(e) {
            Why::NotAnswering => {
                if g.reach.failing_since == 0 {
                    g.reach.failing_since = now;
                }
                g.reach.gone = false;
                // Measured from the last answer when there was one (a device that was off for months has been "not answered" for all of it).
                let since = if g.reach.last_ok > 0 { g.reach.last_ok } else { g.reach.failing_since };
                if g.reach.told < 2 && now - since >= DAYS_BEFORE_WORRYING * DAY_MICROS {
                    g.reach.told = 2;
                    let days = (now - since) / DAY_MICROS;
                    self.notices.push(format!("{name} has not answered for {days} days. It may have moved or closed. Your messages and keys are kept here, and if it moved you are taken there as soon as this computer learns where."));
                } else if g.reach.told < 1 {
                    g.reach.told = 1;
                }
            }
            Why::NoSuchGuild => {
                g.reach.failing_since = 0;
                if !g.reach.gone {
                    g.reach.gone = true;
                    if g.reach.told < 3 {
                        g.reach.told = 3;
                        self.notices.push(format!("{name} is no longer on its server: the server answers, but it has no such community any more (it was deleted there, or it moved without leaving a forwarding note). Your history stays on this computer."));
                    }
                }
            }
            Why::Other => {}
        }
    }
}

// ---- this computer's own certificate ----

impl Client {
    /// Renews this computer's certificate if it has run out, or will within a month: a new certificate for the same keys, signed with the account key and recorded in the account's
    /// log through this session. A computer that is used keeps itself in date this way; one that was off for months comes back with an expired certificate, which the identity
    /// server lets sign in just for this (with the password), and which is renewed here before anything else needs it. Returns whether it renewed.
    pub fn renew_device_cert(&mut self) -> Result<bool> {
        use cryptiom_constants::frontend::client::identity::{DAY_MICROS, RENEW_CERT_WITHIN_DAYS};
        self.renew_cert_within(RENEW_CERT_WITHIN_DAYS * DAY_MICROS)
    }

    /// For tests: renews now, whatever the certificate has left.
    #[doc(hidden)]
    pub fn renew_device_cert_now(&mut self) -> Result<bool> {
        self.renew_cert_within(i64::MAX)
    }

    fn renew_cert_within(&mut self, within_micros: i64) -> Result<bool> {
        use cryptiom_constants::frontend::client::identity::{DAY_MICROS, DEVICE_CERT_DAYS};
        let now = UtcMicros::now();
        let Some(entry) = self.me.log.device(&self.me.device_id()) else { return Ok(false) };
        if entry.cert.expires_at.as_unix_micros().saturating_sub(now.as_unix_micros()) > within_micros {
            return Ok(false);
        }
        let mut log = self.me.log.clone();
        log.add_device(&self.me.ark, self.me.account, &self.me.device.verifying_key(), self.me.device_hpke.public_key().to_bytes(), cryptiom_account_keys::DeviceKind::Person, now, DEVICE_CERT_DAYS * DAY_MICROS)
            .map_err(|e| local(format!("renewing this computer's certificate: {e}")))?;
        let event = log.events().last().map(|e| e.encode()).ok_or_else(|| local("the renewal made no event"))?;
        let access = self.fresh_access()?;
        self.ident.append_log_event(&access, &event)?;
        self.me.log = log;
        self.peers.mark_all_stale();
        self.save()?;
        tracing::info!("this computer's certificate was renewed");
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(status: u16, code: ErrorCode, message: &str) -> ClientError {
        ClientError::Server { status, code, message: message.into() }
    }

    #[test]
    fn a_server_that_is_not_there_is_told_from_one_that_says_the_guild_is_not_and_from_a_refusal() {
        assert!(matches!(why(&ClientError::Network("connection refused".into())), Why::NotAnswering));
        assert!(matches!(why(&server(503, ErrorCode::Unavailable, "busy")), Why::NotAnswering));
        assert!(matches!(why(&server(404, ErrorCode::NotFound, "unknown guild")), Why::NoSuchGuild));
        // Anything else (a channel that is not there, a permission, a bad reply) says nothing about whether the server is.
        assert!(matches!(why(&server(404, ErrorCode::NotFound, "unknown channel")), Why::Other));
        assert!(matches!(why(&server(403, ErrorCode::Forbidden, "no")), Why::Other));
        assert!(matches!(why(&ClientError::BadReply("x".into())), Why::Other));
    }
}

//! News from the guild servers as it happens (see `crate::push`): which servers to listen to, and reading what changed.

use super::*;

impl Client {
    /// Sets what wakes the app when a guild server says something changed (a voice call's roster): it should make the worker call [`Client::apply_pushed`].
    pub fn set_push_waker(&mut self, wake: std::sync::Arc<dyn Fn() + Send + Sync>) {
        *self.push.waker.lock_or_recover() = Some(wake);
    }

    /// Keeps a connection to each server this account has a guild on (a few connections, however many guilds), subscribed to the voice channels there, and none to any other.
    pub(super) fn follow_push(&mut self) {
        let mut wanted: std::collections::BTreeMap<String, (Enrollment, String, Vec<(GuildId, ChannelId)>, Vec<GuildId>)> = Default::default();
        for g in &self.guilds {
            let Some((_, session)) = g.conn.as_ref() else { continue };
            let key = format!("{}#{}", g.server.address, hex(&g.server.installation_key));
            let entry = wanted.entry(key).or_insert_with(|| (g.server.clone(), session.token.clone(), Vec::new(), Vec::new()));
            entry.2.extend(g.channels.iter().filter(|c| c.voice).map(|c| (g.id, c.id)));
            entry.3.push(g.id);
        }
        self.push.follow(
            wanted
                .into_iter()
                .map(|(k, (e, t, mut v, mut gs))| {
                    v.sort();
                    gs.sort();
                    (k, e, t, v, gs)
                })
                .collect(),
        );
    }

    /// Does what a server said changed: reads the roster of a voice channel, or looks at a guild whose state moved (a new member, a role, a channel, a key shared with this
    /// device). Returns whether anything the window shows changed.
    pub fn apply_pushed(&mut self) -> Result<bool> {
        let before = std::mem::take(&mut self.presence_changed);
        let mut news = false;
        for (guild, channel) in self.push.take() {
            let Ok(gi) = self.index(&guild) else { continue };
            if channel == crate::push::NO_CHANNEL {
                match self.poll_one(gi) {
                    // A guild that moved changes what the window shows (its channels, members, roles, names) whether or not a message came with it.
                    Ok(updates) => {
                        let _ = updates;
                        news = true;
                    }
                    Err(e) => tracing::debug!(error = %e, "could not look at a guild after being told it changed"),
                }
                continue;
            }
            let Some(ci) = live_mut!(self, gi).channels.iter().position(|c| c.id == channel && c.voice) else { continue };
            let looked = self.with_retry(gi, |c| {
                c.with_conn(gi, |conn, session, c| {
                    let fresh = conn.voice_roster(session, &guild, &channel)?;
                    if !same_people(&live_channel_mut!(c, gi, ci).roster, &fresh) {
                        c.presence_changed = true;
                    }
                    live_channel_mut!(c, gi, ci).roster = fresh;
                    if c.call.as_ref().is_some_and(|call| call.channel == channel) {
                        c.apply_call_roster(gi, ci, conn, session)?;
                    }
                    Ok(())
                })
            });
            if let Err(e) = looked {
                tracing::debug!(error = %e, "could not read a call's roster after being told it changed");
            }
        }
        if news {
            self.save()?;
            self.presence_changed = true;
        }
        let changed = self.presence_changed;
        self.presence_changed |= before;
        Ok(changed)
    }

    /// For tests: how many servers this client keeps a connection to for news.
    #[doc(hidden)]
    pub fn push_connections(&self) -> usize {
        self.push.connections()
    }
}

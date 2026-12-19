//! Removing, banning, timing out and leaving: what one member does about another, or about their own place in a guild.

use super::*;

impl Client {
    /// Removes someone from the guild (they can rejoin with an invite).
    ///
    /// Order matters, and is enforced: **every channel's keys are rotated first** (their devices taken out of
    /// each key group, or a plain key update where they were never in it), published, and only then does the
    /// guild event that cuts their access go out, carrying proof of the rotation. The guild state machine on
    /// every client and the server refuse the event without it. So if the person has lost access, the
    /// rotation was complete; if anything fails on the way, they still have access and the keys are
    /// unchanged for them to keep using (a half-rotated channel heals: see `poll`).
    pub fn kick(&mut self, guild: &GuildId, member: &str) -> Result<()> {
        self.remove_member(guild, member, false)
    }

    pub fn ban(&mut self, guild: &GuildId, member: &str) -> Result<()> {
        self.remove_member(guild, member, true)
    }

    /// Leaves a guild. The owner cannot (ownership has to be handed over first). The signed `Leave` goes out, then everything this
    /// device holds from the guild is destroyed at once rather than on the next poll. A leaver cannot take its own devices out of
    /// the channels' key groups; whoever polls next does that (see `poll_guild`), exactly as for a revoked computer.
    pub fn leave_guild(&mut self, guild: &GuildId) -> Result<()> {
        let gi = self.index(guild)?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                if state.owner() == &c.me.account {
                    return Err(local("you own this server: hand it over to someone else before leaving"));
                }
                conn.submit_event(session, &c.me, &state, EventBody::Leave)
                    .map(|_| ())
            })
        })?;
        let gi = self.index(guild)?;
        let name = live_mut!(self, gi).name.clone();
        self.purge_guild(gi, false)?;
        self.notices.pop();
        self.notices.push(format!("You left {}. Its messages and keys were removed from this device.", if name.is_empty() { "that server" } else { &name }));
        Ok(())
    }

    /// Only the key rotation half of a removal, without the guild event. For tests of the interrupted case.
    #[doc(hidden)]
    pub fn rotate_keys_excluding(&mut self, guild: &GuildId, member: &str) -> Result<()> {
        let target = Self::account_from_hex(member)?;
        let gi = self.index(guild)?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                rotate_all(c, conn, session, gi, guild, &target)
            })
        })
    }

    /// How long a device that was rotated out of a channel (but is still a member) waits before rejoining.
    #[doc(hidden)]
    pub fn set_rejoin_grace(&mut self, grace: Duration) {
        self.rejoin_grace = grace;
    }

    /// For tests: the epochs of the name keys this device holds for a guild.
    #[doc(hidden)]
    pub fn name_key_epochs(&self, guild: &GuildId) -> Vec<u32> {
        self.guilds.iter().find(|g| &g.id == guild).map(|g| g.name_keys().into_iter().map(|(e, _)| e).collect()).unwrap_or_default()
    }

    /// Whether this device still holds the key group of a channel. False for anything it has lost access to.
    pub fn holds_keys_for(&self, channel: &ChannelId) -> bool {
        self.dev.load_group(*channel).ok().flatten().is_some()
    }

    pub(super) fn remove_member(&mut self, guild: &GuildId, member: &str, ban: bool) -> Result<()> {
        let target = Self::account_from_hex(member)?;
        let gi = self.index(guild)?;
        let mut last_err = None;
        // A rotation can be undone by a race (the target re-joining a channel between our rotation and our event);
        // the proof then fails and we simply rotate again.
        for attempt in 0..5 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(200));
            }
            let result = self.with_retry(gi, |c| {
                c.with_conn(gi, |conn, session, c| {
                    let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                    let me = c.me.account;
                    let need = if ban {
                        Permissions::BAN
                    } else {
                        Permissions::KICK
                    };
                    if !(state.base_permissions(&me).contains(need)
                        || state
                            .base_permissions(&me)
                            .contains(Permissions::ADMINISTRATOR))
                    {
                        return Err(local("you are not allowed to do that"));
                    }
                    let member_now = state.is_member(&target);
                    if member_now
                        && (state.owner() == &target || state.rank(&target) >= state.rank(&me))
                    {
                        return Err(local("you cannot remove someone of equal or higher rank"));
                    }
                    if !member_now && !ban {
                        return Err(local("that person is not in the server"));
                    }
                    // 1. Rotate every channel's keys, one guild event each, so the head is fresh every time.
                    if member_now {
                        c.rotate_name_key_excluding(gi, conn, session, &target)?;
                        rotate_all(c, conn, session, gi, guild, &target)?;
                    }
                    // 2. Only now cut access, proving the rotation.
                    let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                    if !member_now {
                        return conn
                            .submit_event(session, &c.me, &state, EventBody::Ban { target })
                            .map(|_| ());
                    }
                    let rotations: Vec<(ChannelId, u64)> = state
                        .channels()
                        .filter_map(|ch| {
                            state
                                .shard(&ch.id, 0)
                                .filter(|r| r.committed_by == me)
                                .map(|r| (ch.id, r.shard_epoch))
                        })
                        .collect();
                    let body = if ban {
                        EventBody::BanRotated { target, rotations }
                    } else {
                        EventBody::RemoveRotated { target, rotations }
                    };
                    conn.submit_event(session, &c.me, &state, body).map(|_| ())
                })
            });
            match result {
                Ok(()) => {
                    self.poll_one(gi)?;
                    return self.save();
                }
                // The proof failed because the keys moved again: rotate once more.
                Err(
                    e @ ClientError::Server {
                        code: ErrorCode::StateConflict,
                        ..
                    },
                ) => last_err = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| local("the keys kept changing; try again")))
    }

    pub fn unban(&mut self, guild: &GuildId, member: &str) -> Result<()> {
        self.guild_event(
            guild,
            EventBody::Unban {
                target: Self::account_from_hex(member)?,
            },
        )
    }

    /// Takes rights away from someone for a while: they can read, but not send, react, attach or speak. `secs` is at most 28 days.
    pub fn timeout(&mut self, guild: &GuildId, member: &str, secs: u64) -> Result<()> {
        let deny = Permissions::SEND_ENCRYPTED | Permissions::SEND_SIGN_ONLY | Permissions::ATTACH_FILES | Permissions::ADD_REACTIONS | Permissions::SPEAK | Permissions::STREAM | Permissions::VIDEO | Permissions::CREATE_PUBLIC_THREADS | Permissions::CREATE_PRIVATE_THREADS | Permissions::SEND_IN_THREADS | Permissions::CREATE_POLLS | Permissions::REQUEST_TO_SPEAK;
        self.timed_grant(guild, member, secs, Permissions::empty(), deny, &[], &[])
    }

    /// Gives someone a role for a while; it is theirs until the time is up and then goes by itself.
    pub fn timed_role(&mut self, guild: &GuildId, member: &str, role: &str, secs: u64, give: bool) -> Result<()> {
        let id = unhex(role)?;
        if give { self.timed_grant(guild, member, secs, Permissions::empty(), Permissions::empty(), &[id], &[]) } else { self.timed_grant(guild, member, secs, Permissions::empty(), Permissions::empty(), &[], &[id]) }
    }

    /// Gives or takes away particular permissions for a while.
    #[allow(clippy::too_many_arguments)] // a person, a length, and what changes
    pub fn timed_grant(&mut self, guild: &GuildId, member: &str, secs: u64, allow: Permissions, deny: Permissions, add_roles: &[[u8; 16]], remove_roles: &[[u8; 16]]) -> Result<()> {
        let target = Self::account_from_hex(member)?;
        let micros = i64::try_from(secs.saturating_mul(1_000_000)).map_err(|_| local("that is too long"))?;
        let until = UtcMicros::from_unix_micros(UtcMicros::now().as_unix_micros().saturating_add(micros));
        self.guild_event(guild, EventBody::TimedGrant { target, until, allow, deny, add_roles: add_roles.to_vec(), remove_roles: remove_roles.to_vec() })
    }

    /// A moderator's action on someone in a call you are looking at. `what`: "mute", "unmute", "deafen", "undeafen"; or a move to `to`.
    pub fn voice_moderate(&mut self, guild: &GuildId, channel: &ChannelId, member: &str, what: &str, to: Option<&ChannelId>) -> Result<()> {
        let target = Self::account_from_hex(member)?;
        let code = match what {
            "mute" => 0,
            "unmute" => 1,
            "deafen" => 2,
            "undeafen" => 3,
            "move" => 4,
            _ => return Err(local("unknown call action")),
        };
        let gi = self.index(guild)?;
        self.with_retry(gi, |c| c.with_conn(gi, |conn, session, _| conn.voice_moderate(session, guild, channel, &target, code, to)))
    }

    /// Joins the call a moderator moved this device to, if one is waiting. Returns whether it did.
    pub fn follow_move(&mut self) -> Result<bool> {
        let Some((guild, to)) = self.pending_follow.take() else { return Ok(false) };
        self.join_call(&guild, &to)?;
        Ok(true)
    }

    /// Ends every timeout and temporary change on someone now.
    pub fn end_timeout(&mut self, guild: &GuildId, member: &str) -> Result<()> {
        let target = Self::account_from_hex(member)?;
        self.guild_event(guild, EventBody::TimedClear { target })
    }
}

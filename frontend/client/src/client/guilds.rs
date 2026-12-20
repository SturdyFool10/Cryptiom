//! Making, joining and shaping a guild: channels, invites and webhooks.

use super::*;

impl Client {
    // ---- guilds ---------------------------------------------------------------------------------

    /// Makes a guild on a Guild Server (`server_link` is its enrollment) with a first channel, `#general`.
    pub fn create_guild(&mut self, server_link: &str, name: &str) -> Result<GuildId> {
        self.create_guild_with(server_link, name, true)
    }

    /// A guild as they were made before names were sealed (plain names, no key), for testing that the owner's device seals them. Not for use otherwise.
    #[doc(hidden)]
    pub fn create_guild_with_plain_names(&mut self, server_link: &str, name: &str) -> Result<GuildId> {
        self.create_guild_with(server_link, name, false)
    }

    pub(super) fn create_guild_with(&mut self, server_link: &str, name: &str, sealed: bool) -> Result<GuildId> {
        let server = Enrollment::parse(server_link).map_err(local)?;
        let (mut conn, session) = self.connect_guild(&server)?;
        let gid = conn.create_guild(
            &session,
            &self.me,
            // The first event of a guild is stored and read by the server like any other, and it comes before there is a key: so it has no name. The name follows, sealed.
            name_meta(if sealed { "" } else { name }),
            Permissions::DEFAULT_EVERYONE,
        )?;
        // Says which account log is ours, so that a later move to another identity server can be checked by everyone.
        let state = conn.state(&session, &gid, &mut self.ident, &mut self.peers)?;
        conn.submit_event(&session, &self.me, &state, EventBody::ArkPin { genesis: self.me.log.genesis_hash() })?;
        // The key the names are sealed under, with the one copy that matters now (this device's); then the guild's name.
        let state = conn.state(&session, &gid, &mut self.ident, &mut self.peers)?;
        let mut ring = NameRing::new(gid);
        let state = if sealed {
            ring.add_random(1)?;
            let mine = self.me.device_id();
            let wraps = self.wrap_ring(&ring, &state, |_, d| *d == mine, 1);
            conn.submit_event(&session, &self.me, &state, EventBody::NameKey { epoch: 1, wraps })?;
            let state = conn.state(&session, &gid, &mut self.ident, &mut self.peers)?;
            conn.submit_event(&session, &self.me, &state, EventBody::SettingsUpdate { meta: ring.seal_meta(&name_meta(name), Kind::Guild, 1)? })?;
            conn.state(&session, &gid, &mut self.ident, &mut self.peers)?
        } else {
            state
        };
        let channel = ChannelId::new_v7();
        let ch = Channel {
            id: channel,
            meta: if sealed { ring.seal_meta(&name_meta("general"), Kind::Channel, 1)? } else { name_meta("general") },
            kind: ChannelKind::Text,
            overwrites: vec![],
            history: HistoryPolicy::FromJoin,
            slow_mode_secs: 0,
            parent: None,
            position: 0,
            user_limit: 0,
            nsfw: false,
            attached_to: None, expire_secs: 0,
        };
        conn.submit_event(
            &session,
            &self.me,
            &state,
            EventBody::ChannelUpsert { channel: ch },
        )?;
        let state = conn.state(&session, &gid, &mut self.ident, &mut self.peers)?;
        let chan = conn.open_channel(&session, &self.me, &self.dev, &state, channel)?;
        self.guilds.push(LiveGuild {
            admin: GuildAdmin::default(),
            presence: Default::default(),
            invite_links: Default::default(),
            names: ring,
            webhook_urls: Default::default(),
            moved: None,
            reach: Reach { last_ok: UtcMicros::now().as_unix_micros(), ..Reach::default() },
            known_log: vec![],
            warning: None,
            id: gid,
            server,
            name: name.to_owned(),
            conn: Some((conn, session)),
            channels: vec![LiveChannel {
                id: channel,
                name: "general".into(),
                voice: false,
                roster: vec![],
                session: chan,
                history: vec![],
                deferred: Vec::new(),
                keyed: None,
            }],
        });
        self.save()?;
        Ok(gid)
    }

    /// Adds a text channel to a guild you own or manage.
    pub fn add_channel(&mut self, guild: &GuildId, name: &str) -> Result<ChannelId> {
        self.create_channel(guild, name, NewChannel::Text, None)
    }

    /// Adds a text channel, a voice channel (with its text chat) or a category, last in its place: inside the category `parent`
    /// (hex id) or at the top level. The guild's server checks the author's permission for that place against the signed log, so
    /// this fails the same way for a modified app as for this one.
    pub fn create_channel(
        &mut self,
        guild: &GuildId,
        name: &str,
        kind: NewChannel,
        parent: Option<&str>,
    ) -> Result<ChannelId> {
        let name = name.trim();
        if name.is_empty() {
            return Err(local("give it a name"));
        }
        let parent = parent.map(unhex).transpose()?.map(ChannelId::from_bytes);
        if parent.is_some() && kind == NewChannel::Category {
            return Err(local("a category cannot go inside another category"));
        }
        let gi = self.index(guild)?;
        let channel = ChannelId::new_v7();
        let opened = self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let position = state
                    .channels()
                    .filter(|s| s.attached_to.is_none() && s.parent == parent)
                    .map(|s| s.position.saturating_add(1))
                    .max()
                    .unwrap_or(0);
                let ch_kind = match kind {
                    NewChannel::Text => ChannelKind::Text,
                    NewChannel::Voice => ChannelKind::Voice,
                    NewChannel::Category => ChannelKind::Category,
                };
                // A channel made in a category starts with the category's permissions (all but what its maker may not grant); the category is its template.
                let held = state.base_permissions(&c.me.account);
                let inherited: Vec<cryptiom_guild_state::Overwrite> = parent
                    .and_then(|p| state.channel(&p))
                    .map(|p| p.overwrites.iter().map(|o| cryptiom_guild_state::Overwrite { allow: o.allow & held, ..*o }).collect())
                    .unwrap_or_default();
                let ch = Channel {
                    id: channel,
                    meta: c.sealed_meta(gi, &state, name_meta(name), Kind::Channel)?,
                    kind: ch_kind,
                    overwrites: inherited,
                    history: HistoryPolicy::FromJoin,
                    slow_mode_secs: 0,
                    parent,
                    position,
                    user_limit: 0,
                    nsfw: false,
                    attached_to: None, expire_secs: 0,
                };
                conn.submit_event(
                    session,
                    &c.me,
                    &state,
                    EventBody::ChannelUpsert { channel: ch },
                )?;
                if kind == NewChannel::Category {
                    return Ok(None);
                }
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let first = conn.open_channel(session, &c.me, &c.dev, &state, channel)?;
                if kind == NewChannel::Text {
                    return Ok(Some((first, None)));
                }
                // A voice channel's text chat is made by the guild state machine; someone has to start that channel's keys too.
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let companion = cryptiom_guild_state::companion_id(&channel);
                let chat = conn.open_channel(session, &c.me, &c.dev, &state, companion)?;
                Ok(Some((first, Some((chat, companion)))))
            })
        })?;
        if let Some((first, chat)) = opened {
            if let Some((chat, companion)) = chat {
                live_mut!(self, gi).channels.push(LiveChannel {
                    id: companion,
                    name: name.to_owned(),
                    voice: false,
                    roster: vec![],
                    session: chat,
                    history: vec![],
                    deferred: Vec::new(),
                keyed: None,
                });
            }
            live_mut!(self, gi).channels.push(LiveChannel {
                id: channel,
                name: name.to_owned(),
                voice: kind == NewChannel::Voice,
                roster: vec![],
                session: first,
                history: vec![],
                deferred: Vec::new(),
                keyed: None,
            });
        }
        self.poll_one(gi)?;
        self.save()?;
        Ok(channel)
    }

    /// Drag and drop in the channel list: each `(channel, category, place)` puts that channel under the category (hex id) or at
    /// the top level, at that place among its neighbours. One signed event, accepted or refused as a whole.
    pub fn move_channels(
        &mut self,
        guild: &GuildId,
        moves: &[(String, Option<String>, u32)],
    ) -> Result<()> {
        let moves = moves
            .iter()
            .map(|(id, parent, position)| {
                Ok(cryptiom_guild_state::ChannelMove {
                    channel_id: ChannelId::from_bytes(unhex(id)?),
                    parent: parent
                        .as_deref()
                        .map(unhex)
                        .transpose()?
                        .map(ChannelId::from_bytes),
                    position: *position,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        self.guild_event(guild, EventBody::ChannelsMove { moves })
    }

    /// Replaces what a channel or category allows and denies each party. The attached text channel of a voice channel follows it.
    pub fn set_channel_permissions(&mut self, guild: &GuildId, channel: &str, overwrites: &[cryptiom_client_model::app::OverwriteSnap]) -> Result<()> {
        let id = ChannelId::from_bytes(unhex(channel)?);
        let list = overwrites_from(overwrites)?;
        self.change_channel(guild, id, move |ch, _| {
            ch.overwrites = list;
            Ok(())
        })
    }

    /// Makes a channel's permissions the same as its category's.
    pub fn sync_channel_permissions(&mut self, guild: &GuildId, channel: &str) -> Result<()> {
        let id = ChannelId::from_bytes(unhex(channel)?);
        self.change_channel(guild, id, |ch, state| {
            let category = ch.parent.and_then(|p| state.channel(&p)).ok_or_else(|| local("that channel is not in a category"))?;
            ch.overwrites = category.overwrites.clone();
            Ok(())
        })
    }

    /// Edits one existing channel with `edit` (given the channel and the guild's state) and submits it.
    /// Sets how long a channel's messages live before its server deletes them: 0 for ever, else at least a minute and less than six months. Needs permission to manage the
    /// channel. (A voice channel's setting is its chat's.)
    pub fn set_message_expiry(&mut self, guild: &GuildId, channel: &ChannelId, secs: u32) -> Result<()> {
        use cryptiom_constants::shared::guild_state::channel::{EXPIRE_LIMIT_SECS, EXPIRE_MIN_SECS};
        if secs != 0 && !(EXPIRE_MIN_SECS..EXPIRE_LIMIT_SECS).contains(&secs) {
            return Err(local("messages can live for at least a minute and for less than six months"));
        }
        self.change_channel(guild, *channel, |ch, _| {
            if ch.kind == ChannelKind::Category {
                return Err(local("a category has no messages"));
            }
            ch.expire_secs = secs;
            Ok(())
        })
    }

    pub(super) fn change_channel(&mut self, guild: &GuildId, id: ChannelId, edit: impl FnOnce(&mut Channel, &GuildState) -> Result<()>) -> Result<()> {
        let gi = self.index(guild)?;
        let mut edit = Some(edit);
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let mut ch = state.channel(&id).cloned().ok_or_else(|| local("that channel is not there"))?;
                if ch.attached_to.is_some() {
                    return Err(local("a voice channel's text chat follows the voice channel"));
                }
                if let Some(edit) = edit.take() {
                    edit(&mut ch, &state)?;
                }
                conn.submit_event(session, &c.me, &state, EventBody::ChannelUpsert { channel: ch })?;
                Ok(())
            })
        })?;
        self.poll_one(gi)?;
        self.save()
    }

    /// Deletes a channel or category (what was inside a category stays, outside any category).
    pub fn delete_channel(&mut self, guild: &GuildId, channel: &str) -> Result<()> {
        let id = ChannelId::from_bytes(unhex(channel)?);
        let gi = self.index(guild)?;
        self.guild_event(guild, EventBody::ChannelDelete { channel_id: id })?;
        live_mut!(self, gi)
            .channels
            .retain(|c| c.id != id && c.id != cryptiom_guild_state::companion_id(&id));
        self.save()
    }

    /// Makes an invite link anyone can paste to join, with no admin online, and remembers it so the list can show it again.
    pub fn create_invite(&mut self, guild: &GuildId, settings: &InviteSettings) -> Result<String> {
        let gi = self.index(guild)?;
        let server = live_mut!(self, gi).server.clone();
        let home = self.home.clone();
        let (id, link) = self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                // The guild's name goes in the invite sealed under the code, so the page that shows the invite can say where it leads without the server being able to read it.
                let ring = c.name_ring(gi);
                let preview = cbor::to_bytes(&Obj::new().put(0, ring.name(state.meta(), Kind::Guild)).put(1, ring.to_value()).build());
                let home = Some((home.address.clone(), cryptiom_core::InstallationId::from_installation_key(&home.installation_key)));
                conn.create_invite(session, &c.me, &state, &server.address, settings, preview, home)
            })
        })?;
        live_mut!(self, gi)
            .invite_links
            .insert(hex(&id.0), link.clone());
        self.poll_one(gi)?;
        self.save()?;
        Ok(link)
    }

    /// A week, no use limit: the same as the default options.
    pub fn invite(&mut self, guild: &GuildId) -> Result<String> {
        self.create_invite(guild, &InviteSettings::default())
    }

    /// Stops an invite working. People who already joined stay.
    pub fn revoke_invite(&mut self, guild: &GuildId, invite: &str) -> Result<()> {
        let id = InviteId(unhex(invite)?);
        let gi = self.index(guild)?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                conn.revoke_invite(session, &c.me, &state, id)
            })
        })?;
        live_mut!(self, gi).invite_links.remove(invite);
        self.poll_one(gi)?;
        self.save()
    }

    /// Makes an incoming webhook for a channel and returns the full URL a script POSTs plain text to. The URL
    /// is a secret: anyone with it can post, and nothing they post is signed. It is kept (encrypted, in this
    /// profile) so the list can show it again; revoking it stops it working.
    pub fn create_webhook(
        &mut self,
        guild: &GuildId,
        channel: &ChannelId,
        name: &str,
    ) -> Result<String> {
        if name.trim().is_empty() {
            return Err(local("give the webhook a name"));
        }
        let gi = self.index(guild)?;
        let host = live_mut!(self, gi)
            .server
            .addresses()
            .into_iter()
            .next()
            .map(str::to_owned)
            .ok_or_else(|| local("this server has no address"))?;
        let (id, path) = self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                conn.create_webhook(session, &c.me, &state, *channel, name)
            })
        })?;
        let url = format!("https://{host}{path}");
        live_mut!(self, gi)
            .webhook_urls
            .insert(hex(&id), url.clone());
        self.poll_one(gi)?;
        self.save()?;
        Ok(url)
    }

    pub fn revoke_webhook(&mut self, guild: &GuildId, webhook: &str) -> Result<()> {
        let id: [u8; 16] = unhex(webhook)?;
        let gi = self.index(guild)?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                conn.revoke_webhook(session, &c.me, &state, id)
            })
        })?;
        live_mut!(self, gi).webhook_urls.remove(webhook);
        self.poll_one(gi)?;
        self.save()
    }

    /// Joins a guild from a share link and its channels by external commit.
    pub fn join(&mut self, link: &str) -> Result<GuildId> {
        let invite_links::Resolved { parsed, server, name_keys, .. } = resolve_invite(link, false)?;
        if self.guilds.iter().any(|g| g.id == parsed.guild) {
            return Err(local("you are already in that guild"));
        }
        let (mut conn, session) = self.connect_guild(&server)?;
        let state = conn.state(&session, &parsed.guild, &mut self.ident, &mut self.peers)?;
        if state.invite(&parsed.invite_id).is_some_and(|r| r.invite.requires_approval) {
            return Err(local("this server asks you to apply: your application has to be accepted first"));
        }
        let seq = conn.join_guild(&session, &self.me, &parsed, &state)?;
        // The keys the invite carried read the names made up to when it was; a copy made for this device (by whoever is next here) reads the rest.
        let mut names = NameRing::new(parsed.guild);
        names.merge(name_keys);
        self.enter_guild(conn, session, parsed.guild, server, seq, names)
    }

    /// Everything after being let in: joins the channels' groups and adds the guild to this client.
    pub(super) fn enter_guild(&mut self, mut conn: GuildServer<PinnedTls>, session: GuildSession, guild: GuildId, server: Enrollment, seq: u64, names: NameRing) -> Result<GuildId> {
        let state = conn.state(&session, &guild, &mut self.ident, &mut self.peers)?;
        // Best effort: without the pin a move of this account is not recognised here, but nothing else depends on it.
        let state = if state.pin(&self.me.account).is_none() && conn.submit_event(&session, &self.me, &state, EventBody::ArkPin { genesis: self.me.log.genesis_hash() }).is_ok() {
            conn.state(&session, &guild, &mut self.ident, &mut self.peers)?
        } else {
            state
        };
        let mut channels = Vec::new();
        // Each channel's join adds a guild event, so the head must be fresh for the next one.
        let wanted: Vec<(ChannelId, String, bool)> = state
            .channels()
            .filter(|c| c.kind.carries_messages() || c.kind.is_voice())
            .map(|c| (c.id, names.name(&c.meta, Kind::Channel), c.kind.is_voice()))
            .collect();
        let mut state = state;
        for (id, name, voice) in wanted {
            // A channel nobody has opened yet has no group to join; it is picked up later by `poll`.
            if let Ok(session_ch) =
                conn.join_channel(&session, &self.me, &self.dev, &self.peers, &state, id, seq)
            {
                channels.push(LiveChannel {
                    id,
                    name,
                    voice,
                    roster: vec![],
                    session: session_ch,
                    history: vec![],
                    deferred: Vec::new(),
                keyed: None,
                });
                state = conn.state(&session, &guild, &mut self.ident, &mut self.peers)?;
            }
        }
        self.guilds.push(LiveGuild {
            admin: GuildAdmin::default(),
            presence: Default::default(),
            invite_links: Default::default(),
            webhook_urls: Default::default(),
            moved: None,
            reach: Reach { last_ok: UtcMicros::now().as_unix_micros(), ..Reach::default() },
            known_log: vec![],
            warning: None,
            id: guild,
            server,
            name: names.name(state.meta(), Kind::Guild),
            names,
            conn: Some((conn, session)),
            channels,
        });
        self.save()?;
        Ok(guild)
    }
}

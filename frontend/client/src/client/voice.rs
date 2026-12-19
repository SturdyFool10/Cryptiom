//! Voice calls: joining and leaving, the call's keys and roster, and its audio settings.

use super::*;

impl Client {
    // ---- voice ------------------------------------------------------------------------------------

    /// Adds a voice channel (it gets a text chat automatically).
    pub fn add_voice_channel(&mut self, guild: &GuildId, name: &str) -> Result<ChannelId> {
        self.create_channel(guild, name, NewChannel::Voice, None)
    }

    pub fn call(&self) -> Option<CallView> {
        self.call.as_ref().map(|c| {
            let camera = c.handle.camera();
            let st = c.handle.status.lock_or_recover();
            let slots = st.speaking();
            let roster = self
                .guilds
                .iter()
                .flat_map(|g| &g.channels)
                .find(|ch| ch.id == c.channel)
                .map(|ch| ch.roster.as_slice())
                .unwrap_or(&[]);
            let mut speaking: Vec<String> = roster
                .iter()
                .filter(|p| slots.contains(&p.slot))
                .map(|p| Self::peer_hex(&p.account))
                .collect();
            // You show as speaking when sound of yours is being sent, which the gate and its hold time decide, as it does for the people who hear you.
            if !c.muted && st.last_loud.is_some_and(|at| at.elapsed() < crate::call::SPEAKING_FOR) {
                speaking.push(self.my_sender_id());
            }
            // Who is losing what on the way up, by account instead of by slot.
            let up_loss: Vec<(String, u16)> = st
                .link
                .up_loss
                .iter()
                .filter_map(|(slot, loss)| {
                    let account = if *slot == c.slot { self.my_sender_id() } else { roster.iter().find(|p| p.slot == *slot).map(|p| Self::peer_hex(&p.account))? };
                    Some((account, *loss))
                })
                .collect();
            let quality = cryptiom_client_model::app::CallQuality {
                relay_overloaded: st.link.relay_overloaded,
                computer_behind: st.computer_behind,
                down_loss: st.link.down_loss_permille,
                up_loss,
                bitrate_kbps: self.call_settings(&c.guild, &c.channel).voice_bitrate(),
                format: self.call_settings(&c.guild, &c.channel).voice_format,
                send_channels: st.send_channels,
                my_up_loss: st.link.up_loss.get(&c.slot).copied().unwrap_or(0),
                send_width: st.send_width.map(|w| (w * 1000.0) as u16),
                heard_stereo: st.heard_width.values().filter(|(w, at)| at.elapsed() < std::time::Duration::from_secs(3) && *w >= 0.05).count().min(255) as u8,
                heard_mono: st.heard_width.values().filter(|(w, at)| at.elapsed() < std::time::Duration::from_secs(3) && *w < 0.05).count().min(255) as u8,
            };
            CallView {
                guild: c.guild,
                channel: c.channel,
                muted: c.muted,
                deafened: c.deafened,
                error: st.error.clone(),
                speaking,
                epoch: c.ring.call_keys().epoch,
                quality,
                started_micros: roster.iter().map(|p| p.call_started_local_micros).filter(|n| *n > 0).min().unwrap_or(0),
                camera: c.camera,
                camera_encoder: camera.as_ref().and_then(|i| i.encoder.clone()),
                camera_error: camera.and_then(|i| i.error),
            }
        })
    }

    /// The bitrate a voice channel was given (0 when none).
    pub(super) fn channel_bitrate(&self, guild: &GuildId, channel: &ChannelId) -> u32 {
        let id = hex(channel.as_bytes());
        self.guilds.iter().find(|g| g.id == *guild).and_then(|g| g.admin.layout.iter().find(|l| l.id == id)).map_or(0, |l| l.bitrate_kbps)
    }

    /// Whether lossless voice is allowed in a voice channel.
    pub(super) fn channel_lossless(&self, guild: &GuildId, channel: &ChannelId) -> bool {
        let id = hex(channel.as_bytes());
        self.guilds.iter().find(|g| g.id == *guild).and_then(|g| g.admin.layout.iter().find(|l| l.id == id)).is_some_and(|l| l.lossless)
    }

    /// The sound settings as a call in `channel` uses them: the person's own, except that the bitrate is the channel's, and that lossless voice is Opus for music
    /// unless the channel allows it.
    pub(super) fn call_settings(&self, guild: &GuildId, channel: &ChannelId) -> cryptiom_client_model::audio::Audio {
        use cryptiom_client_model::audio::VoiceFormat;
        let mut settings = self.audio_settings.clone();
        settings.voice_kbps = self.channel_bitrate(guild, channel);
        if settings.voice_format.is_lossless() && !self.channel_lossless(guild, channel) {
            settings.voice_format = VoiceFormat::OpusMusic;
        }
        settings
    }

    /// Sets the bitrate of a voice channel (0 for the default): the one everyone in its call sends at, from the next frame on; and whether lossless voice is
    /// allowed in it. Needs permission to manage it.
    pub fn set_voice_bitrate(&mut self, guild: &GuildId, channel: &ChannelId, kbps: u32, lossless: bool) -> Result<()> {
        use cryptiom_client_model::audio::{MAX_KBPS, MIN_KBPS};
        let kbps = if kbps == 0 { 0 } else { kbps.clamp(MIN_KBPS, MAX_KBPS) };
        let gi = self.index(guild)?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let mut ch = state.channel(channel).cloned().ok_or_else(|| local("that channel is not there"))?;
                if !ch.kind.is_voice() {
                    return Err(local("only a voice channel has a bitrate"));
                }
                let plain = voice_meta(&c.name_ring(gi).name(&ch.meta, Kind::Channel), kbps, lossless);
                ch.meta = c.sealed_meta(gi, &state, plain, Kind::Channel)?;
                conn.submit_event(session, &c.me, &state, EventBody::ChannelUpsert { channel: ch })?;
                Ok(())
            })
        })?;
        self.poll_one(gi)?;
        self.save()
    }

    /// Joins a voice channel and starts sending and receiving audio. Leaves any call you were in.
    pub fn join_call(&mut self, guild: &GuildId, channel: &ChannelId) -> Result<()> {
        let settings = self.call_settings(guild, channel);
        self.join_call_with(guild, channel, move |mic| Ok(Box::new(EngineAudio::open(mic, &settings)?)))
    }

    /// Takes the sound settings (the devices, and each person's volume and output); a call in progress follows them at once.
    pub fn set_audio(&mut self, audio: cryptiom_client_model::audio::Audio) {
        self.audio_settings = audio;
        self.push_call_audio();
    }

    /// Tells the call in progress (if any) the sound settings, who is in it, and how each person is to be heard. Done when the settings change, when a call starts,
    /// and (for the people) on every poll, so the call never plays by defaults while the settings say otherwise.
    pub(super) fn push_call_audio(&self) {
        let Some(call) = self.call.as_ref() else { return };
        let roster = self.guilds.iter().flat_map(|g| &g.channels).find(|ch| ch.id == call.channel).map(|ch| ch.roster.clone()).unwrap_or_default();
        let me = self.me.account;
        call.handle.configure(self.call_settings(&call.guild, &call.channel));
        call.handle.set_people(roster.iter().filter(|p| p.account != me).map(|p| p.slot).collect());
        for p in roster.iter().filter(|p| p.account != me) {
            let person = self.audio_settings.person(&Self::peer_hex(&p.account));
            call.handle.set_route(p.slot, person.gain(), person.output.clone(), person.azimuth.map(f32::from));
        }
    }

    /// Like [`join_call`](Self::join_call) with a chosen audio system (tests use a synthetic one). The closure
    /// runs on the call thread and gets whether a microphone is wanted.
    pub fn join_call_with(
        &mut self,
        guild: &GuildId,
        channel: &ChannelId,
        open_audio: impl FnOnce(bool) -> Result<Box<dyn crate::audio::AudioBackend>> + Send + 'static,
    ) -> Result<()> {
        if self.call.is_some() {
            self.leave_call()?;
        }
        let gi = self.index(guild)?;
        let ci = live_mut!(self, gi)
            .channels
            .iter()
            .position(|c| &c.id == channel && c.voice)
            .ok_or_else(|| local("that is not a voice channel"))?;
        let (roster, grant, ring) = self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                conn.sync_channel(
                    session,
                    &c.me,
                    &c.dev,
                    &c.peers,
                    &state,
                    &mut live_channel_mut!(c, gi, ci).session,
                )?;
                let roster = conn.voice_join(session, &c.me, &c.dev, guild, channel)?;
                let grant = conn.voice_media(session, guild, channel)?;
                let sess = &live_channel_mut!(c, gi, ci).session;
                let leaf = sess
                    .leaf_of(&c.me.device_id())
                    .ok_or_else(|| local("this device is not in the channel's key group"))?;
                Ok((
                    roster,
                    grant,
                    crate::keyring::Keyring::new(leaf, sess.epoch())
                        .map_err(|e| local(format!("making this device's call key: {e}")))?,
                ))
            })
        })?;
        let me = self.me.account;
        let mine = roster
            .iter()
            .find(|p| p.account == me)
            .cloned()
            .ok_or_else(|| local("the server did not add you to the call"))?;
        let relay = pick_relay(
            &grant.relay_address,
            reached_host(&live_mut!(self, gi).server).as_deref(),
        )
        .ok_or_else(|| {
            ClientError::Network(format!(
                "cannot resolve the voice relay {}",
                grant.relay_address
            ))
        })?;
        let can_speak = mine.speaker;
        tracing::info!(can_speak, slot = grant.slot, "joined the call");
        if !can_speak {
            // Not hearing anyone is obvious; not being heard is not, so the person is told.
            self.notices.push("You can listen here but not speak: you do not have the Speak permission in this voice channel. Ask someone who manages the channel or server.".into());
        }
        let started = crate::call::start(
            CallSetup {
                relay,
                slot: grant.slot,
                session_key: grant.session_key,
                ticket: grant.ticket.clone(),
                keys: ring.call_keys(),
                can_speak,
            },
            move || open_audio(can_speak),
        );
        let handle = match started {
            Ok(h) => h,
            Err(e) => {
                // Do not stay listed in a call we cannot hear.
                let _ = self.with_retry(gi, |c| {
                    c.with_conn(gi, |conn, session, _| conn.voice_leave(session, guild))
                });
                return Err(e);
            }
        };
        live_channel_mut!(self, gi, ci).roster = roster;
        let beat = Heartbeat::start(live_mut!(self, gi).server.clone(), *guild, live_mut!(self, gi).conn.as_ref().map(|(_, s)| s.token.clone()).unwrap_or_default());
        self.call = Some(ActiveCall {
            heartbeat: beat,
            guild: *guild,
            channel: *channel,
            handle,
            until: grant.session_until,
            muted: false,
            deafened: false,
            server_muted: false,
            server_deafened: false,
            live: false,
            camera: false,
            priority: false,
            slot: grant.slot,
            ring,
        });
        // The call starts with the settings (the channel's bitrate, the person's devices, volumes and places), not with the defaults until the next poll.
        self.push_call_audio();
        // Key everyone in the call right away rather than at the next poll.
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                c.voice_upkeep(gi, ci, &state, conn, session)
            })
        })?;
        Ok(())
    }

    pub fn leave_call(&mut self) -> Result<()> {
        let Some(call) = self.call.take() else {
            return Ok(());
        };
        call.handle.stop();
        let gi = self.index(&call.guild)?;
        // The call is over on this computer whatever the server says: telling it is best effort (it drops anyone who stops beating within seconds anyway), and not being able
        // to must never leave the window showing a call that is not there.
        let told = self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, _| {
                conn.voice_leave(session, &call.guild)
            })
        });
        if let Err(e) = told {
            tracing::debug!(error = %e, "could not tell the server that this device left the call");
            self.notices.push("You left the call, but the server could not be told just now; it will notice in a few seconds.".into());
        }
        if let Some(ch) = live_mut!(self, gi)
            .channels
            .iter_mut()
            .find(|c| c.id == call.channel)
        {
            ch.roster.retain(|p| p.slot != call.slot);
        }
        Ok(())
    }

    /// Mutes or deafens yourself. Deafening also mutes, as in every voice app.
    pub fn set_call_state(&mut self, muted: bool, deafened: bool, live: bool, priority: bool) -> Result<()> {
        let muted = muted || deafened;
        let Some(call) = self.call.as_mut() else {
            return Err(local("you are not in a call"));
        };
        call.muted = muted;
        call.deafened = deafened;
        call.live = live;
        call.priority = priority;
        call.handle.set_muted(muted);
        call.handle.set_deafened(deafened);
        self.send_call_state()
    }

    /// Says whether this device's camera is on (the server may refuse: the channel may not allow cameras).
    pub(super) fn set_camera_state(&mut self, on: bool) -> Result<()> {
        let Some(call) = self.call.as_mut() else {
            return Err(local("you are not in a call"));
        };
        let before = call.camera;
        call.camera = on;
        let sent = self.send_call_state();
        // A refusal leaves the camera as it was.
        if sent.is_err()
            && let Some(call) = self.call.as_mut()
        {
            call.camera = before;
        }
        sent
    }

    /// Tells the server how this device's call stands: muted, deafened, live, priority and camera.
    fn send_call_state(&mut self) -> Result<()> {
        let Some(call) = self.call.as_ref() else {
            return Err(local("you are not in a call"));
        };
        let (guild, muted, deafened, live, priority, camera) = (call.guild, call.muted, call.deafened, call.live, call.priority, call.camera);
        let gi = self.index(&guild)?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, _| {
                conn.voice_state(session, &guild, muted, deafened, live, priority, camera)
            })
        })
    }

    /// Receives the keys other participants sent, replaces this device's key when the roster or the channel's keys
    /// changed (or it is ten minutes old), and sends the current key to everyone in the call who lacks it.
    pub(super) fn call_key_upkeep(
        &mut self,
        gi: usize,
        ci: usize,
        conn: &mut GuildServer<PinnedTls>,
        session: &GuildSession,
    ) -> Result<()> {
        let (guild, channel) = (live_mut!(self, gi).id, live_channel_mut!(self, gi, ci).id);
        let Some(mut call) = self.call.take() else {
            return Ok(());
        };
        let result = self.call_key_work(&mut call, gi, ci, guild, channel, conn, session);
        self.call = Some(call);
        result
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn call_key_work(
        &mut self,
        call: &mut ActiveCall,
        gi: usize,
        ci: usize,
        guild: GuildId,
        channel: ChannelId,
        conn: &mut GuildServer<PinnedTls>,
        session: &GuildSession,
    ) -> Result<()> {
        use std::collections::BTreeSet;
        let roster = live_channel_mut!(self, gi, ci).roster.clone();
        let me = self.me.device_id();
        // Who is in the call is the server's word; who may hear it is not. A call key goes only to devices that are in the channel's key group, which is made of members the guild's
        // signed log admitted and the account key logs certify, so a server cannot list someone who is not there and be sent every speaker's key.
        let mut in_group: BTreeSet<cryptiom_core::DeviceId> = BTreeSet::new();
        for p in &roster {
            if live_channel_mut!(self, gi, ci).session.leaf_of(&p.device).is_some() {
                in_group.insert(p.device);
            }
        }
        let devices: BTreeSet<cryptiom_core::DeviceId> = roster.iter().map(|p| p.device).filter(|d| *d == me || in_group.contains(d)).collect();
        let mut changed = call.ring.forget_absent(&devices);

        // A key from someone cannot be opened until this device knows their computer: a person who has only just joined, or added a computer, is not in the cache
        // yet. Their key log is asked for (not at every poll), before the keys are read.
        for p in roster.iter().filter(|p| p.device != me) {
            if (!self.peers.knows(&p.account) || self.peers.device_key_for(&p.account, &p.device).is_none()) && call.ring.lookup_due(p.device) {
                self.peers.mark_stale(&p.account);
                if p.account.issuer == self.me.account.issuer {
                    let _ = self.peers.refresh(&mut self.ident, [p.account]);
                } else {
                    let _ = conn.learn(session, &mut self.ident, &mut self.peers, vec![p.account]);
                }
            }
        }

        // Keys sent to this device. Each must be signed by a device the sender's account certifies, and the sender must be in this call and in the channel's key group.
        // The mailbox is read once (from the cursor on), so a key that cannot be used yet is put aside and tried again at the next poll, not lost: dropping it would
        // leave this device deaf to that person for good (they send their key once), with nothing to say why.
        let mut waiting = std::mem::take(&mut call.ring.pending);
        for (n, sealed) in conn.voice_keys(session, &guild, &channel, call.ring.cursor)? {
            call.ring.cursor = call.ring.cursor.max(n);
            waiting.push((sealed, std::time::Instant::now()));
        }
        for (sealed, first_seen) in waiting {
            let peers = &self.peers;
            let opened = cryptiom_voice::CallKeyGrant::open(&sealed, &me, &self.me.device_hpke, &guild, &channel, UtcMicros::now(), &|a, d| peers.device_key_for(a, d));
            let outcome: std::result::Result<bool, (&str, bool)> = match opened {
                // Meant for another call or computer: nothing to wait for.
                Err(cryptiom_voice::CallKeyError::WrongTarget) => continue,
                // Too old: nothing to wait for.
                Err(cryptiom_voice::CallKeyError::Stale) => Err(("the key is too old", false)),
                // Does not open, or its sender's computer is not known yet: the second may be put right by the key log lookup above.
                Err(_) => Err(("the sender's computer is not known yet, or the key is not theirs", true)),
                Ok(grant) => {
                    let in_call = roster.iter().any(|p| p.device == grant.sender_device && p.account == grant.sender);
                    match (in_call, live_channel_mut!(self, gi, ci).session.leaf_of(&grant.sender_device)) {
                        (true, Some(leaf)) => Ok(call.ring.accept(&grant, leaf)),
                        (false, _) => Err(("the sender is not in the call yet", true)),
                        (true, None) => Err(("the sender is not in the channel's key group yet", true)),
                    }
                }
            };
            match outcome {
                Ok(newer) => changed |= newer,
                Err((why, may_come_right)) if may_come_right && first_seen.elapsed() < cryptiom_constants::frontend::client::keyring::PENDING_FOR => {
                    if first_seen.elapsed() < std::time::Duration::from_millis(500) {
                        tracing::info!(reason = why, "a call key arrived before it could be used: waiting");
                    }
                    call.ring.pending.push((sealed, first_seen));
                }
                Err((why, _)) => tracing::warn!(reason = why, "a call key could not be used and was dropped: that person cannot be heard"),
            }
        }

        let epoch = live_channel_mut!(self, gi, ci).session.epoch();
        if call.ring.due(&devices, epoch) {
            call.ring
                .rotate(devices.clone(), epoch)
                .map_err(|e| local(format!("making a new call key: {e}")))?;
            changed = true;
        }

        // Seal the current key to each device that lacks it.
        let mut out = vec![];
        for target in call.ring.needs_sending_to(&devices, &me) {
            let Some(p) = roster.iter().find(|p| p.device == target) else {
                continue;
            };
            if !self.peers.knows(&p.account) {
                if p.account.issuer == self.me.account.issuer {
                    let _ = self.peers.refresh(&mut self.ident, [p.account]);
                } else {
                    let _ = conn.learn(session, &mut self.ident, &mut self.peers, vec![p.account]);
                }
            }
            let Some(cert) = self
                .peers
                .log_of(&p.account)
                .and_then(|l| l.active_device(&target, UtcMicros::now()).ok().cloned())
            else {
                continue;
            };
            let Ok(pk) = cryptiom_crypto_suite::hpke::HpkePublicKey::from_bytes(&cert.hpke_key)
            else {
                continue;
            };
            let grant = cryptiom_voice::CallKeyGrant {
                guild,
                channel,
                sender: self.me.account,
                sender_device: me,
                recipient: target,
                generation: call.ring.generation(),
                key: call.ring.key(),
                issued_at: UtcMicros::now(),
            };
            if let Ok(sealed) = grant.seal(&self.me.device, &pk) {
                out.push((target, sealed));
            }
        }
        if !out.is_empty() {
            conn.voice_post_keys(session, &guild, &channel, &out)?;
            for (d, _) in &out {
                call.ring.mark_sent(*d);
            }
        }
        if changed {
            call.handle.set_keys(call.ring.call_keys());
        }
        Ok(())
    }

    /// For tests and the call panel: this call's key generation and how many other devices' keys are held.
    pub fn call_key_info(&self) -> Option<(u64, usize)> {
        self.call
            .as_ref()
            .map(|c| (c.ring.generation(), c.ring.peers_held()))
    }

    /// What a device in a call does on its own short beat, apart from the slower poll (which can fail or stall on things that have nothing to do with the
    /// call): re-reads just its roster so that people joining, leaving, muting and deafening show at once. Returns whether
    /// the people in the call changed. Does nothing outside a call.
    pub fn call_tick(&mut self) -> Result<bool> {
        self.tend_camera();
        let Some((guild, channel)) = self.call.as_ref().map(|c| (c.guild, c.channel)) else { return Ok(false) };
        let gi = self.index(&guild)?;
        let Some(ci) = live_mut!(self, gi).channels.iter().position(|ch| ch.id == channel) else { return Ok(false) };
        let before = std::mem::take(&mut self.presence_changed);
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let fresh = conn.voice_roster(session, &guild, &channel)?;
                if !same_people(&live_channel_mut!(c, gi, ci).roster, &fresh) {
                    c.presence_changed = true;
                }
                live_channel_mut!(c, gi, ci).roster = fresh;
                c.apply_call_roster(gi, ci, conn, session)
            })
        })?;
        let changed = self.presence_changed;
        self.presence_changed |= before;
        Ok(changed)
    }

    /// Applies the roster of the call this device is in: what the server says about each person decides what is heard, and a device the roster no
    /// longer lists is out of the call (a moderator moved it, or it was swept). Run with every poll and, much faster, by [`Client::call_tick`].
    pub(super) fn apply_call_roster(&mut self, gi: usize, ci: usize, conn: &mut GuildServer<PinnedTls>, session: &GuildSession) -> Result<()> {
        let (guild, channel) = (live_mut!(self, gi).id, live_channel_mut!(self, gi, ci).id);
        let roster = live_channel_mut!(self, gi, ci).roster.clone();
        let me = self.me.account;
        let mine = roster.iter().find(|p| p.account == me).cloned();
        let Some(mine) = mine else {
            // A moderator took this device out of the call (or sent it to another one).
            if let Some(call) = self.call.take() {
                call.handle.stop();
            }
            match conn.voice_moved(session, &guild) {
                Ok(Some(to)) => {
                    self.pending_follow = Some((guild, to));
                    self.notices.push("A moderator moved you to another voice channel.".into());
                }
                _ => self.notices.push("You were taken out of the call.".into()),
            }
            return Ok(());
        };
        let settings_now = self.call_settings(&guild, &channel);
        if let Some(c) = self.call.as_mut() {
            // What the server says about each person decides what is heard: the relay already holds them to it, and this device
            // drops their audio at once rather than waiting for their ticket to run out.
            let unheard: Vec<u32> = roster.iter().filter(|p| p.server_muted && p.account != me).map(|p| p.slot).collect();
            let loud: Vec<u32> = roster.iter().filter(|p| p.priority).map(|p| p.slot).collect();
            c.handle.set_roles(unheard, loud);
            // How each person is heard here: their volume, and where they go.
            c.handle.configure(settings_now.clone());
            c.handle.set_people(roster.iter().filter(|p| p.account != me).map(|p| p.slot).collect());
            // Pictures are shown only from people the server says have a camera on.
            c.handle.set_video_from(roster.iter().filter(|p| p.camera && p.account != me).map(|p| p.slot).collect());
            for p in roster.iter().filter(|p| p.account != me) {
                let person = self.audio_settings.person(&Self::peer_hex(&p.account));
                c.handle.set_route(p.slot, person.gain(), person.output.clone(), person.azimuth.map(f32::from));
            }
            if mine.server_muted && !c.server_muted {
                c.handle.set_muted(true);
            }
            if mine.server_deafened && !c.server_deafened {
                c.handle.set_deafened(true);
            }
            if (mine.server_muted != c.server_muted) || (mine.server_deafened != c.server_deafened) {
                // Their ticket must change now, not when the old one runs out.
                c.until = UtcMicros::from_unix_micros(0);
            }
            c.server_muted = mine.server_muted;
            c.server_deafened = mine.server_deafened;
            if !mine.server_muted && !c.muted {
                c.handle.set_muted(false);
            }
            if !mine.server_deafened && !c.deafened {
                c.handle.set_deafened(false);
            }
        }
        Ok(())
    }

    /// Per-poll upkeep of voice channels: who is in them, and (for the one you are in) new keys and a fresh
    /// relay ticket before the old one ends.
    pub(super) fn voice_upkeep(
        &mut self,
        gi: usize,
        ci: usize,
        state: &cryptiom_guild_state::GuildState,
        conn: &mut GuildServer<PinnedTls>,
        session: &GuildSession,
    ) -> Result<()> {
        let (guild, channel) = (live_mut!(self, gi).id, live_channel_mut!(self, gi, ci).id);
        let fresh = conn.voice_roster(session, &guild, &channel)?;
        // Someone joined, left, muted, deafened or went live: the window's snapshot is made again, which is what the lists of people in calls are drawn from.
        if !same_people(&live_channel_mut!(self, gi, ci).roster, &fresh) {
            self.presence_changed = true;
        }
        live_channel_mut!(self, gi, ci).roster = fresh;
        conn.sync_channel(
            session,
            &self.me,
            &self.dev,
            &self.peers,
            state,
            &mut live_channel_mut!(self, gi, ci).session,
        )?;
        let in_this_call = self.call.as_ref().is_some_and(|c| c.channel == channel);
        if in_this_call {
            self.call_key_upkeep(gi, ci, conn, session)?;
            self.apply_call_roster(gi, ci, conn, session)?;
            let renew = self.call.as_ref().is_some_and(|c| {
                c.until.as_unix_micros() - UtcMicros::now().as_unix_micros() < 20_000_000
            });
            if renew {
                let grant = conn.voice_media(session, &guild, &channel)?;
                if let Some(c) = self.call.as_mut() {
                    c.handle.renew(grant.session_key, grant.ticket);
                    c.until = grant.session_until;
                }
            }
        }
        Ok(())
    }
}

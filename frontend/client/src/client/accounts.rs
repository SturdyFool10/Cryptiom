//! The account: making it, its computers, passkeys, password, the vault, and moving it to another identity server.

use super::*;

impl Client {
    /// Creates an account on the home server `home_link` and a new encrypted profile. Returns the client and
    /// the recovery codes, which are shown once and not kept.
    pub fn create_account(
        profile_path: &std::path::Path,
        passphrase: &str,
        home_link: &str,
        handle: &str,
        password: &str,
        realm_invite: Option<&str>,
    ) -> Result<(Self, Vec<String>)> {
        Self::create_account_with(profile_path, passphrase, home_link, handle, password, realm_invite, &[])
    }

    /// [`Client::create_account`] with answers to the server's application form, for servers that ask one.
    pub fn create_account_with(
        profile_path: &std::path::Path,
        passphrase: &str,
        home_link: &str,
        handle: &str,
        password: &str,
        realm_invite: Option<&str>,
        application: &[String],
    ) -> Result<(Self, Vec<String>)> {
        let handle = handle.trim().to_lowercase();
        let handle = handle.as_str();
        // One pasted link is enough: an invite link carries its inviter's home server, so the account is made there and
        // the community joined right after. A plain server link just makes the account.
        let (home, then_join) = if home_link.trim().starts_with("cryptiom://share/") || cryptiom_invites::parse_short_link(home_link).is_ok() {
            let r = resolve_invite(home_link, true)?;
            // The link as it was given joins afterwards (a short one carries the keys the guild's names are sealed under; the long form made from it would not).
            let then = home_link.trim().to_owned();
            (r.home.ok_or_else(|| local("this invite does not say which server to make your account on; paste your server's link first"))?, Some(then))
        } else {
            (Enrollment::parse(home_link).map_err(local)?, None)
        };
        let home_link = &home.to_link();
        let mut ident = IdentityServer::open(transport(&home)?, pinned(&home)?)?;
        // Follow the realm's own rules: an invite code, or proof of work (solved here, a few seconds), and whether an
        // administrator has to approve before sign-in.
        let invite = realm_invite.map(str::trim).filter(|s| !s.is_empty());
        let (pow, needs_approval) = match ident.registration_policy()? {
            crate::identity::Registration::InviteOnly => {
                if invite.is_none() {
                    return Err(local(
                        "this server only lets people in with an invite code from its administrator",
                    ));
                }
                (None, false)
            }
            crate::identity::Registration::Open { pow_bits, params } => {
                (Some((pow_bits, params)), false)
            }
            crate::identity::Registration::Approval { pow_bits, params, questions } => {
                if !questions.is_empty() && application.iter().all(|a| a.trim().is_empty()) {
                    return Err(ClientError::ApplicationNeeded(questions));
                }
                if application.len() != questions.len() || application.iter().any(|a| a.trim().is_empty()) {
                    return Err(local("answer every question on the application"));
                }
                (Some((pow_bits, params)), true)
            }
        };
        let me = ident.register(
            handle,
            password,
            &RegisterOptions {
                invite: invite.map(str::as_bytes),
                pow: pow.filter(|(bits, _)| *bits > 0),
                application,
            },
        )?;
        let codes = me
            .recovery
            .as_ref()
            .map(|k| {
                k.codes
                    .iter()
                    .map(|c| c.display().to_string())
                    .collect::<Vec<String>>()
            })
            .unwrap_or_default();
        let dev = mls_device(&me)?;
        let profile = Profile {
            peer_pins: Default::default(), moved_peers: Default::default(),
            home: Some(home_link.to_owned()),
            identity: me.export(),
            mls_state: dev.export_state().map_err(local)?,
            guilds: vec![],
            dms: vec![],
            dm_cursor: 0,
            verified: vec![],
            card: Default::default(),
            ignored: Default::default(),
            blocked: Default::default(),
            ping_levels: Default::default(),
            applications: Default::default(),
            ping_cursor: 0,
            sent_reports: Default::default(),
            password_verifier: Some(hex(&ident.password_verifier(handle, password)?)),
        };
        // Saved before signing in, so a registration that is waiting for approval is not lost.
        let store = ProfileStore::create(profile_path, passphrase, &profile)?;
        let tokens = match sign_in(&mut ident, &me, profile.password_verifier.as_deref(), None) {
            Ok(t) => t,
            Err(ClientError::Server {
                code: ErrorCode::Forbidden,
                ..
            }) if needs_approval => {
                return Err(local(
                    "Your registration was sent. An administrator has to approve it before you can sign in. Open Cryptiom again later and unlock with your passphrase.",
                ));
            }
            Err(e) => return Err(e),
        };
        let mut client = Self {
            store,
            profile,
            me,
            dev,
            home,
            ident,
            tokens,
            peers: PeerKeys::default(),
            guilds: vec![],
            dms: vec![],
            dm_cursor: 0,
            call: None,
            audio_settings: Default::default(),
            names: Default::default(),
            notices: vec![],
            status: Presence::default(),
            last_beat: None,
            applications_checked: None,
            pending_follow: None,
            reminded: Default::default(),
            team: None,
            owner_welcome: false,
            expression_files: Default::default(),
            next_thread: None,
            presence_changed: false,
            pings: Default::default(),
            rejoin_grace: Duration::from_secs(10),
            synced_guilds: vec![],
            push: Default::default(),
            video: Default::default(),
            camera_test: None,
            hints: Default::default(),
            cards: crate::card::Cards {
                dirty: true,
                ..Default::default()
            },
            reports: Default::default(),
            passkeys: None,
        };
        if let Err(e) = client.seal_to_password(password) {
            client.notices.push(format!("Your account was created, but its keys could not be saved for signing in on a new computer with just your password ({}). Changing your password in Settings retries it.", e.user_message()));
        }
        if let Some(link) = then_join
            && let Err(e) = client.join(&link)
        {
            // The account exists; only the join failed, and the person can retry with the same link.
            client.notices.push(format!(
                "Your account was created, but joining the community did not work: {}",
                e.user_message()
            ));
        }
        // The first account on a server owns it: find out, so the app can say so.
        client.owner_welcome = client.refresh_team().is_ok() && client.team.as_ref().is_some_and(|t| t.owner);
        Ok((client, codes))
    }

    /// Gives the client what makes and uses passkeys (a security key, a phone by QR code...). Without one, an account that
    /// has a passkey cannot be signed in to, and none can be added.
    pub fn set_passkey_provider(&mut self, provider: Box<dyn crate::passkeys::PasskeyProvider>) {
        self.passkeys = Some(provider);
    }

    /// The computers this account is signed in on, from its verified key log.
    pub fn devices(&self) -> Vec<DeviceView> {
        let now = UtcMicros::now();
        let mut list: Vec<DeviceView> = self
            .me
            .log
            .devices()
            .map(|d| DeviceView {
                id: hex(d.cert.device_id.as_bytes()),
                this_computer: d.cert.device_id == self.me.device_id(),
                added_at: d.cert.issued_at.as_unix_micros() / 1_000_000,
                revoked: d.revoked_at.is_some(),
                expired: d.cert.expires_at < now,
            })
            .collect();
        list.sort_by_key(|d| (d.revoked, !d.this_computer, d.added_at));
        list
    }

    /// Stops another computer of this account for good: its certificate is revoked in the account's log (so the realm ends
    /// its sessions and no one will accept it), and it is taken out of the key group of every channel, so it can read
    /// nothing sent from now on. It keeps whatever it already received. This computer cannot be revoked from itself.
    pub fn revoke_device(&mut self, device_hex: &str) -> Result<()> {
        let id = cryptiom_core::DeviceId::from_bytes(unhex(device_hex)?);
        if id == self.me.device_id() {
            return Err(local(
                "this is the computer you are using; revoke it from another one, or just delete its profile",
            ));
        }
        let access = self.fresh_access()?;
        let mut log = self.ident.account_log(&self.me.account)?;
        let Some(entry) = log.device(&id) else {
            return Err(local("that computer is not on this account"));
        };
        // Already revoked is fine: it lets a half-finished revocation be completed (the channel keys below).
        if entry.revoked_at.is_none() {
            let before = log.events().len();
            log.revoke_device(&self.me.ark, id, UtcMicros::now())
                .map_err(|e| local(format!("revoking the computer: {e}")))?;
            let event = log
                .events()
                .get(before)
                .ok_or_else(|| local("internal error: the revocation event is missing"))?
                .encode();
            self.ident.append_log_event(&access, &event)?;
        }
        self.me.log = log;
        // Out of every channel's key group, so nothing sent from now on can be read by it.
        let failures = self.remove_device_from_all_channels(&id);
        self.save()?;
        if failures.is_empty() {
            Ok(())
        } else {
            Err(local(format!(
                "The computer was revoked, but could not be removed from every community's keys yet ({}). Revoking it again later finishes the job.",
                failures.join("; ")
            )))
        }
    }

    /// Takes a revoked computer out of every community's channel keys. Returns what could not be done (a community that
    /// is offline), as sentences.
    pub(crate) fn remove_device_from_all_channels(
        &mut self,
        id: &cryptiom_core::DeviceId,
    ) -> Vec<String> {
        let mut failures = vec![];
        for gi in 0..self.guilds.len() {
            let Some((guild, name)) = self.guilds.get(gi).map(|g| (g.id, g.name.clone())) else {
                continue;
            };
            let outcome = self.with_retry(gi, |c| {
                c.with_conn(gi, |conn, session, c| {
                    // The server must know the computer is revoked before it will stop taking its messages.
                    conn.refresh_my_log(session)?;
                    for ci in 0..live_mut!(c, gi).channels.len() {
                        let state = conn.state(session, &guild, &mut c.ident, &mut c.peers)?;
                        conn.remove_device_from_channel(
                            session,
                            &c.me,
                            &c.dev,
                            &c.peers,
                            &state,
                            &mut live_channel_mut!(c, gi, ci).session,
                            id,
                        )?;
                    }
                    Ok(())
                })
            });
            if let Err(e) = outcome {
                failures.push(format!("{name}: {}", e.user_message()));
            }
        }
        failures
    }

    /// Writes the list of communities to the account vault (sealed with the vault key, so the realm cannot read it) so a
    /// computer set up from a recovery code can join them again. Best effort: a failure is logged, not shown.
    pub(super) fn sync_guild_list(&mut self) {
        let list = self.guild_list();
        if self.me.vault_key == [0; 32] || list == self.synced_guilds {
            return;
        }
        let outcome = (|| -> Result<()> {
            let vault_key = self.me.vault_key;
            let access = self.fresh_access()?;
            let entries = self.ident.vault_entries(&access)?;
            let current = match self.pinned_vault_entry(&entries, GUILD_LIST_ENTRY)? {
                Some(entry) => {
                    self.open_and_pin_vault_entry(entry, &vault_key, GUILD_LIST_ENTRY)?;
                    Some(entry.version)
                }
                None => None,
            };
            let content = Value::Array(
                list.iter()
                    .map(|(server, guild, name, keys)| {
                        let ring = NameRing::from_keys(GuildId::from_bytes(*guild), keys.clone());
                        Obj::new()
                            .put(0, server.as_str())
                            .put(1, guild.as_slice())
                            .put(2, name.as_str())
                            .put(3, ring.to_value())
                            .build()
                    })
                    .collect(),
            );
            let entry = cryptiom_account_vault::VaultEntry::seal(
                &vault_key,
                &self.me.device,
                GUILD_LIST_ENTRY,
                current.map_or(1, |v| v.saturating_add(1)),
                &content,
            )
            .map_err(|e| local(format!("sealing the community list: {e}")))?;
            self.ident.vault_put(&access, &entry, current)?;
            self.open_and_pin_vault_entry(&entry, &vault_key, GUILD_LIST_ENTRY)
                .map(|_| ())
        })();
        match outcome {
            Ok(()) => self.synced_guilds = list,
            Err(e) => {
                tracing::debug!(error = %e, "could not save the community list to the account vault")
            }
        }
    }

    /// The communities saved in the account vault, if any (used after recovery).
    pub(crate) fn vault_guild_list(&mut self) -> Result<Vec<GuildListItem>> {
        let access = self.fresh_access()?;
        let vault_key = self.me.vault_key;
        let entries = self.ident.vault_entries(&access)?;
        let Some(entry) = self.pinned_vault_entry(&entries, GUILD_LIST_ENTRY)? else {
            return Ok(vec![]);
        };
        let v = self.open_and_pin_vault_entry(entry, &vault_key, GUILD_LIST_ENTRY)?;
        let Value::Array(items) = v else {
            return Ok(vec![]);
        };
        Ok(items
            .iter()
            .filter_map(|g| {
                let gr = cryptiom_wire::Reader::new(g, &[0, 1, 2, 3]).ok()?;
                Some((
                    gr.text(0).ok()?.to_owned(),
                    gr.bytes_n::<16>(1).ok()?,
                    gr.text(2).ok()?.to_owned(),
                    gr.get(3).map(NameRing::from_value).unwrap_or_default(),
                ))
            })
            .collect())
    }

    /// Forgets how recently other people's key logs were fetched, so the next poll reads them again (they are otherwise
    /// reused for thirty seconds). Useful after hearing that someone added or lost a computer.
    pub fn refresh_keys(&mut self) {
        self.peers.mark_all_stale();
    }

    /// Makes a passkey with the app's provider and adds it to the account. After this, signing in needs it as well as the
    /// password. The realm's challenge lasts about two minutes, so the person has to finish by then.
    pub fn add_passkey(&mut self) -> Result<()> {
        let (rp_id, origins) = self.ident.passkey_relying_party()?;
        let challenge = self.ident.login_challenge()?;
        let user_handle = [
            self.me.account.issuer.as_bytes().as_slice(),
            self.me.account.subject.as_bytes().as_slice(),
        ]
        .concat();
        let provider = self
            .passkeys
            .as_deref_mut()
            .ok_or_else(|| local("this app has no way to make passkeys right now"))?;
        let made = provider
            .create(&crate::passkeys::PasskeyCreate {
                rp_id: &rp_id,
                origins: &origins,
                challenge,
                user_handle: &user_handle,
                user_name: &self.me.handle,
            })
            .map_err(local)?;
        let access = self.fresh_access()?;
        self.ident.add_passkey(&access, &challenge, &made.client_data_json, &made.attestation_object).map_err(|e| match e {
            ClientError::Server { code: ErrorCode::Unauthenticated | ErrorCode::Forbidden, ref message, .. } if message.contains("challenge") => local("that took longer than the two minutes the server allows; start again and finish a little faster"),
            other => other,
        })?;
        Ok(())
    }

    /// Seals this account's secret keys to `password` and stores them in the account vault, so a new computer can sign in with
    /// the username and password alone, with no other computer online. The realm holds only the sealed blob; it opens only
    /// with a key derived from the password on a device. Needs to be redone whenever the password or the account key changes.
    pub(crate) fn seal_to_password(&mut self, password: &str) -> Result<()> {
        let key = self.ident.password_seal_key(&self.me.handle, password)?;
        let content = Obj::new()
            .put(0, self.me.ark.to_bytes())
            .put(1, self.me.vault_key)
            .build();
        let access = self.fresh_access()?;
        let entries = self.ident.vault_entries(&access)?;
        let current = match self.pinned_vault_entry(&entries, PASSWORD_SEAL_ENTRY)? {
            Some(entry) => {
                self.verify_vault_entry_signature(entry, PASSWORD_SEAL_ENTRY)?;
                self.record_vault_entry_pin(entry)?;
                Some(entry.version)
            }
            None => None,
        };
        let entry = cryptiom_account_vault::VaultEntry::seal(
            &key,
            &self.me.device,
            PASSWORD_SEAL_ENTRY,
            current.map_or(1, |v| v.saturating_add(1)),
            &content,
        )
        .map_err(|e| local(format!("sealing the account keys to the password: {e}")))?;
        self.ident.vault_put(&access, &entry, current)?;
        self.open_and_pin_vault_entry(&entry, &key, PASSWORD_SEAL_ENTRY)
            .map(|_| ())
    }

    /// Whether the vault already holds a password-sealed copy of the keys.
    pub(crate) fn has_password_seal(&mut self) -> bool {
        (|| {
            let access = self.fresh_access()?;
            let entries = self.ident.vault_entries(&access)?;
            Ok::<bool, ClientError>(
                self.pinned_vault_entry(&entries, PASSWORD_SEAL_ENTRY)?
                    .is_some(),
            )
        })()
        .unwrap_or(false)
    }

    pub(super) fn pinned_vault_entry<'a>(
        &self,
        entries: &'a [cryptiom_account_vault::VaultEntry],
        entry_id: [u8; 16],
    ) -> Result<Option<&'a cryptiom_account_vault::VaultEntry>> {
        let entry = entries.iter().find(|entry| entry.entry_id == entry_id);
        if let Some(entry) = entry {
            // Reject a known stale/equivocated head even on paths that only need to know it exists.
            check_vault_pin(&self.profile, entry)?;
        } else if vault_pin(&self.profile, &entry_id)?.is_some() {
            return Err(local(format!(
                "the server omitted previously authenticated vault entry {}",
                hex(&entry_id)
            )));
        }
        Ok(entry)
    }

    /// Opens an entry only after a certified device key verifies its signature, then persists its
    /// monotonic version and signed head. Historical signatures remain valid for entries written
    /// before a device was revoked; the local version/head pin prevents accepting their rollback.
    pub(super) fn verify_vault_entry_signature(
        &self,
        entry: &cryptiom_account_vault::VaultEntry,
        expected_id: [u8; 16],
    ) -> Result<()> {
        if entry.entry_id != expected_id {
            return Err(local("the server returned the wrong vault entry"));
        }
        let signed_by_certified_device = self
            .me
            .log
            .devices()
            .filter_map(|device| device.cert.verifying_key().ok())
            .any(|device_key| entry.verify_signature(&device_key).is_ok());
        if !signed_by_certified_device {
            return Err(local("the vault entry is not signed by a certified device on this account"));
        }
        check_vault_pin(&self.profile, entry)?;
        Ok(())
    }

    pub(super) fn record_vault_entry_pin(&mut self, entry: &cryptiom_account_vault::VaultEntry) -> Result<()> {
        let old_verified = self.profile.verified.clone();
        if pin_vault_entry(&mut self.profile, entry)? && let Err(error) = self.store.save(&self.profile) {
            self.profile.verified = old_verified;
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn open_and_pin_vault_entry(
        &mut self,
        entry: &cryptiom_account_vault::VaultEntry,
        key: &[u8; 32],
        expected_id: [u8; 16],
    ) -> Result<Value> {
        self.verify_vault_entry_signature(entry, expected_id)?;
        let content = entry
            .open(key)
            .map_err(|e| local(format!("opening vault entry {}: {e}", hex(&expected_id))))?;
        self.record_vault_entry_pin(entry)?;
        Ok(content)
    }

    /// Changes the account password: the current one is checked by the realm, and the other sessions end. The saved
    /// sign-in hash is replaced, so this device keeps signing in by itself.
    pub fn change_password(&mut self, current: &str, new: &str) -> Result<()> {
        if new.len() < 8 {
            return Err(local("choose a password of at least 8 characters"));
        }
        let (old, fresh) = (
            self.ident.password_verifier(&self.me.handle, current)?,
            self.ident.password_verifier(&self.me.handle, new)?,
        );
        let access = self.fresh_access()?;
        self.ident.change_password(&access, &old, &fresh)?;
        self.profile.password_verifier = Some(hex(&fresh));
        self.save()?;
        // The keys sealed to the old password are re-sealed to the new one; if that fails the old seal still works with the old password.
        if let Err(e) = self.seal_to_password(new) {
            self.note(format!("Your password was changed, but signing in on a new computer with it needs the keys re-saved ({}). Change the password again to retry.", e.user_message()));
        }
        Ok(())
    }

    /// Moves this account to another identity server, keeping it whole: the same keys, the same account log (which now says where the
    /// account lives), and every community. Each community is told with the proof, and carries your roles and name over; old mentions of you
    /// keep pointing at you. The old server does not have to answer, or even exist. Returns the new recovery codes, which are shown once.
    ///
    /// What does not come along: conversations kept by the old server (direct messages are held by an identity server and are not
    /// transferable without it), and your other devices, which sign in to the new server and pair again.
    pub fn move_account(&mut self, new_home_link: &str, password: &str, realm_invite: Option<&str>) -> Result<Vec<String>> {
        let home = Enrollment::parse(new_home_link).map_err(local)?;
        if home.to_link() == self.home.to_link() {
            return Err(local("that is the server this account is already on"));
        }
        let mut ident = IdentityServer::open(transport(&home)?, pinned(&home)?)?;
        let invite = realm_invite.map(str::trim).filter(|s| !s.is_empty());
        let pow = match ident.registration_policy()? {
            crate::identity::Registration::InviteOnly if invite.is_none() => return Err(local("this server only lets people in with an invite code from its administrator")),
            crate::identity::Registration::InviteOnly => None,
            crate::identity::Registration::Open { pow_bits, params } => Some((pow_bits, params)),
            crate::identity::Registration::Approval { .. } => return Err(local("this server has to approve new accounts first, so an account cannot be moved there in one step")),
        };
        let old_account = self.me.account;
        let handle = self.me.handle.clone();
        // What waits at the old server is read now, while it can be: afterwards nothing is fetched from it again.
        let _ = self.poll_dms();
        let me = ident.register_moved(&handle, password, &self.me, &RegisterOptions { invite: invite.map(str::as_bytes), pow: pow.filter(|(bits, _)| *bits > 0), application: &[] })?;
        let codes = me.recovery.as_ref().map(|k| k.codes.iter().map(|c| c.display().to_string()).collect()).unwrap_or_default();
        let verifier = hex(&ident.password_verifier(&handle, password)?);
        let tokens = sign_in(&mut ident, &me, Some(&verifier), None)?;
        // From here the account is the new one. The proof every community is shown is the log as it now stands.
        let proof: Vec<Vec<u8>> = me.log.events().iter().map(|e| e.encode()).collect();
        self.dev = mls_device(&me)?;
        self.me = me;
        self.home = home;
        self.ident = ident;
        self.tokens = tokens;
        self.profile.home = Some(self.home.to_link());
        self.profile.password_verifier = Some(verifier);
        self.peers = PeerKeys::with_pins(self.peers.pins());
        // The new server's inbox starts from nothing: the place kept for the old one means nothing there.
        self.dm_cursor = 0;
        self.synced_guilds.clear();
        let old = std::mem::take(&mut self.guilds);
        for g in old {
            let (id, server, kept_names) = (g.id, g.server.clone(), g.names.clone());
            let moved = self.connect_guild(&server).and_then(|(mut conn, session)| {
                let state = conn.state(&session, &id, &mut self.ident, &mut self.peers)?;
                conn.submit_event(&session, &self.me, &state, EventBody::AccountMove { from: old_account, log: proof.clone() })?;
                let state = conn.state(&session, &id, &mut self.ident, &mut self.peers)?;
                // The log has already put this account where the old one was, so the way in it cites is the old one's (the owner's is 0).
                let seq = if *state.owner() == self.me.account { 0 } else { state.admissions().iter().find(|a| a.account == self.me.account).map_or(state.head().seq, |a| a.seq) };
                Ok((conn, session, seq))
            });
            match moved.and_then(|(conn, session, seq)| self.enter_guild(conn, session, id, server, seq, kept_names)) {
                Ok(_) => {
                    // What this device had already read stays readable here.
                    if let Some(now) = self.guilds.last_mut() {
                        for ch in &mut now.channels {
                            if let Some(before) = g.channels.iter().find(|c| c.id == ch.id) {
                                ch.history.clone_from(&before.history);
                            }
                        }
                    }
                }
                Err(e) => self.notices.push(format!("Could not carry your account into \"{}\": {e}", g.name)),
            }
        }
        self.rewrite_own_history(&old_account);
        self.save()?;
        // Everyone this account talks to is told, from the new account, with the proof.
        self.announce_move(&old_account);
        Ok(codes)
    }
}

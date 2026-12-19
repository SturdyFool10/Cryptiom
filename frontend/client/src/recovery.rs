//! Getting back into an account when no computer that has it is available (RFC 0001 section 7.6).
//!
//! A recovery code (one of the ten shown when the account was made) is the only thing that works then. It unlocks the account
//! root key, which the realm keeps only in sealed form. This computer then, signing with that key: rotates the root key,
//! certifies itself, revokes every other computer (they are presumed lost), records that a code was used, and replaces
//! the whole kit with new codes (the old ones stop working). It sets a new password, which the realm hashes as usual. It then
//! reads the list of communities from the account vault (sealed with a key from the same bundle, so the realm cannot read it)
//! and joins their channels with its own new keys.
//!
//! It does not need any other computer to be online, and no administrator can do it for you: there is no reset the operator
//! can perform, by design. Passkeys are cleared by a recovery (add them again afterwards). What you lose: anything said
//! before this computer joined, which stays on the computers that had it.

use cryptiom_account_keys::{DeviceKind, LogEvent};
use cryptiom_auth_recovery::{AccountSecretBundle, RecoveryCode, RecoveryKit, unwrap_recovery_key};
use cryptiom_core::UtcMicros;
use cryptiom_crypto_suite::hpke;
use cryptiom_crypto_suite::sign::SigningKey;
use cryptiom_pinned_tls::enroll::Enrollment;
use cryptiom_wire::{Obj, Value};

use crate::client::Client;
use crate::identity::{DeviceIdentity, IdentityServer};
use crate::profile::{Profile, ProfileStore};
use crate::{ClientError, Result};

use cryptiom_constants::frontend::client::recovery::DEVICE_CERT_DAYS;
use cryptiom_constants::frontend::client::recovery::DAY_MICROS;

fn local(m: impl Into<String>) -> ClientError {
    ClientError::Local(m.into())
}

impl Client {
    /// Recovers an account onto this computer. Returns the client and the **new** recovery codes, which must be written
    /// down now (they are shown once). `passkeys` is only used if the account still needs one afterwards, which it does not.
    #[allow(clippy::too_many_arguments)]
    pub fn recover_account(profile_path: &std::path::Path, passphrase: &str, home_link: &str, handle: &str, recovery_code: &str, new_password: &str) -> Result<(Self, Vec<String>)> {
        let handle = handle.trim().to_lowercase();
        let handle = handle.as_str();
        if new_password.chars().count() < 8 {
            return Err(local("choose a new password of at least 8 characters"));
        }
        let home = Enrollment::parse(home_link.trim()).map_err(|e| local(e.to_string()))?;
        let mut ident = IdentityServer::open(crate::client::transport(&home)?, crate::client::pinned(&home)?)?;

        // The code unlocks the sealed bundle. The realm sees only a lookup tag and a derived value, never the code.
        let code = RecoveryCode::parse(recovery_code).map_err(|e| local(format!("that is not a recovery code ({e}); a code is 26 letters and digits in groups of five")))?;
        let derived = code.derive().map_err(|e| local(format!("deriving from the recovery code: {e}")))?;
        let (account, ticket, wrapped_rk, sealed_asb) = ident.recover_start(handle, &derived.lookup, &derived.auth)?;
        let rk = unwrap_recovery_key(&code, &wrapped_rk).map_err(|e| local(format!("the recovery code did not open the account's keys ({e})")))?;
        let bundle = AccountSecretBundle::open(&rk, &sealed_asb).map_err(|e| local(format!("the account's key bundle could not be opened ({e})")))?;
        let old_ark = SigningKey::from_bytes(&bundle.ark_secret);

        // Rebuild the log from the realm's copy, check the code really belongs to this account, then extend it.
        let mut log = ident.account_log(&account)?;
        if log.current_ark().map(|k| k.to_bytes()).ok() != Some(old_ark.verifying_key().to_bytes()) {
            return Err(local("the keys in that recovery code are not this account's current ones; use a code from the newest set you were shown"));
        }
        let base = log.events().len();
        let now = UtcMicros::now();
        let new_ark = SigningKey::generate().map_err(|e| local(format!("making a new account key: {e}")))?;
        let device = SigningKey::generate().map_err(|e| local(format!("making this computer's key: {e}")))?;
        let (hpke_sk, hpke_pk) = hpke::generate_keypair();
        let others: Vec<_> = log.devices().filter(|d| d.revoked_at.is_none()).map(|d| d.cert.device_id).collect();
        let step = |e: cryptiom_account_keys::AccountKeyError| local(format!("building the recovery log events: {e}"));
        log.rotate_ark(&old_ark, &new_ark, now).map_err(step)?;
        log.add_device(&new_ark, account, &device.verifying_key(), hpke_pk.to_bytes(), DeviceKind::Person, now, DEVICE_CERT_DAYS * DAY_MICROS).map_err(step)?;
        for d in &others {
            log.revoke_device(&new_ark, *d, now).map_err(step)?;
        }
        log.record_recovery_used(&new_ark, now).map_err(step)?;
        let kit = RecoveryKit::generate().map_err(|e| local(format!("making new recovery codes: {e}")))?;
        let kit_id: [u8; 16] = cryptiom_crypto_suite::random::array().map_err(|e| local(e.to_string()))?;
        log.record_kit_replaced(&new_ark, kit_id, now).map_err(step)?;
        let events: Vec<Vec<u8>> = log.events().get(base..).unwrap_or_default().iter().map(LogEvent::encode).collect();
        let new_bundle = AccountSecretBundle { ark_secret: new_ark.to_bytes(), vault_key: bundle.vault_key, backup_key: bundle.backup_key };
        let sealed = new_bundle.seal(&kit.recovery_key).map_err(|e| local(format!("sealing the new key bundle: {e}")))?;
        let verifiers = kit.verifiers().map_err(|e| local(e.to_string()))?.into_iter().map(|v| Obj::new().put(0, v.lookup).put(1, v.auth_hash).put(2, v.wrapped_rk).build()).collect::<Vec<Value>>();
        let verifier = ident.password_verifier(handle, new_password)?;
        ident.recover_finish(&ticket, &events, &verifier, &sealed, verifiers)?;

        // Now this computer is a certified device of the account: save, sign in with the new password, rejoin.
        let codes: Vec<String> = kit.codes.iter().map(|c| c.display().to_string()).collect();
        let me = DeviceIdentity { account, handle: handle.to_owned(), ark: new_ark, device, device_hpke: hpke_sk, vault_key: bundle.vault_key, log, recovery: None };
        let dev = crate::guild::mls_device(&me)?;
        let profile = Profile { peer_pins: Default::default(), moved_peers: Default::default(), home: Some(home.to_link()), identity: me.export(), mls_state: dev.export_state().map_err(|e| local(e.to_string()))?, guilds: vec![], dms: vec![], dm_cursor: 0, verified: vec![], card: Default::default(), ignored: Default::default(), blocked: Default::default(), ping_levels: Default::default(), ping_cursor: 0, applications: Default::default(), sent_reports: Default::default(), password_verifier: Some(cryptiom_core::hex::encode(&verifier)) };
        let store = ProfileStore::create(profile_path, passphrase, &profile)?;
        let tokens = crate::client::sign_in(&mut ident, &me, profile.password_verifier.as_deref(), None)?;
        let mut client = Client::assemble(store, profile, me, dev, home, ident, tokens, None);

        client.restore_guilds_from_vault(&others);
        if let Err(e) = client.seal_to_password(new_password) {
            client.note(format!("Signing in on a new computer with just your password needs the keys re-saved, which failed ({}). Change your password in Settings to retry.", e.user_message()));
        }
        client.save_profile()?;
        Ok((client, codes))
    }

    /// Signs in on a new computer with only the username and password: no other computer and no recovery code. The realm
    /// checks the password (and the passkey, if the account has one) and hands over the account's keys, which were sealed
    /// to the password by a computer that had them. This computer then certifies itself with them and joins the communities
    /// saved in the account vault. Other computers are left alone.
    pub fn sign_in_with_password(profile_path: &std::path::Path, passphrase: &str, home_link: &str, handle: &str, password: &str, mut passkeys: Option<Box<dyn crate::passkeys::PasskeyProvider>>) -> Result<Self> {
        let handle = handle.trim().to_lowercase();
        let handle = handle.as_str();
        let home = Enrollment::parse(home_link.trim()).map_err(|e| local(e.to_string()))?;
        let mut ident = IdentityServer::open(crate::client::transport(&home)?, crate::client::pinned(&home)?)?;
        let device = SigningKey::generate().map_err(|e| local(format!("making this computer's key: {e}")))?;
        let verifier = ident.password_verifier(handle, password)?;
        let tokens = crate::client::sign_in_as(&mut ident, handle, &device.verifying_key().device_id(), &verifier, Some(&device.verifying_key()), passkeys.as_deref_mut())?;
        Self::enroll_this_computer(profile_path, passphrase, home, ident, device, tokens, handle, password, verifier, passkeys)
    }

    /// Signs in on a new computer starting from the passkey: no username to type. The authenticator offers the passkeys it holds
    /// for this server (the person picks one if it holds several accounts), the server finds the account from it and answers
    /// with the username. The passkey has to be unlocked with its PIN or fingerprint, so it is two factors alone. The password
    /// is still needed on a new computer, but only to open the account's saved keys, which are sealed to it.
    pub fn sign_in_with_passkey(profile_path: &std::path::Path, passphrase: &str, home_link: &str, password: &str, mut passkeys: Box<dyn crate::passkeys::PasskeyProvider>) -> Result<Self> {
        let home = Enrollment::parse(home_link.trim()).map_err(|e| local(e.to_string()))?;
        let mut ident = IdentityServer::open(crate::client::transport(&home)?, crate::client::pinned(&home)?)?;
        let device = SigningKey::generate().map_err(|e| local(format!("making this computer's key: {e}")))?;
        let (rp_id, origins) = ident.passkey_relying_party()?;
        let challenge = ident.login_challenge()?;
        let signed = passkeys.sign(&crate::passkeys::PasskeySign { rp_id: &rp_id, origins: &origins, challenge, credential_ids: &[], require_user_verification: true }).map_err(local)?;
        let (tokens, handle) = ident.login_with_passkey_alone(&challenge, &signed, &device.verifying_key().device_id(), Some(&device.verifying_key()))?;
        let verifier = ident.password_verifier(&handle, password)?;
        Self::enroll_this_computer(profile_path, passphrase, home, ident, device, tokens, &handle, password, verifier, Some(passkeys))
    }

    /// The shared second half of signing in on a new computer: open the saved keys with the password, certify this computer,
    /// and join the communities. `tokens` belong to a session already opened for this computer's key.
    #[allow(clippy::too_many_arguments)]
    fn enroll_this_computer(profile_path: &std::path::Path, passphrase: &str, home: Enrollment, mut ident: IdentityServer<crate::transport::PinnedTls>, device: SigningKey, tokens: crate::identity::Tokens, handle: &str, password: &str, verifier: [u8; 32], passkeys: Option<Box<dyn crate::passkeys::PasskeyProvider>>) -> Result<Self> {
        let (hpke_sk, hpke_pk) = hpke::generate_keypair();
        let account = ident.lookup(&tokens.access, handle)?;
        let sealed = ident.vault_entries(&tokens.access)?.into_iter().find(|e| e.entry_id == crate::client::PASSWORD_SEAL_ENTRY).ok_or_else(|| local("this account has no copy of its keys saved for password sign-in (it was made before that existed, or its password was changed from an older app). Add this computer from one that is signed in (Settings, Add another computer), or use a recovery code"))?;
        let key = ident.password_seal_key(handle, password)?;
        let content = sealed.open(&key).map_err(|e| local(format!("the account's saved keys did not open with this password ({e}); if the password was changed recently from another computer, give it a moment and try again")))?;
        let r = cryptiom_wire::Reader::new(&content, &[0, 1]).map_err(|e| local(format!("the account's saved keys are malformed: {e}")))?;
        let ark = SigningKey::from_bytes(&r.bytes_n(0).map_err(|e| local(e.to_string()))?);
        let vault_key: [u8; 32] = r.bytes_n(1).map_err(|e| local(e.to_string()))?;

        let mut log = ident.account_log(&account)?;
        if log.current_ark().map(|k| k.to_bytes()).ok() != Some(ark.verifying_key().to_bytes()) {
            return Err(local("the saved account keys are out of date (the account's key was replaced by a recovery); use a recovery code or add this computer from one that is signed in"));
        }
        let base = log.events().len();
        log.add_device(&ark, account, &device.verifying_key(), hpke_pk.to_bytes(), DeviceKind::Person, UtcMicros::now(), DEVICE_CERT_DAYS * DAY_MICROS).map_err(|e| local(format!("certifying this computer: {e}")))?;
        for e in log.events().get(base..).unwrap_or_default() {
            ident.append_log_event(&tokens.access, &e.encode())?;
        }

        let me = DeviceIdentity { account, handle: handle.to_owned(), ark, device, device_hpke: hpke_sk, vault_key, log, recovery: None };
        let dev = crate::guild::mls_device(&me)?;
        let profile = Profile { peer_pins: Default::default(), moved_peers: Default::default(), home: Some(home.to_link()), identity: me.export(), mls_state: dev.export_state().map_err(|e| local(e.to_string()))?, guilds: vec![], dms: vec![], dm_cursor: 0, verified: vec![], card: Default::default(), ignored: Default::default(), blocked: Default::default(), ping_levels: Default::default(), ping_cursor: 0, applications: Default::default(), sent_reports: Default::default(), password_verifier: Some(cryptiom_core::hex::encode(&verifier)) };
        let store = ProfileStore::create(profile_path, passphrase, &profile)?;
        let mut client = Client::assemble(store, profile, me, dev, home, ident, tokens, passkeys);
        client.restore_guilds_from_vault(&[]);
        client.save_profile()?;
        Ok(client)
    }
}

impl Client {
    /// Reads the community list from the account vault, joins each one's channels with this computer's keys, and takes the
    /// `lost` computers (if any) out of their key groups. Problems are shown as notices, not errors: the account itself is fine.
    pub(crate) fn restore_guilds_from_vault(&mut self, lost: &[cryptiom_core::DeviceId]) {
        let client = self;
        match client.vault_guild_list() {
            Ok(guilds) => {
                let count = guilds.len();
                for (server, guild, name, keys) in guilds {
                    match Enrollment::parse(&server) {
                        Ok(server) => client.add_known_guild(server, guild, name, keys),
                        Err(e) => client.note(format!("Could not restore {name}: its server link is damaged ({e})")),
                    }
                }
                client.join_known_guilds();
                // The computers that were lost are taken out of the communities' keys, so they read nothing new.
                let mut failures = vec![];
                for d in lost {
                    failures.extend(client.remove_device_from_all_channels(d));
                }
                failures.dedup();
                if !failures.is_empty() {
                    client.note(format!("Your old computers could not be removed from every community yet ({}); revoking them again from Settings finishes it.", failures.join("; ")));
                }
                if count > 0 {
                    client.note(format!("Restored {count} communit{}.", if count == 1 { "y" } else { "ies" }));
                }
            }
            Err(e) => client.note(format!("Your account was recovered, but its list of communities could not be read ({}). Join them again with their invite links.", e.user_message())),
        }
    }
}

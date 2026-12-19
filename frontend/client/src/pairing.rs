//! Using one account on more than one computer (RFC 0001 section 7.5).
//!
//! A computer that already has the account shows a pairing code; the new computer types it. The two run a
//! password-authenticated key exchange through the realm's relay, which carries bytes it cannot read, and a wrong code
//! fails closed (the session is burned). Over the resulting encrypted channel the new computer sends the public halves
//! of its fresh device keys, and the existing one certifies them with the account root key, records the new device in the
//! account's log, and sends back what the new device needs: the certificate, the account root key, and the list of
//! servers you are in. The new computer then signs in with the password (and passkey, if the account has one) and
//! joins the channels of each server itself, with its own keys; no other member has to be online.
//!
//! What the new computer does **not** get is anything you said before it joined: end-to-end encrypted history stays on
//! the computers that held the keys at the time.

use std::time::{Duration, Instant};

use cryptiom_account_keys::pairing::{PairedChannel, Pairing, PairingCode, Role};
use cryptiom_account_keys::{DeviceCert, DeviceKind};
use cryptiom_core::{AccountRef, ErrorCode, UtcMicros};
use cryptiom_crypto_suite::hpke;
use cryptiom_crypto_suite::sign::{SigningKey, VerifyingKey};
use cryptiom_pinned_tls::enroll::Enrollment;
use cryptiom_wire::{Obj, Reader, Value, cbor};

use crate::client::{Client, LiveGuild};
use crate::identity::{DeviceIdentity, IdentityServer};
use crate::profile::{Profile, ProfileStore};
use crate::transport::PinnedTls;
use crate::{ClientError, Result};

pub use cryptiom_constants::frontend::client::pairing::PAIRING_WAIT;
use cryptiom_constants::frontend::client::pairing::POLL;
use cryptiom_constants::frontend::client::pairing::DEVICE_CERT_DAYS;
use cryptiom_constants::frontend::client::pairing::DAY_MICROS;

fn local(m: impl Into<String>) -> ClientError {
    ClientError::Local(m.into())
}

/// What the person types on the new computer: the session id, then the code (`a1b2c3d4e5f60718-bafu-kemi-ridu-sota-4821`).
pub fn pairing_text(id: &[u8; 8], code: &PairingCode) -> String {
    format!("{}-{}", cryptiom_core::hex::encode(id), code.display())
}

/// Reads what [`pairing_text`] wrote (case and spacing forgiven).
pub fn parse_pairing_text(text: &str) -> Result<([u8; 8], PairingCode)> {
    let t: String = text.trim().to_lowercase().split_whitespace().collect::<Vec<_>>().join("-");
    let (id, code) = t.split_once('-').ok_or_else(|| local("that is not a pairing code: it looks like a1b2c3d4e5f60718-bafu-kemi-ridu-sota-4821"))?;
    let id: [u8; 8] = cryptiom_core::hex::decode_array(id).ok_or_else(|| local("the start of the pairing code should be 16 letters and digits (0-9, a-f)"))?;
    let code = PairingCode::parse(code).map_err(|e| local(format!("the words and digits of the pairing code are wrong ({e})")))?;
    Ok((id, code))
}

/// Waits for the other side to write a slot.
fn wait_for(ident: &mut IdentityServer<PinnedTls>, id: &[u8; 8], role: &str, kind: &str, deadline: Instant) -> Result<Vec<u8>> {
    loop {
        match ident.pair_get(id, role, kind) {
            Ok(Some(bytes)) => return Ok(bytes),
            Ok(None) => {}
            // The relay forgets a session that was burned: the other side saw the codes disagree, or gave up.
            Err(ClientError::Server { code: ErrorCode::NotFound, .. }) => return Err(local("the pairing ended: the code did not match, or the other computer cancelled; start again on both computers")),
            Err(e) => return Err(e),
        }
        if Instant::now() >= deadline {
            ident.pair_burn(id);
            return Err(local("the other computer did not answer in time; start again"));
        }
        std::thread::sleep(POLL);
    }
}

/// Both sides: confirm the shared key. A wrong code gives different keys, so the tags disagree and the session is burned.
fn confirm(ident: &mut IdentityServer<PinnedTls>, id: &[u8; 8], mine: &str, theirs: &str, channel: &PairedChannel, deadline: Instant) -> Result<()> {
    ident.pair_put(id, mine, "confirm", &channel.confirmation())?;
    let tag = wait_for(ident, id, theirs, "confirm", deadline)?;
    channel.verify_peer_confirmation(&tag).map_err(|_| {
        ident.pair_burn(id);
        local("the pairing code did not match, so nothing was shared; start again on both computers")
    })
}

impl Client {
    /// Adds another computer to this account. Call `on_code` with the text to type on the new computer (it appears as
    /// soon as the session is open), then this waits for it, up to [`PAIRING_WAIT`]. Returns once the new computer has been
    /// certified and given what it needs.
    pub fn pair_new_device(&mut self, mut on_code: impl FnMut(&str), wait: Duration) -> Result<()> {
        let deadline = Instant::now() + wait;
        let access = self.fresh_access()?;
        let id = self.ident.pair_open(&access)?;
        let code = PairingCode::generate().map_err(|e| local(format!("making a pairing code: {e}")))?;
        on_code(&pairing_text(&id, &code));

        let (pairing, message) = Pairing::start(Role::Existing, &code);
        self.ident.pair_put(&id, "existing", "spake", &message)?;
        let theirs = wait_for(&mut self.ident, &id, "new", "spake", deadline)?;
        let mut channel = pairing.finish(&theirs).map_err(|_| {
            self.ident.pair_burn(&id);
            local("the pairing exchange failed")
        })?;
        confirm(&mut self.ident, &id, "existing", "new", &channel, deadline)?;

        // The new computer's public keys, under the paired key (the relay sees ciphertext only).
        let request = wait_for(&mut self.ident, &id, "new", "payload", deadline)?;
        let request = channel.open(&request).map_err(|_| local("the new computer's keys could not be read; start again"))?;
        let v = cbor::decode(&request, cbor::Limits::new(1024)).map_err(|e| local(format!("the new computer sent something unreadable: {e}")))?;
        let r = Reader::new(&v, &[0, 1]).map_err(|e| local(format!("the new computer's request is malformed: {e}")))?;
        let device_key = VerifyingKey::from_bytes(&r.bytes_n(0).map_err(|e| local(e.to_string()))?).map_err(|_| local("the new computer's signing key is not valid"))?;
        let hpke_key: [u8; 32] = r.bytes_n(1).map_err(|e| local(e.to_string()))?;

        // Certify it: start from the realm's copy of the log (another computer may have added one), then add.
        let mut log = self.ident.account_log(&self.me.account)?;
        let now = UtcMicros::now();
        let before = log.events().len();
        let cert = log.add_device(&self.me.ark, self.me.account, &device_key, hpke_key, DeviceKind::Person, now, DEVICE_CERT_DAYS * DAY_MICROS).map_err(|e| local(format!("certifying the new computer: {e}")))?;
        let event = log.events().get(before).ok_or_else(|| local("internal error: the new log event is missing"))?.encode();
        self.ident.append_log_event(&access, &event)?;
        self.me.log = log;

        let guilds = self.guild_list();
        let reply = Obj::new()
            .put(0, cert.encode())
            .put(1, self.me.ark.to_bytes())
            .put(3, self.me.vault_key)
            .put(2, Value::Array(guilds.into_iter().map(|(server, guild, name, keys)| Obj::new().put(0, server.as_str()).put(1, guild.as_slice()).put(2, name.as_str()).put(3, crate::client::names::NameRing::from_keys(cryptiom_core::GuildId::from_bytes(guild), keys).to_value()).build()).collect()))
            .build();
        let sealed = channel.seal(&cbor::to_bytes(&reply)).map_err(|e| local(format!("sealing the reply: {e}")))?;
        self.ident.pair_put(&id, "existing", "payload", &sealed)?;
        self.save_profile()?;
        Ok(())
    }

    /// Makes this computer another device of an existing account: pair with a computer that has it, sign in, and join
    /// the servers that computer is in. `pairing` is the text that computer showed.
    pub fn join_account(profile_path: &std::path::Path, passphrase: &str, home_link: &str, handle: &str, password: &str, pairing: &str, passkeys: Option<Box<dyn crate::passkeys::PasskeyProvider>>) -> Result<Self> {
        let handle = handle.trim().to_lowercase();
        let handle = handle.as_str();
        let (id, code) = parse_pairing_text(pairing)?;
        let home = Enrollment::parse(home_link.trim()).map_err(|e| local(e.to_string()))?;
        let mut ident = IdentityServer::open(crate::client::transport(&home)?, crate::client::pinned(&home)?)?;
        let deadline = Instant::now() + PAIRING_WAIT;

        let device = SigningKey::generate().map_err(|e| local(format!("making this computer's key: {e}")))?;
        let (hpke_sk, hpke_pk) = hpke::generate_keypair();
        let (pairing, message) = Pairing::start(Role::New, &code);
        ident.pair_put(&id, "new", "spake", &message).map_err(|e| match e {
            ClientError::Server { code: ErrorCode::NotFound | ErrorCode::Forbidden, .. } => local("that pairing code is not open on this server; check the server link, and that the other computer is still showing the code (they last ten minutes)"),
            other => other,
        })?;
        let theirs = wait_for(&mut ident, &id, "existing", "spake", deadline)?;
        let mut channel = pairing.finish(&theirs).map_err(|_| local("the pairing exchange failed"))?;
        confirm(&mut ident, &id, "new", "existing", &channel, deadline)?;

        let request = cbor::to_bytes(&Obj::new().put(0, device.verifying_key().to_bytes()).put(1, hpke_pk.to_bytes()).build());
        ident.pair_put(&id, "new", "payload", &channel.seal(&request).map_err(|e| local(format!("sealing the request: {e}")))?)?;
        let reply = wait_for(&mut ident, &id, "existing", "payload", deadline)?;
        let reply = channel.open(&reply).map_err(|_| local("the other computer's reply could not be read; start again"))?;
        let v = cbor::decode(&reply, cbor::Limits::new(512 * 1024)).map_err(|e| local(format!("the other computer sent something unreadable: {e}")))?;
        let r = Reader::new(&v, &[0, 1, 2, 3]).map_err(|e| local(format!("the other computer's reply is malformed: {e}")))?;
        let cert = DeviceCert::decode(r.bytes(0).map_err(|e| local(e.to_string()))?).map_err(|e| local(format!("the certificate is not valid: {e}")))?;
        let ark = SigningKey::from_bytes(&r.bytes_n(1).map_err(|e| local(e.to_string()))?);
        if cert.device_id != device.verifying_key().device_id() {
            return Err(local("the other computer certified a different key than this one made; nothing was kept"));
        }

        // Trust the realm's signed log, not the other computer's say-so: it must list this device under the account's key.
        let account: AccountRef = cert.account;
        let log = ident.account_log(&account)?;
        log.active_device(&device.verifying_key().device_id(), UtcMicros::now()).map_err(|e| local(format!("the account's log does not list this computer: {e}")))?;
        if log.current_ark().map(|k| k.to_bytes()).ok() != Some(ark.verifying_key().to_bytes()) {
            return Err(local("the account root key the other computer sent is not this account's; nothing was kept"));
        }
        if account.issuer != ident.issuer {
            return Err(local("that account belongs to another server than the link you gave"));
        }

        let me = DeviceIdentity { account, handle: handle.to_owned(), ark, device, device_hpke: hpke_sk, vault_key: r.opt_bytes_n(3).map_err(|e| local(e.to_string()))?.unwrap_or([0; 32]), log, recovery: None };
        let guilds: Vec<crate::client::GuildListItem> = match r.get(2) {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(|g| {
                    let gr = Reader::new(g, &[0, 1, 2, 3]).ok()?;
                    Some((gr.text(0).ok()?.to_owned(), gr.bytes_n::<16>(1).ok()?, gr.text(2).ok()?.to_owned(), gr.get(3).map(crate::client::names::NameRing::from_value).unwrap_or_default()))
                })
                .collect(),
            _ => vec![],
        };
        Client::finish_join(profile_path, passphrase, home, ident, me, password, guilds, passkeys)
    }
}

impl Client {
    /// The servers and communities this computer is in: `(server link, guild id, name)`.
    pub(crate) fn guild_list(&self) -> Vec<crate::client::GuildListItem> {
        self.guilds_for_pairing().into_iter().map(|g: &LiveGuild| (g.server_link(), *g.id.as_bytes(), g.name.clone(), g.name_keys())).collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_join(profile_path: &std::path::Path, passphrase: &str, home: Enrollment, mut ident: IdentityServer<PinnedTls>, me: DeviceIdentity, password: &str, guilds: Vec<crate::client::GuildListItem>, mut passkeys: Option<Box<dyn crate::passkeys::PasskeyProvider>>) -> Result<Self> {
        let verifier = ident.password_verifier(&me.handle, password)?;
        let dev = crate::guild::mls_device(&me)?;
        let profile = Profile { peer_pins: Default::default(), moved_peers: Default::default(), home: Some(home.to_link()), identity: me.export(), mls_state: dev.export_state().map_err(|e| local(e.to_string()))?, guilds: vec![], dms: vec![], dm_cursor: 0, verified: vec![], card: Default::default(), ignored: Default::default(), blocked: Default::default(), ping_levels: Default::default(), ping_cursor: 0, applications: Default::default(), sent_reports: Default::default(), password_verifier: Some(cryptiom_core::hex::encode(&verifier)) };
        let store = ProfileStore::create(profile_path, passphrase, &profile)?;
        let tokens = crate::client::sign_in(&mut ident, &me, profile.password_verifier.as_deref(), passkeys.as_deref_mut())?;
        let mut client = Client::assemble(store, profile, me, dev, home, ident, tokens, passkeys);
        // Join every server's channels with this computer's own keys; one that is offline now is retried by later polls.
        for (server, guild, name, keys) in guilds {
            match Enrollment::parse(&server) {
                Ok(server) => client.add_known_guild(server, guild, name.clone(), keys),
                Err(e) => client.note(format!("Could not add {name}: its server link is damaged ({e})")),
            }
        }
        client.join_known_guilds();
        if !client.has_password_seal()
            && let Err(e) = client.seal_to_password(password)
        {
            client.note(format!("Signing in on a new computer with just your password could not be set up ({}).", e.user_message()));
        }
        client.save_profile()?;
        Ok(client)
    }
}

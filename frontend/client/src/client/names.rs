//! Names that the guild's server cannot read.
//!
//! The guild's name, its channels' names and its roles' names are sealed under a key that only members hold. The key lives in the guild's log as copies sealed to each
//! member's device (`EventBody::NameKey`), so the server orders and stores them without being able to open them. A key is replaced when someone who held it has left
//! or been removed; a new member's device gets its copy from whichever member next notices it has none (a joiner who came with an invite already has the keys the
//! invite carried). Names made before the guild had a key stay as they were until the owner's device seals them.
//!
//! Only the name field of a `meta` is sealed (key 0); colour, bitrate and the rest stay as they were, so nothing else that reads them changes. A name that cannot be
//! opened (the key has not arrived yet) is shown as a placeholder, never as the sealed bytes.

use std::collections::BTreeMap;

use super::*;
use cryptiom_crypto_suite::aead::{self, AeadKey};
use cryptiom_crypto_suite::hpke::{self, HpkePublicKey, Sealed};
use cryptiom_core::DeviceId;
use cryptiom_guild_state::NameWrap;

use cryptiom_constants::frontend::client::names::{INFO, MAX_RESEAL_PER_POLL};

/// What a name is the name of; it is part of what a sealed name is bound to, so a channel's name cannot be passed off as a role's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Guild,
    Channel,
    Role,
}

impl Kind {
    fn label(self) -> &'static [u8] {
        match self {
            Self::Guild => b"guild",
            Self::Channel => b"channel",
            Self::Role => b"role",
        }
    }

    fn placeholder(self) -> &'static str {
        match self {
            Self::Guild => "Locked server",
            Self::Channel => "locked-channel",
            Self::Role => "Locked role",
        }
    }
}

/// The name keys this device holds for one guild, by epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NameRing {
    guild: GuildId,
    keys: BTreeMap<u32, [u8; 32]>,
}

impl NameRing {
    pub(crate) fn new(guild: GuildId) -> Self {
        Self { guild, keys: BTreeMap::new() }
    }

    pub(crate) fn from_keys(guild: GuildId, keys: Vec<(u32, [u8; 32])>) -> Self {
        Self { guild, keys: keys.into_iter().collect() }
    }

    pub(crate) fn keys(&self) -> Vec<(u32, [u8; 32])> {
        self.keys.iter().map(|(e, k)| (*e, *k)).collect()
    }

    pub(crate) fn from_saved(guild: GuildId, saved: &[(u32, String)]) -> Self {
        let keys = saved.iter().filter_map(|(e, k)| Some((*e, unhex::<32>(k).ok()?))).collect();
        Self { guild, keys }
    }

    pub(crate) fn to_saved(&self) -> Vec<(u32, String)> {
        self.keys.iter().map(|(e, k)| (*e, hex(k))).collect()
    }

    pub(crate) fn holds(&self, epoch: u32) -> bool {
        self.keys.contains_key(&epoch)
    }

    pub(crate) fn add_random(&mut self, epoch: u32) -> Result<()> {
        self.keys.insert(epoch, cryptiom_crypto_suite::random::array().map_err(local)?);
        Ok(())
    }

    /// Whether anything was added.
    pub(crate) fn merge(&mut self, more: impl IntoIterator<Item = (u32, [u8; 32])>) -> bool {
        let mut added = false;
        for (e, k) in more {
            added |= self.keys.insert(e, k).is_none();
        }
        added
    }

    /// The keys as they travel (sealed to a device, or inside an invite's preview).
    pub(crate) fn to_value(&self) -> Value {
        Value::Array(self.keys.iter().map(|(e, k)| Value::Array(vec![Value::Uint(u64::from(*e)), Value::Bytes(k.to_vec())])).collect())
    }

    pub(crate) fn from_value(v: &Value) -> Vec<(u32, [u8; 32])> {
        let Value::Array(items) = v else { return Vec::new() };
        items
            .iter()
            .filter_map(|i| {
                let Value::Array(pair) = i else { return None };
                let e = u32::try_from(pair.first()?.as_u64()?).ok()?;
                let k: [u8; 32] = pair.get(1)?.as_bytes()?.try_into().ok()?;
                Some((e, k))
            })
            .collect()
    }

    fn aad(&self, kind: Kind) -> Vec<u8> {
        [b"cryptiom name v1".as_slice(), self.guild.as_bytes(), kind.label()].concat()
    }

    /// `meta` with its name (key 0) sealed under the key of `epoch`. A meta with no readable name is returned as it was.
    pub(crate) fn seal_meta(&self, meta: &[u8], kind: Kind, epoch: u32) -> Result<Vec<u8>> {
        let key = self.keys.get(&epoch).ok_or_else(|| local("this server's names are locked on this device until a member shares the key with it; try again in a moment"))?;
        let Ok(Value::Map(mut entries)) = cbor::decode(meta, cbor::Limits::new(8192)) else { return Ok(meta.to_vec()) };
        let Some(slot) = entries.iter_mut().find(|(k, v)| matches!(k, Value::Uint(0)) && matches!(v, Value::Text(_))) else { return Ok(meta.to_vec()) };
        let Value::Text(name) = &slot.1 else { return Ok(meta.to_vec()) };
        let nonce: [u8; aead::NONCE_LEN] = cryptiom_crypto_suite::random::array().map_err(local)?;
        let ct = aead::seal(&AeadKey::from_bytes(*key), &nonce, &self.aad(kind), name.as_bytes()).map_err(local)?;
        slot.1 = Value::Bytes([epoch.to_be_bytes().as_slice(), &nonce, &ct].concat());
        Ok(cbor::to_bytes(&Value::Map(entries)))
    }

    fn open_name(&self, sealed: &[u8], kind: Kind) -> Option<String> {
        let (epoch, rest) = sealed.split_first_chunk::<4>()?;
        let (nonce, ct) = rest.split_first_chunk::<{ aead::NONCE_LEN }>()?;
        let key = self.keys.get(&u32::from_be_bytes(*epoch))?;
        let plain = aead::open(&AeadKey::from_bytes(*key), nonce, &self.aad(kind), ct).ok()?;
        String::from_utf8(plain).ok()
    }

    /// `meta` as if its name had never been sealed, so everything that reads a meta works on it unchanged. A sealed name that cannot be opened here becomes a placeholder.
    pub(crate) fn open_meta(&self, meta: &[u8], kind: Kind) -> Vec<u8> {
        let Ok(Value::Map(mut entries)) = cbor::decode(meta, cbor::Limits::new(8192)) else { return meta.to_vec() };
        let Some(slot) = entries.iter_mut().find(|(k, v)| matches!(k, Value::Uint(0)) && matches!(v, Value::Bytes(_))) else { return meta.to_vec() };
        let Value::Bytes(sealed) = &slot.1 else { return meta.to_vec() };
        let name = self.open_name(sealed, kind).unwrap_or_else(|| kind.placeholder().to_owned());
        slot.1 = Value::Text(name);
        cbor::to_bytes(&Value::Map(entries))
    }

    pub(crate) fn name(&self, meta: &[u8], kind: Kind) -> String {
        meta_name(&self.open_meta(meta, kind))
    }

    /// Whether a meta's name is still plain (so it could be sealed).
    fn is_plain(meta: &[u8]) -> bool {
        matches!(cbor::decode(meta, cbor::Limits::new(8192)), Ok(v) if matches!(v.get(0), Some(Value::Text(_))))
    }
}

fn aad_for(guild: &GuildId, device: &DeviceId) -> Vec<u8> {
    [b"cryptiom name key v1".as_slice(), guild.as_bytes(), device.as_bytes()].concat()
}

impl Client {
    /// The names keys this device holds for a guild.
    pub(crate) fn name_ring(&self, gi: usize) -> NameRing {
        self.guilds.get(gi).map_or_else(|| NameRing::new(GuildId::from_bytes([0; 16])), |g| g.names.clone())
    }

    /// `meta`, sealed if the guild has a name key: the one to put in an event.
    pub(crate) fn sealed_meta(&self, gi: usize, state: &GuildState, meta: Vec<u8>, kind: Kind) -> Result<Vec<u8>> {
        match state.name_epoch() {
            0 => Ok(meta),
            epoch => self.name_ring(gi).seal_meta(&meta, kind, epoch),
        }
    }

    /// Reads the copies of the name key that were made for this device.
    fn take_name_keys(&mut self, gi: usize, state: &GuildState) -> bool {
        let (guild, device) = (state.guild_id(), self.me.device_id());
        let mut found = Vec::new();
        for w in state.name_wraps_for(&device) {
            let sealed = Sealed { enc: w.enc, ciphertext: w.sealed.clone() };
            let Ok(plain) = hpke::open(&self.me.device_hpke, INFO, &aad_for(&guild, &device), &sealed) else { continue };
            if let Ok(v) = cbor::decode(&plain, cbor::Limits::new(4096)) {
                found.extend(NameRing::from_value(&v));
            }
        }
        match self.guilds.get_mut(gi) {
            Some(g) => g.names.merge(found),
            None => false,
        }
    }

    /// Copies of `ring` sealed to every usable device of the members in `who`, as many as one event carries, for the devices in `want`.
    pub(crate) fn wrap_ring(&self, ring: &NameRing, state: &GuildState, want: impl Fn(&AccountRef, &DeviceId) -> bool, limit: usize) -> Vec<NameWrap> {
        let (payload, now) = (cbor::to_bytes(&ring.to_value()), UtcMicros::now());
        let mut out = Vec::new();
        'members: for account in state.members() {
            let log = if *account == self.me.account { Some(self.me.log.clone()) } else { self.peers.log_of(account) };
            let Some(log) = log else { continue };
            for entry in log.devices() {
                if out.len() >= limit {
                    break 'members;
                }
                let device = entry.cert.device_id;
                if !want(account, &device) {
                    continue;
                }
                let Ok(cert) = log.active_device(&device, now) else { continue };
                let Ok(pk) = HpkePublicKey::from_bytes(&cert.hpke_key) else { continue };
                let Ok(sealed) = hpke::seal(&pk, INFO, &aad_for(&state.guild_id(), &device), &payload) else { continue };
                out.push(NameWrap { account: *account, device, enc: sealed.enc, sealed: sealed.ciphertext });
            }
        }
        out
    }

    /// Replaces the name key with one the target does not get, copies for everyone else first, so that a removal can follow (the guild's rules refuse one while the target holds
    /// the current key). Nothing to do if the target holds no copy of it.
    pub(crate) fn rotate_name_key_excluding(&mut self, gi: usize, conn: &mut GuildServer<PinnedTls>, session: &GuildSession, target: &AccountRef) -> Result<()> {
        let guild = live_mut!(self, gi).id;
        let state = conn.state(session, &guild, &mut self.ident, &mut self.peers)?;
        let epoch = state.name_epoch();
        if epoch == 0 || !state.name_holders().contains(target) {
            return Ok(());
        }
        let mut ring = self.name_ring(gi);
        if !ring.holds(epoch) {
            return Err(local("this device does not hold the key this server's names are sealed under yet, so it cannot replace it; try again in a moment"));
        }
        ring.add_random(epoch + 1)?;
        let (mine, target) = (self.me.device_id(), *target);
        // This device's copy goes first, since the new key is only worth anything if whoever made it holds it.
        let mut wraps = self.wrap_ring(&ring, &state, |a, _| *a != target, usize::MAX);
        wraps.sort_by_key(|w| w.device != mine);
        for (i, batch) in wraps.chunks(cryptiom_constants::shared::guild_state::event::MAX_NAME_WRAPS).enumerate() {
            let state = conn.state(session, &guild, &mut self.ident, &mut self.peers)?;
            conn.submit_event(session, &self.me, &state, EventBody::NameKey { epoch: epoch + 1, wraps: batch.to_vec() })?;
            if i == 0 {
                if let Some(g) = self.guilds.get_mut(gi) {
                    g.names = ring.clone();
                }
            }
        }
        self.save()
    }

    /// Everything this device has to do for the guild's name key, each time it looks at the guild: take the copies made for it, and, when it holds the current
    /// key, make the first key (the owner), replace one a departed member holds (anyone), give copies to devices that lack one (anyone), and seal the names that
    /// are still plain (the owner). Returns the state afresh if anything was sent.
    pub(crate) fn tend_names(&mut self, gi: usize, conn: &mut GuildServer<PinnedTls>, session: &GuildSession, state: GuildState) -> Result<GuildState> {
        let mut dirty = self.take_name_keys(gi, &state);
        let me = self.me.account;
        let mut sent = false;
        if state.is_member(&me) {
            let epoch = state.name_epoch();
            if epoch == 0 {
                if *state.owner() == me {
                    let mut ring = self.name_ring(gi);
                    ring.add_random(1)?;
                    let mine = self.me.device_id();
                    let wraps = self.wrap_ring(&ring, &state, |_, d| *d == mine, 1);
                    conn.submit_event(session, &self.me, &state, EventBody::NameKey { epoch: 1, wraps })?;
                    if let Some(g) = self.guilds.get_mut(gi) {
                        g.names = ring;
                    }
                    dirty = true;
                    sent = true;
                }
            } else if self.name_ring(gi).holds(epoch) {
                let mut ring = self.name_ring(gi);
                if state.name_key_stale() {
                    // Someone who held the key has left: a new one, and copies for everyone still here.
                    ring.add_random(epoch + 1)?;
                    let mine = self.me.device_id();
                    let wraps = self.wrap_ring(&ring, &state, |_, d| *d == mine, 1);
                    conn.submit_event(session, &self.me, &state, EventBody::NameKey { epoch: epoch + 1, wraps })?;
                    if let Some(g) = self.guilds.get_mut(gi) {
                        g.names = ring;
                    }
                    dirty = true;
                    sent = true;
                } else {
                    let lacking = self.wrap_ring(&ring, &state, |_, d| state.name_wraps_for(d).is_empty(), cryptiom_constants::shared::guild_state::event::MAX_NAME_WRAPS);
                    if !lacking.is_empty() {
                        conn.submit_event(session, &self.me, &state, EventBody::NameKey { epoch, wraps: lacking })?;
                        sent = true;
                    }
                }
            }
        }
        let mut state = if sent { conn.state(session, &state.guild_id(), &mut self.ident, &mut self.peers)? } else { state };
        if state.is_member(&me) && *state.owner() == me && state.name_epoch() > 0 && self.name_ring(gi).holds(state.name_epoch()) {
            state = self.seal_plain_names(gi, conn, session, state)?;
        }
        if dirty {
            self.save()?;
        }
        Ok(state)
    }

    /// Seals names the owner finds still plain: the guild's, then channels' and roles', a few events at a time.
    fn seal_plain_names(&mut self, gi: usize, conn: &mut GuildServer<PinnedTls>, session: &GuildSession, mut state: GuildState) -> Result<GuildState> {
        let mut budget = MAX_RESEAL_PER_POLL;
        if NameRing::is_plain(state.meta()) && budget > 0 {
            let meta = self.sealed_meta(gi, &state, state.meta().to_vec(), Kind::Guild)?;
            conn.submit_event(session, &self.me, &state, EventBody::SettingsUpdate { meta })?;
            state = conn.state(session, &state.guild_id(), &mut self.ident, &mut self.peers)?;
            budget -= 1;
        }
        let channels: Vec<Channel> = state.channels().filter(|c| c.attached_to.is_none() && NameRing::is_plain(&c.meta)).cloned().collect();
        for mut ch in channels {
            if budget == 0 {
                return Ok(state);
            }
            ch.meta = self.sealed_meta(gi, &state, ch.meta.clone(), Kind::Channel)?;
            conn.submit_event(session, &self.me, &state, EventBody::ChannelUpsert { channel: ch })?;
            state = conn.state(session, &state.guild_id(), &mut self.ident, &mut self.peers)?;
            budget -= 1;
        }
        let roles: Vec<Role> = state.roles().filter(|r| r.id != *state.guild_id().as_bytes() && NameRing::is_plain(&r.meta)).cloned().collect();
        for mut role in roles {
            if budget == 0 {
                return Ok(state);
            }
            role.meta = self.sealed_meta(gi, &state, role.meta.clone(), Kind::Role)?;
            conn.submit_event(session, &self.me, &state, EventBody::RoleUpsert { role })?;
            state = conn.state(session, &state.guild_id(), &mut self.ident, &mut self.peers)?;
            budget -= 1;
        }
        Ok(state)
    }
}

// ---- sealed blobs: member cards and avatars, under the same key as the names -----------------------------------------------------------------------------------------------------

/// Marks a blob sealed under the name key (a signed card begins with a CBOR map byte, never with this).
const BLOB_MAGIC: &[u8] = b"\xffNK1";

impl NameRing {
    /// `plain` sealed under the key of `epoch`, bound to what it is (`what`) and to this guild.
    pub(crate) fn seal_blob(&self, what: &[u8], epoch: u32, plain: &[u8]) -> Result<Vec<u8>> {
        let key = self.keys.get(&epoch).ok_or_else(|| local("this device does not hold the key this guild's cards are sealed under yet"))?;
        let nonce: [u8; aead::NONCE_LEN] = cryptiom_crypto_suite::random::array().map_err(local)?;
        let aad = [b"cryptiom blob v1".as_slice(), self.guild.as_bytes(), what].concat();
        let ct = aead::seal(&AeadKey::from_bytes(*key), &nonce, &aad, plain).map_err(local)?;
        Ok([BLOB_MAGIC, &epoch.to_be_bytes(), &nonce, &ct].concat())
    }

    /// The blob opened: what it was if it was sealed and this device holds the key, `None` if it was sealed and cannot be opened here, and the blob itself if it was never sealed.
    pub(crate) fn open_blob(&self, what: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
        let Some(rest) = blob.strip_prefix(BLOB_MAGIC) else { return Some(blob.to_vec()) };
        let (epoch, rest) = rest.split_first_chunk::<4>()?;
        let (nonce, ct) = rest.split_first_chunk::<{ aead::NONCE_LEN }>()?;
        let key = self.keys.get(&u32::from_be_bytes(*epoch))?;
        let aad = [b"cryptiom blob v1".as_slice(), self.guild.as_bytes(), what].concat();
        aead::open(&AeadKey::from_bytes(*key), nonce, &aad, ct).ok()
    }

    /// The newest key held, which is what new blobs are sealed under (none: the guild has no key yet, and blobs are published as they were).
    pub(crate) fn newest_epoch(&self) -> Option<u32> {
        self.keys.keys().next_back().copied()
    }
}

// ---- sealed application answers -------------------------------------------------------------------------------------------------------------------------------------------------

const ANSWER_PREFIX: &str = "sealed:";
const ANSWER_INFO: &[u8] = b"cryptiom application key v1";

fn answer_aad(guild: &GuildId, applicant: &AccountRef, index: usize) -> Vec<u8> {
    [b"cryptiom answer v1".as_slice(), guild.as_bytes(), applicant.issuer.as_bytes(), applicant.subject.as_bytes(), &(index as u32).to_be_bytes()].concat()
}

impl Client {
    /// Seals an application's answers so that only those who may review applications can read them: each answer under a key made for this application, and that key to every
    /// device of the members who may admit. Nothing sealed if there are no answers; an error if there is no one to seal to (their key logs could not be had).
    pub(crate) fn seal_answers(&mut self, state: &GuildState, answers: Vec<String>) -> Result<(Vec<String>, Vec<NameWrap>)> {
        use base64::Engine;
        if answers.is_empty() {
            return Ok((answers, Vec::new()));
        }
        let guild = state.guild_id();
        let reviewers: Vec<AccountRef> = state.members().filter(|m| state.base_permissions(m).contains(Permissions::ADMIT_MEMBERS) || *state.owner() == **m).copied().collect();
        let unknown: Vec<AccountRef> = reviewers.iter().filter(|a| !self.peers.knows(a)).copied().collect();
        if !unknown.is_empty() {
            let _ = self.peers.refresh(&mut self.ident, unknown);
        }
        let key: [u8; 32] = cryptiom_crypto_suite::random::array().map_err(local)?;
        let now = UtcMicros::now();
        let mut wraps = Vec::new();
        'people: for account in &reviewers {
            let Some(log) = self.peers.log_of(account) else { continue };
            for entry in log.devices() {
                if wraps.len() >= cryptiom_constants::shared::guild_state::event::MAX_NAME_WRAPS {
                    break 'people;
                }
                let device = entry.cert.device_id;
                let Ok(cert) = log.active_device(&device, now) else { continue };
                let Ok(pk) = HpkePublicKey::from_bytes(&cert.hpke_key) else { continue };
                let aad = [ANSWER_INFO, guild.as_bytes(), self.me.account.issuer.as_bytes(), self.me.account.subject.as_bytes(), device.as_bytes()].concat();
                let Ok(sealed) = hpke::seal(&pk, ANSWER_INFO, &aad, &key) else { continue };
                wraps.push(NameWrap { account: *account, device, enc: sealed.enc, sealed: sealed.ciphertext });
            }
        }
        if wraps.is_empty() {
            return Err(local("nobody who can review applications could be reached to read your answers yet; try again in a moment"));
        }
        let sealed = answers
            .iter()
            .enumerate()
            .map(|(i, a)| {
                let nonce: [u8; aead::NONCE_LEN] = cryptiom_crypto_suite::random::array().map_err(local)?;
                let ct = aead::seal(&AeadKey::from_bytes(key), &nonce, &answer_aad(&guild, &self.me.account, i), a.as_bytes()).map_err(local)?;
                Ok(format!("{ANSWER_PREFIX}{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([nonce.as_slice(), &ct].concat())))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((sealed, wraps))
    }

    /// The answers an applicant gave, opened if they were sealed and this device is one the key was copied to; a placeholder for one that cannot be opened here.
    pub(crate) fn open_answers(&self, state: &GuildState, applicant: &AccountRef, answers: &[String]) -> Vec<String> {
        use base64::Engine;
        if !answers.iter().any(|a| a.starts_with(ANSWER_PREFIX)) {
            return answers.to_vec();
        }
        let (guild, device) = (state.guild_id(), self.me.device_id());
        let key = state.application_wraps(applicant).iter().filter(|w| w.device == device).find_map(|w| {
            let aad = [ANSWER_INFO, guild.as_bytes(), applicant.issuer.as_bytes(), applicant.subject.as_bytes(), device.as_bytes()].concat();
            let plain = hpke::open(&self.me.device_hpke, ANSWER_INFO, &aad, &Sealed { enc: w.enc, ciphertext: w.sealed.clone() }).ok()?;
            <[u8; 32]>::try_from(plain.as_slice()).ok()
        });
        answers
            .iter()
            .enumerate()
            .map(|(i, a)| {
                let Some(body) = a.strip_prefix(ANSWER_PREFIX) else { return a.clone() };
                let opened = key.and_then(|k| {
                    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body).ok()?;
                    let (nonce, ct) = raw.split_first_chunk::<{ aead::NONCE_LEN }>()?;
                    String::from_utf8(aead::open(&AeadKey::from_bytes(k), nonce, &answer_aad(&guild, applicant, i), ct).ok()?).ok()
                });
                opened.unwrap_or_else(|| "(sealed for the people who review applications; this device cannot open it)".to_owned())
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ring(epochs: &[u32]) -> NameRing {
        let mut r = NameRing::new(GuildId::from_bytes([7; 16]));
        for e in epochs {
            r.add_random(*e).unwrap();
        }
        r
    }

    #[test]
    fn a_name_is_sealed_opened_and_bound_to_what_it_names() {
        let r = ring(&[1, 2]);
        let plain = role_meta("Insiders", &RoleLook { color: 0x3BA55D, ..Default::default() });
        let sealed = r.seal_meta(&plain, Kind::Role, 2).unwrap();
        assert!(!sealed.windows(8).any(|w| w == b"Insiders"), "the name is not in what is sent");
        assert_eq!(meta_color(&sealed), 0x3BA55D, "the colour stays readable to anything that reads it");
        assert_eq!(r.name(&sealed, Kind::Role), "Insiders");
        assert_eq!(r.open_meta(&sealed, Kind::Role), plain, "opened, it is the meta it was");
        // Two seals of the same name differ, and a channel's name cannot be passed off as a role's.
        assert_ne!(sealed, r.seal_meta(&plain, Kind::Role, 2).unwrap());
        assert_eq!(r.name(&sealed, Kind::Channel), Kind::Channel.placeholder());
        // Someone with another guild's keys, or an older ring, sees a placeholder and never the sealed bytes.
        assert_eq!(ring(&[2]).name(&sealed, Kind::Role), Kind::Role.placeholder());
        assert_eq!(ring(&[1]).name(&sealed, Kind::Role), Kind::Role.placeholder());
        assert!(NameRing::new(GuildId::from_bytes([7; 16])).seal_meta(&plain, Kind::Role, 1).is_err(), "no key, no sealing");
    }

    #[test]
    fn plain_and_odd_metas_are_left_alone() {
        let r = ring(&[1]);
        let plain = name_meta("general");
        assert!(NameRing::is_plain(&plain));
        assert_eq!(r.open_meta(&plain, Kind::Channel), plain, "a name that was never sealed reads as it is");
        assert_eq!(r.seal_meta(&[], Kind::Role, 1).unwrap(), Vec::<u8>::new(), "the @everyone role has no meta");
        let sealed = r.seal_meta(&plain, Kind::Channel, 1).unwrap();
        assert!(!NameRing::is_plain(&sealed));
        assert_eq!(r.seal_meta(&sealed, Kind::Channel, 1).unwrap(), sealed, "sealing twice does nothing");
        assert_eq!(r.open_meta(b"not cbor", Kind::Guild), b"not cbor".to_vec());
    }

    #[test]
    fn the_ring_travels_and_is_saved_whole() {
        let r = ring(&[1, 2, 3]);
        let again = NameRing::from_keys(GuildId::from_bytes([7; 16]), NameRing::from_value(&r.to_value()));
        assert_eq!(again, r);
        assert_eq!(NameRing::from_saved(GuildId::from_bytes([7; 16]), &r.to_saved()), r);
        assert!(NameRing::from_value(&Value::Text("x".into())).is_empty());
    }
}

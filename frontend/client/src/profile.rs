//! The app's local profile: identity secrets, MLS state, joined guilds and message history, in one file
//! encrypted under a passphrase (Argon2id + ChaCha20-Poly1305). Nothing readable is left on disk.
//!
//! Message history lives here because a message's key is used once: after it has been read it cannot be
//! decrypted again, so the plaintext must be kept on the device that read it.

use std::io::Write;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use crypto_suite::aead::{self, AeadKey};
use crypto_suite::passphrase::{Argon2Params, KEY_FILE_PARAMS, derive_key};
use crypto_suite::random;
use serde::{Deserialize, Serialize};

use crate::{ClientError, Result};

use constants::frontend::client::profile::MAGIC;

fn bad(m: impl std::fmt::Display) -> ClientError {
    ClientError::Local(m.to_string())
}

mod b64 {
    use super::*;

    pub fn serialize<S: serde::Serializer>(b: &Vec<u8>, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&B64.encode(b))
    }

    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        B64.decode(s).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredMessage {
    pub seq: u64,
    /// Unique per message (a DM's client message id), so the same message is never stored twice.
    #[serde(default)]
    pub id: String,
    /// Hex of issuer || subject.
    pub sender: String,
    /// The display name the sender put in the message.
    #[serde(default)]
    pub name: String,
    pub text: String,
    /// Unix microseconds, as accepted by the server.
    pub at: i64,
    pub readable: bool,
    #[serde(default)]
    pub edited: bool,
    #[serde(default)]
    pub deleted: bool,
    /// Id of the message this one replies to.
    #[serde(default)]
    pub reply_to: String,
    #[serde(default)]
    pub reactions: Vec<StoredReaction>,
    #[serde(default)]
    pub files: Vec<StoredFile>,
    /// Posted through an incoming webhook: plain text nobody signed, so it is shown as unverified.
    #[serde(default)]
    pub webhook: bool,
    /// The message names you (your tag, or `@everyone` from someone who may use it).
    #[serde(default)]
    pub mentions_you: bool,
    /// The accounts the message names (hex), as its header declared them.
    #[serde(default)]
    pub mentions: Vec<String>,
    /// How the sender protected it: 0 for the channel's keys, 1 for chosen people only, 2 for not encrypted (see `Sealing`).
    #[serde(default)]
    pub sealing: u8,
    /// The key this message was opened with, kept so reporting it can show moderators the original (see `Message::msg_key`).
    #[serde(default, with = "b64")]
    pub msg_key: Vec<u8>,
    /// For a message sealed for chosen people only: the key of that inner seal.
    #[serde(default, with = "b64")]
    pub inner_key: Vec<u8>,
    /// The thread this was written in (hex id of the message it hangs from), or empty for the channel itself.
    #[serde(default)]
    pub thread: String,
    /// Set when this message is a poll (its text is the question).
    #[serde(default)]
    pub poll: Option<Box<StoredPoll>>,
    /// Each person's latest vote on this poll.
    #[serde(default)]
    pub votes: Vec<StoredVote>,
    /// Set for a row that is not a message but something the channel's members told each other (an event's place, a thread's name and
    /// members). Such rows are kept with the history, so they come and go with it, but are never shown as messages.
    #[serde(default)]
    pub system: Option<Box<StoredSystem>>,
}

/// What a channel's members told each other that is not a message.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredSystem {
    /// `event_place` or `thread`.
    pub kind: String,
    /// The event or thread this is about (hex id).
    pub subject: String,
    /// An event's place; a thread's name.
    pub text: String,
    /// A private thread's members (hex accounts).
    #[serde(default)]
    pub members: Vec<String>,
    /// A thread: private to its members.
    #[serde(default)]
    pub private: bool,
    /// A thread: put away.
    #[serde(default)]
    pub archived: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredPoll {
    pub options: Vec<String>,
    pub multi: bool,
    /// Unix microseconds; 0 never closes.
    pub ends_at: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredVote {
    /// Hex account id.
    pub by: String,
    pub choices: Vec<u32>,
}

/// A report this person sent: what it was about, kept so they can see it was sent.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredReport {
    pub guild_name: String,
    pub channel_name: String,
    pub at: i64,
    pub reason: String,
    pub note: String,
    /// Hex id of the reported message.
    pub message: String,
    pub sender: String,
    pub sender_name: String,
    /// The start of the reported message.
    pub preview: String,
}

/// A file attached to a message. `reference` holds the key to open it, so it lives only in the encrypted profile.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredFile {
    /// Hex of the ciphertext hash.
    pub id: String,
    pub name: String,
    pub media_type: String,
    pub size: u64,
    #[serde(with = "b64")]
    pub reference: Vec<u8>,
    /// The sender marked it as a spoiler.
    #[serde(default)]
    pub spoiler: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredReaction {
    pub emoji: String,
    /// Hex account ids of everyone who reacted with it.
    pub by: Vec<String>,
}

impl StoredMessage {
    /// Whether `me` (a hex account id) wrote this.
    pub fn mine_hint(&self, me: &str) -> bool {
        self.sender == me
    }
}

/// What kind of change a message made to another one.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum ModKind {
    #[default]
    Edit,
    Reaction,
    Vote,
    Delete,
}

/// A change to a message (an edit, a reaction, a vote or a delete) that arrived before the message it is about was loaded: a channel is read from its newest messages
/// backwards, so what is said about older ones is read first. It waits here, and is applied when the message arrives.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredMod {
    pub kind: ModKind,
    /// Hex id of the message it is about.
    pub target: String,
    /// Hex of who made the change.
    pub sender: String,
    /// The new text (an edit).
    #[serde(default)]
    pub text: String,
    /// The reaction (a reaction).
    #[serde(default)]
    pub emoji: String,
    /// Whether the reaction was added (else taken away).
    #[serde(default)]
    pub add: bool,
    /// What was chosen (a vote).
    #[serde(default)]
    pub choices: Vec<u32>,
    /// When it was accepted, in Unix microseconds.
    #[serde(default)]
    pub at: i64,
    /// A delete from the server itself, or from someone who may manage messages: it takes the message whoever wrote it.
    #[serde(default)]
    pub overrides: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChannelEntry {
    /// Hex.
    pub id: String,
    pub name: String,
    #[serde(with = "b64")]
    pub snapshot: Vec<u8>,
    pub history: Vec<StoredMessage>,
    /// Changes to messages not loaded yet.
    #[serde(default)]
    pub deferred: Vec<StoredMod>,
    /// A voice or stage channel (no message history).
    #[serde(default)]
    pub voice: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuildEntry {
    /// Enrollment link of the Guild Server.
    pub server: String,
    /// Hex.
    pub guild: String,
    pub name: String,
    pub channels: Vec<ChannelEntry>,
    /// Links of the invites this device made, by invite id (hex). The secret is only in the link, so it is kept here.
    #[serde(default)]
    pub invite_links: Vec<(String, String)>,
    /// Webhook id -> the URL path with its secret token. Only the maker has it; the log keeps just a hash.
    #[serde(default)]
    pub webhook_urls: Vec<(String, String)>,
    /// The guild's event log as this device last saw it (each event hex-encoded), so a server that loses part of it
    /// after a restore can be noticed and, for events this device signed, repaired.
    #[serde(default)]
    pub log: Vec<String>,
    /// The keys this guild's names are sealed under, by epoch (hex). The profile is encrypted, so these are kept like any other secret in it.
    #[serde(default)]
    pub name_keys: Vec<(u32, String)>,
    /// When this guild's server last answered this device, in Unix microseconds (0: never recorded). Kept so that a device that was away for months can say how long.
    #[serde(default)]
    pub last_ok_micros: i64,
}

/// One direct-message conversation.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DmEntry {
    /// Hex of issuer || subject.
    pub peer: String,
    pub name: String,
    /// False for someone who wrote to you first and has not been accepted: their messages wait as a request.
    pub accepted: bool,
    pub history: Vec<StoredMessage>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Profile {
    /// The newest point of each other person's account key log this device has seen (account hex, position, hash hex): a log that later does not continue from it is refused,
    /// so a realm cannot show this device one history now and another later.
    #[serde(default)]
    pub peer_pins: Vec<(String, u64, String)>,
    /// People who moved to another identity server, by the account they had and the one they have now (hex): a conversation with the old one goes on with the new one.
    #[serde(default)]
    pub moved_peers: Vec<(String, String)>,
    /// Enrollment link of the home Identity Server.
    pub home: Option<String>,
    #[serde(with = "b64")]
    pub identity: Vec<u8>,
    #[serde(with = "b64")]
    pub mls_state: Vec<u8>,
    pub guilds: Vec<GuildEntry>,
    #[serde(default)]
    pub dms: Vec<DmEntry>,
    /// Highest inbox sequence number already stored (and purged from the server).
    #[serde(default)]
    pub dm_cursor: u64,
    /// Person (hex account id) -> the safety number you confirmed with them in person or over another channel.
    #[serde(default)]
    pub verified: Vec<(String, String)>,
    /// The device-side hash of the account password (hex), kept so the app can sign in again by itself when its
    /// session ends. It is what the realm checks the password against, so it is as sensitive as the device keys, and
    /// is protected the same way: only inside this encrypted profile.
    #[serde(default)]
    pub password_verifier: Option<String>,
    /// People you ignore (their messages are hidden from you) and block (the same, and the realm refuses their direct messages
    /// and tells them so), as hex account ids. Yours alone: nobody is told about an ignore.
    #[serde(default)]
    pub ignored: Vec<String>,
    #[serde(default)]
    pub blocked: Vec<String>,
    /// How much each guild may ping this account (0 nothing, 1 only what names it, 2 every message), by hex guild id. A guild not listed is 1.
    #[serde(default)]
    pub ping_levels: std::collections::BTreeMap<String, u8>,
    /// How far into the realm's queue of pings this account has read, so a restart does not announce them again.
    #[serde(default)]
    pub ping_cursor: u64,
    /// Reports this person has sent to moderators, newest first.
    #[serde(default)]
    pub sent_reports: Vec<StoredReport>,
    /// What this person shows others (display name, status line, about, color, avatar).
    #[serde(default)]
    pub card: crate::card::StoredCard,
    /// Servers this person has applied to join and not yet heard back from.
    #[serde(default)]
    pub applications: Vec<StoredApplication>,
}

/// An application to join a server whose invite needs approval, kept until someone answers it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredApplication {
    /// The share link used, so joining can be finished once the application is accepted.
    pub link: String,
    pub guild: String,
    pub name: String,
}

/// A profile file and the key that opens it.
pub struct ProfileStore {
    path: PathBuf,
    salt: [u8; 16],
    params: Argon2Params,
    key: AeadKey,
}

impl ProfileStore {
    pub fn exists(path: &Path) -> bool {
        path.exists()
    }

    /// Makes a new, empty profile file. Refuses to overwrite one.
    pub fn create(path: &Path, passphrase: &str, profile: &Profile) -> Result<Self> {
        if path.exists() {
            return Err(bad("a profile already exists here"));
        }
        let salt: [u8; 16] = random::array().map_err(bad)?;
        let params = KEY_FILE_PARAMS;
        let store = Self { path: path.to_owned(), salt, params, key: AeadKey::from_bytes(*derive_key(passphrase.as_bytes(), &salt, params).map_err(bad)?) };
        store.write(profile, true)?;
        Ok(store)
    }

    /// Opens and decrypts. A wrong passphrase and a damaged file look the same on purpose.
    pub fn open(path: &Path, passphrase: &str) -> Result<(Self, Profile)> {
        let raw = std::fs::read(path).map_err(bad)?;
        // Layout: magic, salt (16), memory in KiB (4), nonce (12), ciphertext. Everything before the nonce is authenticated.
        let not_a_profile = || bad("this is not a Cryptiom profile (or it is cut short)");
        let after_magic = raw.strip_prefix(MAGIC).ok_or_else(not_a_profile)?;
        let (salt, rest) = after_magic.split_first_chunk::<16>().ok_or_else(not_a_profile)?;
        let (memory, rest) = rest.split_first_chunk::<4>().ok_or_else(not_a_profile)?;
        let (nonce, ciphertext) = rest.split_first_chunk::<12>().ok_or_else(not_a_profile)?;
        if ciphertext.len() < aead::TAG_LEN {
            return Err(not_a_profile());
        }
        let salt = *salt;
        let params = Argon2Params { memory_kib: u32::from_be_bytes(*memory), iterations: 3, parallelism: 1 };
        if params.memory_kib > 1024 * 1024 {
            return Err(bad("the profile asks for an unreasonable amount of memory"));
        }
        let key = AeadKey::from_bytes(*derive_key(passphrase.as_bytes(), &salt, params).map_err(bad)?);
        let authenticated = raw.get(..MAGIC.len() + 16 + 4).ok_or_else(not_a_profile)?;
        let plain = aead::open(&key, nonce, authenticated, ciphertext).map_err(|_| bad("wrong passphrase, or the profile is damaged"))?;
        let profile = serde_json::from_slice(&plain).map_err(|e| bad(format!("the profile does not decode: {e}")))?;
        Ok((Self { path: path.to_owned(), salt, params, key }, profile))
    }

    /// Saves atomically: written to a temporary file and renamed, so a crash cannot leave half a profile.
    pub fn save(&self, profile: &Profile) -> Result<()> {
        self.write(profile, false)
    }

    fn write(&self, profile: &Profile, fresh: bool) -> Result<()> {
        let plain = serde_json::to_vec(profile).map_err(bad)?;
        let nonce: [u8; 12] = random::array().map_err(bad)?;
        let mut head = Vec::with_capacity(40);
        head.extend_from_slice(MAGIC);
        head.extend_from_slice(&self.salt);
        head.extend_from_slice(&self.params.memory_kib.to_be_bytes());
        head.extend_from_slice(&nonce);
        let ct = aead::seal(&self.key, &nonce, head.get(..MAGIC.len() + 16 + 4).ok_or_else(|| bad("internal error: the profile header is shorter than its authenticated part"))?, &plain).map_err(bad)?;
        let mut tmp = self.path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(&tmp).map_err(bad)?;
        f.write_all(&head).and_then(|_| f.write_all(&ct)).and_then(|_| f.sync_all()).map_err(bad)?;
        if fresh && self.path.exists() {
            let _ = std::fs::remove_file(&tmp);
            return Err(bad("a profile already exists here"));
        }
        std::fs::rename(&tmp, &self.path).map_err(bad)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Profile {
        Profile {
            peer_pins: vec![("aa".into(), 3, "bb".into())],
            moved_peers: vec![("cc".into(), "dd".into())],
            home: Some("cryptiom://server/abc".into()),
            identity: vec![1, 2, 3],
            mls_state: vec![9; 1000],
            dms: vec![DmEntry { peer: "dd".into(), name: "dan".into(), accepted: true, history: vec![] }],
            dm_cursor: 7, verified: vec![("aa".into(), "1".into())], card: Default::default(), sent_reports: Default::default(), ignored: Default::default(), blocked: Default::default(), ping_levels: Default::default(), ping_cursor: 0, applications: Default::default(), password_verifier: None,
            guilds: vec![GuildEntry { last_ok_micros: 5, server: "s".into(), guild: "aa".into(), name: "Rust".into(), invite_links: vec![("01".into(), "cryptiom://share/x".into())], webhook_urls: vec![], log: vec![], name_keys: vec![], channels: vec![ChannelEntry { id: "bb".into(), name: "general".into(), snapshot: vec![5; 10], history: vec![StoredMessage { seq: 1, id: String::new(), sender: "cc".into(), name: "carol".into(), text: "hello".into(), at: 5, readable: true, ..Default::default() }], deferred: vec![], voice: false }] }],
        }
    }

    #[test]
    fn round_trips_and_is_unreadable_without_the_passphrase() {
        let dir = std::env::temp_dir().join(format!("cryptiom-profile-test-{}-{}", std::process::id(), line!()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profile.bin");
        // Cheap parameters keep the test fast; the real default is KEY_FILE_PARAMS.
        let store = {
            let salt = [3u8; 16];
            let params = Argon2Params { memory_kib: 64, iterations: 3, parallelism: 1 };
            ProfileStore { path: path.clone(), salt, params, key: AeadKey::from_bytes(*derive_key(b"correct horse", &salt, params).unwrap()) }
        };
        store.save(&sample()).unwrap();
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(5).any(|w| w == b"hello") && !raw.windows(7).any(|w| w == b"general"), "nothing readable on disk");
        let (_, back) = ProfileStore::open(&path, "correct horse").unwrap();
        assert_eq!(back, sample());
        assert!(ProfileStore::open(&path, "wrong").is_err());
        let mut damaged = raw.clone();
        let n = damaged.len();
        damaged[n - 1] ^= 1;
        std::fs::write(&path, damaged).unwrap();
        assert!(ProfileStore::open(&path, "correct horse").is_err());
        assert!(ProfileStore::create(&path, "x", &sample()).is_err(), "never overwrites a profile");
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod size_tests {
    use super::*;

    /// A channel's history is kept in memory, so what is kept for each message stays small: what most messages do not have is behind a pointer.
    #[test]
    fn a_stored_message_stays_small() {
        let size = std::mem::size_of::<StoredMessage>();
        eprintln!("StoredMessage {size}");
        assert!(size <= 336, "a stored message is {size} bytes");
    }
}

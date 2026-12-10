//! The whole client in one object: unlock a profile, connect, create or join guilds, send and receive.
//!
//! Blocking and single-threaded: the UI runs it on a worker thread and talks to it by messages. Every
//! change is saved to the encrypted profile before the call returns.

use cryptiom_core::MutexExt;
use std::net::ToSocketAddrs;
use std::time::{Duration, Instant};

use cryptiom_core::{ChannelId, ErrorCode, GuildId, UtcMicros};
use cryptiom_crypto_suite::hash::sha256;
use cryptiom_crypto_suite::sign::VerifyingKey;
use cryptiom_group_keys::mls::MlsDevice;
use cryptiom_guild_state::{
    Channel, ChannelKind, EventBody, GuildState, HistoryPolicy, Permissions, Role,
};
use cryptiom_invites::{InviteId, parse_link};
use cryptiom_pinned_tls::enroll::{Enrollment, parse_share_link, share_link};
use cryptiom_wire::{Obj, Value, cbor};

use crate::audio::EngineAudio;
use crate::call::{CallHandle, CallSetup};
use crate::dm::{open_payload, seal_payload};
use crate::guild::{
    ChannelSession, ChannelSnapshot, GuildServer, GuildSession, InviteSettings, MessageKind,
    Outgoing, Participant, Presence, mls_device,
};
use crate::identity::{DeviceIdentity, IdentityServer, RegisterOptions, Tokens};
use crate::peers::PeerKeys;
use crate::profile::{ChannelEntry, DmEntry, GuildEntry, Profile, ProfileStore, StoredMessage};
use crate::profile::{StoredFile, StoredPoll, StoredReaction, StoredSystem, StoredVote};
use crate::transport::PinnedTls;
use crate::{ClientError, Result};
use cryptiom_attachments::AttachmentRef;
use cryptiom_core::AccountRef;
use cryptiom_dm::DmEnvelope;

use cryptiom_constants::frontend::client::client::TIMEOUT;

fn local(e: impl std::fmt::Display) -> ClientError {
    ClientError::Local(e.to_string())
}

fn hex(b: &[u8]) -> String {
    cryptiom_core::hex::encode(b)
}

fn unhex_vec(s: &str) -> Option<Vec<u8>> {
    cryptiom_core::hex::decode(s)
}

/// A guild by position in `$owner.guilds`, or an error saying it is gone (positions shift when a guild is removed, for
/// example after you are kicked, so a position is never assumed to still be valid). These borrow only the `guilds`
/// field, so the rest of the client stays usable alongside them. They need an enclosing function that returns
/// `Result`.
macro_rules! live {
    ($owner:expr, $gi:expr) => {
        $owner.guilds.get($gi).ok_or_else(|| {
            local("that server is no longer in your list (you may have just been removed from it)")
        })?
    };
}

macro_rules! live_mut {
    ($owner:expr, $gi:expr) => {
        $owner.guilds.get_mut($gi).ok_or_else(|| {
            local("that server is no longer in your list (you may have just been removed from it)")
        })?
    };
}

macro_rules! live_channel {
    ($owner:expr, $gi:expr, $ci:expr) => {
        live!($owner, $gi)
            .channels
            .get($ci)
            .ok_or_else(|| local("that channel is no longer in the server"))?
    };
}

macro_rules! live_channel_mut {
    ($owner:expr, $gi:expr, $ci:expr) => {
        live_mut!($owner, $gi)
            .channels
            .get_mut($ci)
            .ok_or_else(|| local("that channel is no longer in the server"))?
    };
}

pub mod applications;
pub mod pings;
pub mod reports;

use cryptiom_constants::frontend::client::client::MAX_FILES_PER_MESSAGE;
/// The most a picture may be, decrypted, to be shown in the window (it is held in memory and decoded).
const MAX_SHOWN_BYTES: u64 = cryptiom_attachments::MAX_FILE_BYTES;

/// What a file to send is read from.
enum FileSource {
    Path(std::path::PathBuf),
    /// Only in memory (a picture pasted from the clipboard).
    Memory(Vec<u8>),
}

impl FileSource {
    fn len(&self) -> std::io::Result<u64> {
        match self {
            Self::Path(p) => std::fs::metadata(p).map(|m| m.len()),
            Self::Memory(b) => Ok(b.len() as u64),
        }
    }

    fn open(&self) -> std::io::Result<Box<dyn std::io::Read + '_>> {
        match self {
            Self::Path(p) => Ok(Box::new(std::io::BufReader::new(std::fs::File::open(p)?))),
            Self::Memory(b) => Ok(Box::new(b.as_slice())),
        }
    }
}

/// The name a file is sent under: no folders, no control characters, at most 120 characters; the file's own name when nothing is left.
fn clean_file_name(name: &str, path: &std::path::Path) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = last.chars().filter(|c| !c.is_control()).take(120).collect();
    let cleaned = cleaned.trim().to_owned();
    if cleaned.is_empty() { path.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_owned() } else { cleaned }
}

struct OutgoingFile {
    name: String,
    source: FileSource,
    spoiler: bool,
}

fn unhex<const N: usize>(s: &str) -> Result<[u8; N]> {
    cryptiom_core::hex::decode_array(s).ok_or_else(|| local("a saved id is damaged"))
}

/// Names travel in `meta` as a small map. (Plaintext metadata: the guild opted out of encrypting it, RFC 0001
/// section 9.1; encrypted metadata needs the guild metadata key, which is not built yet.)
/// The media type of a picture by what its first bytes say, for the kinds an emoji may be.
fn image_media_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF8") {
        Some("image/gif")
    } else if bytes.get(..4) == Some(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        Some("image/webp")
    } else {
        None
    }
}

/// Whether `sender` may write in `thread`, going by what this channel's history says about it and what they may do in the channel.
fn thread_allows(history: &[StoredMessage], thread: &str, sender: &str, held: Permissions) -> bool {
    let info = history.iter().find(|h| h.system.as_ref().is_some_and(|s| s.kind == "thread" && s.subject == thread));
    match info.and_then(|h| h.system.as_ref().map(|s| (h, s))) {
        Some((row, s)) => {
            let owner = row.sender == sender;
            let member = !s.private || owner || s.members.iter().any(|m| m == sender);
            member && held.contains(Permissions::SEND_IN_THREADS) && (!s.archived || owner || held.contains(Permissions::MANAGE_THREADS))
        }
        // A thread nobody has named: hangs from a message. Its first reply starts it.
        None => held.contains(Permissions::SEND_IN_THREADS) && (history.iter().any(|h| h.thread == thread) || held.contains(Permissions::CREATE_PUBLIC_THREADS)),
    }
}

/// What the role editor sets on a role.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoleSpec {
    pub name: String,
    /// `0xRRGGBB`, or 0 for none.
    pub color: u32,
    pub permissions: u64,
    /// Given to everyone who is admitted.
    pub default: bool,
}

fn name_meta(name: &str) -> Vec<u8> {
    cbor::to_bytes(&Obj::new().put(0, name).build())
}

/// A voice channel's name and, when they have been set, the bitrate everyone in its call sends at (key 1, kilobits per second) and whether lossless voice is
/// allowed in it (key 2); what is not set is left out.
fn voice_meta(name: &str, kbps: u32, lossless: bool) -> Vec<u8> {
    let obj = Obj::new().put(0, name);
    let obj = if kbps == 0 { obj } else { obj.put(1, u64::from(kbps)) };
    cbor::to_bytes(&if lossless { obj.put(2, 1u64) } else { obj }.build())
}

fn meta_lossless(meta: &[u8]) -> bool {
    cbor::decode(meta, cbor::Limits::new(1024)).ok().and_then(|v| v.get(2).and_then(Value::as_u64)).is_some_and(|n| n != 0)
}

fn meta_bitrate(meta: &[u8]) -> u32 {
    cbor::decode(meta, cbor::Limits::new(1024)).ok().and_then(|v| v.get(1).and_then(Value::as_u64)).map_or(0, |k| u32::try_from(k).unwrap_or(0).min(cryptiom_client_model::audio::MAX_KBPS))
}

/// A role's name and, when it has one, the color its holders' names are drawn in (`0xRRGGBB`; none is left out).
fn role_meta(name: &str, color: u32) -> Vec<u8> {
    let obj = Obj::new().put(0, name);
    cbor::to_bytes(&if color == 0 { obj } else { obj.put(1, u64::from(color)) }.build())
}

/// Whether two rosters have the same people in the same state. How long the call has lasted is left out: it is worked out afresh from every roster.
fn same_people(a: &[Participant], b: &[Participant]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| Participant { call_started_local_micros: 0, ..x.clone() } == Participant { call_started_local_micros: 0, ..y.clone() })
}

fn meta_color(meta: &[u8]) -> u32 {
    cbor::decode(meta, cbor::Limits::new(1024)).ok().and_then(|v| v.get(1).and_then(Value::as_u64)).map_or(0, |c| (c & 0xFF_FFFF) as u32)
}

/// What a guild says about itself, kept in the guild's settings record: its name, what it is about, up to five short tags, and how much
/// members are pinged by default. This record is the one thing a person sees before they join (the application form shows it), so it is
/// readable by the guild's server, like the name always was.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerProfile {
    pub name: String,
    pub description: String,
    pub traits: Vec<String>,
    /// 0 nothing, 1 only what names you, 2 every message: for members who have not chosen for themselves. `None` is "only what names you".
    pub default_notify: Option<u8>,
}

pub use cryptiom_constants::frontend::client::client::MAX_SERVER_DESCRIPTION;
pub use cryptiom_constants::frontend::client::client::MAX_SERVER_TRAIT;
pub use cryptiom_constants::frontend::client::client::MAX_SERVER_TRAITS;
pub use cryptiom_constants::frontend::client::client::MAX_SERVER_NAME;

fn profile_meta(p: &ServerProfile) -> Vec<u8> {
    let mut o = Obj::new().put(0, p.name.as_str());
    if !p.description.is_empty() {
        o = o.put(1, p.description.as_str());
    }
    if !p.traits.is_empty() {
        o = o.put(2, Value::Array(p.traits.iter().map(|t| Value::Text(t.clone())).collect()));
    }
    if let Some(n) = p.default_notify {
        o = o.put(3, u64::from(n));
    }
    cbor::to_bytes(&o.build())
}

fn meta_profile(meta: &[u8]) -> ServerProfile {
    let Ok(v) = cbor::decode(meta, cbor::Limits::new(4096)) else { return ServerProfile::default() };
    ServerProfile {
        name: v.get(0).and_then(Value::as_text).map(str::to_owned).unwrap_or_default(),
        description: v.get(1).and_then(Value::as_text).map(|d| d.chars().take(MAX_SERVER_DESCRIPTION).collect()).unwrap_or_default(),
        traits: match v.get(2) {
            Some(Value::Array(a)) => a.iter().filter_map(|t| t.as_text().map(|t| t.chars().take(MAX_SERVER_TRAIT).collect::<String>())).take(MAX_SERVER_TRAITS).collect(),
            _ => Vec::new(),
        },
        default_notify: v.get(3).and_then(Value::as_u64).and_then(|n| u8::try_from(n).ok()).filter(|n| *n <= 2),
    }
}

fn meta_name(meta: &[u8]) -> String {
    cbor::decode(meta, cbor::Limits::new(1024))
        .ok()
        .and_then(|v| v.get(0).and_then(Value::as_text).map(str::to_owned))
        .unwrap_or_default()
}

/// A media type from the file name's extension; unknown ones are plain bytes.
fn media_type_for(name: &str) -> &'static str {
    match name
        .rsplit('.')
        .next()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("txt") => "text/plain",
        Some("pdf") => "application/pdf",
        Some("mp3") => "audio/mpeg",
        Some("ogg" | "opus") => "audio/ogg",
        Some("mp4" | "m4v") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mov") => "video/quicktime",
        Some("mkv") => "video/x-matroska",
        Some("avi") => "video/x-msvideo",
        Some("bmp") => "image/bmp",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}

/// The address that last worked for each server (by installation key), tried first next time. A server on a home
/// network is usually listed twice: its local address and its public one; from outside only one of them works.
static LAST_GOOD: std::sync::Mutex<std::collections::BTreeMap<[u8; 32], String>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

use cryptiom_constants::frontend::client::client::PROBE;

fn candidates(e: &Enrollment) -> Vec<String> {
    let mut all: Vec<String> = e.addresses().into_iter().map(str::to_owned).collect();
    if let Some(good) = LAST_GOOD
        .lock()
        .ok()
        .and_then(|m| m.get(&e.installation_key).cloned())
        && let Some(i) = all.iter().position(|a| *a == good)
    {
        all.swap(0, i);
    }
    all
}

/// The host of the address that reached this server last (to pick the voice relay address that goes with it).
fn reached_host(e: &Enrollment) -> Option<String> {
    LAST_GOOD
        .lock()
        .ok()?
        .get(&e.installation_key)
        .map(|a| a.rsplit_once(':').map_or(a.as_str(), |(h, _)| h).to_owned())
}

/// A channel's overwrites as the window shows them (hex ids).
fn overwrite_snaps(list: &[cryptiom_guild_state::Overwrite]) -> Vec<cryptiom_client_model::app::OverwriteSnap> {
    use cryptiom_client_model::app::{OverwriteSnap, OverwriteWho};
    use cryptiom_guild_state::OverwriteTarget;
    list.iter()
        .map(|o| OverwriteSnap {
            who: match o.target {
                OverwriteTarget::Everyone => OverwriteWho::Everyone,
                OverwriteTarget::Role(id) => OverwriteWho::Role(hex(&id)),
                OverwriteTarget::Member(a) => OverwriteWho::Member(Client::peer_hex(&a)),
            },
            allow: o.allow.bits(),
            deny: o.deny.bits(),
        })
        .collect()
}

/// What the window says a channel allows and denies, as overwrites; unknown permission bits or ids are refused. Parties with nothing set are left out.
fn overwrites_from(list: &[cryptiom_client_model::app::OverwriteSnap]) -> Result<Vec<cryptiom_guild_state::Overwrite>> {
    use cryptiom_client_model::app::OverwriteWho;
    use cryptiom_guild_state::OverwriteTarget;
    let mut out = Vec::new();
    for o in list.iter().filter(|o| o.allow != 0 || o.deny != 0) {
        let target = match &o.who {
            OverwriteWho::Everyone => OverwriteTarget::Everyone,
            OverwriteWho::Role(id) => OverwriteTarget::Role(unhex(id)?),
            OverwriteWho::Member(a) => OverwriteTarget::Member(Client::peer_from_hex(a)?),
        };
        let allow = Permissions::from_wire(o.allow).ok_or_else(|| local("unknown permission"))?;
        // What is both allowed and denied is denied: the two columns cannot contradict each other.
        let deny = Permissions::from_wire(o.deny).ok_or_else(|| local("unknown permission"))?;
        out.push(cryptiom_guild_state::Overwrite { target, allow: allow - deny, deny });
    }
    Ok(out)
}

/// Picks the relay address (of a comma-separated list) that is on the same host the client used for the server, so a
/// person on the home network gets the local address and a person outside gets the public one.
fn pick_relay(list: &str, host: Option<&str>) -> Option<std::net::SocketAddr> {
    let all: Vec<&str> = list
        .split(',')
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .collect();
    let preferred = host.and_then(|h| {
        all.iter()
            .find(|a| a.rsplit_once(':').is_some_and(|(x, _)| x == h))
    });
    preferred
        .into_iter()
        .chain(all.iter())
        .find_map(|a| a.to_socket_addrs().ok().and_then(|mut r| r.next()))
}

/// The log position that admitted `account` to the guild, which a new device of that account cites to join the channels
/// by external commit. The person who created the guild was never admitted by an invite: their place is the guild's
/// first event (position 0).
fn admission_of(state: &GuildState, account: &AccountRef) -> Option<u64> {
    state
        .admissions()
        .iter()
        .rev()
        .find(|a| a.account == *account)
        .map(|a| a.seq)
        .or_else(|| (state.owner() == account && state.is_member(account)).then_some(0))
}

use cryptiom_constants::frontend::client::client::GUILD_LIST_ENTRY;
pub(crate) use cryptiom_constants::frontend::client::client::PASSWORD_SEAL_ENTRY;

use cryptiom_constants::frontend::client::client::VAULT_PIN_PREFIX;

type VaultPin = (u64, [u8; 32]);

fn vault_pin_key(entry_id: &[u8; 16]) -> String {
    format!("{VAULT_PIN_PREFIX}{}", hex(entry_id))
}

fn vault_entry_head(entry: &cryptiom_account_vault::VaultEntry) -> [u8; 32] {
    sha256(&entry.encode())
}

fn vault_pin(profile: &Profile, entry_id: &[u8; 16]) -> Result<Option<VaultPin>> {
    let key = vault_pin_key(entry_id);
    let mut pins = profile.verified.iter().filter(|(name, _)| name == &key);
    let Some((_, value)) = pins.next() else {
        return Ok(None);
    };
    if pins.next().is_some() {
        return Err(local(
            "the local vault rollback record is duplicated; restore this profile from a trusted backup",
        ));
    }
    let (version, head) = value.split_once(':').ok_or_else(|| local("the local vault rollback record is damaged; restore this profile from a trusted backup"))?;
    let version = version.parse().map_err(|_| local("the local vault rollback record is damaged; restore this profile from a trusted backup"))?;
    let head = cryptiom_core::hex::decode_array(head).ok_or_else(|| local("the local vault rollback record is damaged; restore this profile from a trusted backup"))?;
    Ok(Some((version, head)))
}

fn check_vault_pin(profile: &Profile, entry: &cryptiom_account_vault::VaultEntry) -> Result<Option<VaultPin>> {
    let pin = vault_pin(profile, &entry.entry_id)?;
    if let Some((version, head)) = pin {
        if entry.version < version {
            return Err(local(format!(
                "the server returned vault entry {} at version {}, older than the authenticated version {version}",
                hex(&entry.entry_id),
                entry.version
            )));
        }
        if entry.version == version && vault_entry_head(entry) != head {
            return Err(local(format!(
                "the server returned a different vault entry {} at authenticated version {version}",
                hex(&entry.entry_id)
            )));
        }
    }
    Ok(pin)
}

/// Records an authenticated vault entry. The same version must always have the same signed head.
/// Returns whether the encrypted profile needs saving.
fn pin_vault_entry(profile: &mut Profile, entry: &cryptiom_account_vault::VaultEntry) -> Result<bool> {
    let key = vault_pin_key(&entry.entry_id);
    let next = (entry.version, vault_entry_head(entry));
    if check_vault_pin(profile, entry)?.is_some_and(|(version, _)| entry.version == version) {
        return Ok(false);
    }
    profile.verified.retain(|(name, _)| name != &key);
    profile.verified.push((key, format!("{}:{}", next.0, hex(&next.1))));
    Ok(true)
}

pub(crate) fn transport(e: &Enrollment) -> Result<PinnedTls> {
    let mut last = String::from("no address");
    for a in candidates(e) {
        let Some(addr) = a.to_socket_addrs().ok().and_then(|mut r| r.next()) else {
            last = format!("cannot resolve {a}");
            continue;
        };
        match std::net::TcpStream::connect_timeout(&addr, PROBE) {
            Ok(_) => {
                if let Ok(mut m) = LAST_GOOD.lock() {
                    m.insert(e.installation_key, a.clone());
                }
                let name = Enrollment::server_name_for(&a).map_err(local)?;
                return if e.root_der.is_empty() {
                    PinnedTls::new_public(addr, name, TIMEOUT)
                } else {
                    PinnedTls::new(addr, name, &e.root(), TIMEOUT)
                };
            }
            Err(err) => last = format!("{a}: {err}"),
        }
    }
    Err(ClientError::Network(format!(
        "could not reach the server ({last})"
    )))
}

/// Signs in with the saved password hash. An account with a passkey also needs the passkey, which the provider the app
/// set asks the person for.
pub(crate) fn sign_in(
    ident: &mut IdentityServer<PinnedTls>,
    me: &DeviceIdentity,
    verifier_hex: Option<&str>,
    passkeys: Option<&mut (dyn crate::passkeys::PasskeyProvider + 'static)>,
) -> Result<Tokens> {
    let verifier: [u8; 32] = unhex(verifier_hex.ok_or_else(|| local("this profile has no saved password, so it cannot sign in by itself; sign in again with your password"))?)?;
    sign_in_as(
        ident,
        &me.handle,
        &me.device_id(),
        &verifier,
        None,
        passkeys,
    )
}

pub(crate) fn sign_in_as(
    ident: &mut IdentityServer<PinnedTls>,
    handle: &str,
    device: &cryptiom_core::DeviceId,
    verifier: &[u8; 32],
    enroll: Option<&VerifyingKey>,
    passkeys: Option<&mut (dyn crate::passkeys::PasskeyProvider + 'static)>,
) -> Result<Tokens> {
    match ident.login_as(handle, device, verifier, enroll)? {
        crate::identity::LoginOutcome::Session(t) => Ok(t),
        crate::identity::LoginOutcome::Passkey(step) => {
            let provider = passkeys.ok_or_else(|| local("this account is protected by a passkey, but this app has no way to ask for it right now"))?;
            let (rp_id, origins) = ident.passkey_relying_party()?;
            let signed = provider
                .sign(&crate::passkeys::PasskeySign {
                    rp_id: &rp_id,
                    origins: &origins,
                    challenge: step.challenge,
                    credential_ids: &step.credential_ids,
                    require_user_verification: false,
                })
                .map_err(local)?;
            ident.complete_passkey(
                &step,
                &signed.credential_id,
                &signed.client_data_json,
                &signed.authenticator_data,
                &signed.signature,
            )
        }
    }
}

pub(crate) fn pinned(e: &Enrollment) -> Result<VerifyingKey> {
    VerifyingKey::from_bytes(&e.installation_key)
        .map_err(|_| local("the server link has an invalid key"))
}

impl ClientError {
    fn needs_reconnect(&self) -> bool {
        matches!(
            self,
            Self::Network(_)
                | Self::Server {
                    code: ErrorCode::Unauthenticated | ErrorCode::InvalidSession,
                    ..
                }
        )
    }
}

struct LiveChannel {
    id: ChannelId,
    name: String,
    voice: bool,
    /// Who is in the call right now (not saved).
    roster: Vec<Participant>,
    session: ChannelSession,
    history: Vec<StoredMessage>,
    /// Who holds this channel's keys, as last checked (not saved: it is recomputed on every poll).
    keyed: Option<KeyedView>,
}

/// One member as the member list shows them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberView {
    /// Hex of issuer || subject.
    pub account: String,
    pub name: String,
    pub is_owner: bool,
    pub is_me: bool,
    /// What the guild calls them, when they have a nickname (then `name` is it).
    pub nickname: Option<String>,
    /// Whether they may have links previewed under their messages.
    pub embed_links: bool,
    /// Names of the roles they hold (not counting @everyone).
    pub roles: Vec<String>,
    /// The color of their highest role that has one (`0xRRGGBB`), or 0: what their name is drawn in.
    pub color: u32,
    /// When a timeout on them ends (microseconds since 1970), if one is running.
    pub timed_out_until: Option<i64>,
    /// Whether you may kick or ban this person right now (permission and rank).
    pub can_moderate: bool,
    /// What they declared; `None` is offline (or invisible).
    pub status: Option<Presence>,
    /// Their profile card, if they have published one that checks out.
    pub card: Option<crate::card::CardView>,
}

/// Who may read a message you send.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SendMode {
    /// Everyone in the channel (the normal way).
    #[default]
    Everyone,
    /// Only these people (hex account ids) and everyone holding any of these roles (hex role ids), and you.
    Only {
        accounts: Vec<String>,
        roles: Vec<String>,
    },
    /// Not encrypted: signed by you, readable by the server.
    Unencrypted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleView {
    /// Hex role id.
    pub id: String,
    pub name: String,
    pub permissions: u64,
    pub position: u32,
    pub is_everyone: bool,
    /// `0xRRGGBB`, or 0 for none.
    pub color: u32,
    /// Given to everyone who is admitted.
    pub default: bool,
}

/// What kind of thing the channel list can hold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NewChannel {
    #[default]
    Text,
    Voice,
    Category,
}

/// One entry of a guild's channel list, from its verified state: channels and categories in the order they are shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutView {
    /// Hex channel id.
    pub id: String,
    pub name: String,
    pub kind: NewChannel,
    /// Hex id of the category it sits in.
    pub parent: Option<String>,
    pub position: u32,
    /// Whether you may manage channels here (for a category: inside it).
    pub can_manage: bool,
    /// For a voice channel: the bitrate its call sends at, in kilobits per second; 0 when none was set.
    pub bitrate_kbps: u32,
    /// For a voice channel: lossless voice is allowed in its call.
    pub lossless: bool,
    /// What it allows and denies, per everyone, role and person.
    pub overwrites: Vec<cryptiom_client_model::app::OverwriteSnap>,
}

/// What the members and roles panels show for one guild.
/// The team that runs the identity server this account is on, as far as this account may see it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TeamView {
    pub owner: bool,
    /// Rights (bit 0 approve registrations, 1 manage accounts, 2 registration codes, 3 manage the team, 4 administrator).
    pub rights: u64,
    /// `(id, name, rights, rank)`, highest rank first.
    pub roles: Vec<(String, String, u64, u32)>,
    /// `(account, username, role ids)`.
    pub members: Vec<(String, String, Vec<String>)>,
    /// Registrations waiting for approval: `(account, username, answers to the application form)`.
    pub pending: Vec<(String, String, Vec<String>)>,
    /// How people may register now (`invite-only`, `public` or `approval`) and the application form's questions; only for those who make codes.
    pub registration: Option<(String, Vec<String>)>,
    /// Whether passkeys are on for this server, and for what; only for those who run the team.
    pub passkeys: Option<crate::identity::PasskeyPolicyView>,
    /// The registration code made last, shown once.
    pub code: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuildAdmin {
    /// The channel list: categories, and channels with their category and order.
    pub layout: Vec<LayoutView>,
    pub members: Vec<MemberView>,
    pub roles: Vec<RoleView>,
    pub banned: Vec<MemberView>,
    /// Accounts that moved to another identity server: (the account hex they had, the one they have now). Old mentions follow it.
    pub moved: Vec<(String, String)>,
    /// Your own permission bits in this guild.
    pub my_permissions: u64,
    /// Your permission bits in each channel (hex id), where they differ from the guild's.
    pub channel_permissions: Vec<(ChannelId, u64)>,
    pub invites: Vec<InviteView>,
    pub webhooks: Vec<WebhookView>,
    /// Planned events, soonest first.
    pub events: Vec<EventView>,
    /// Custom emoji and sounds, by name.
    pub expressions: Vec<ExpressionView>,
    /// What the server says about itself.
    pub profile: ServerProfile,
    /// The questions an applicant answers, and who has applied and is waiting.
    pub questions: Vec<String>,
    pub applications: Vec<applications::ApplicationView>,
    /// A standing problem with the server's copy of this community's history.
    pub warning: Option<String>,
}

/// One custom emoji or soundboard sound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpressionView {
    /// Hex expression id.
    pub id: String,
    pub sound: bool,
    pub name: String,
    pub media_type: String,
    pub size: u64,
    /// Hex SHA-256 of the file: how it is fetched, and the id its picture is kept under.
    pub hash: String,
    pub creator: String,
    /// You may rename or remove it.
    pub can_edit: bool,
}

/// One planned event as the events list shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventView {
    /// Hex event id.
    pub id: String,
    pub title: String,
    pub description: String,
    /// Unix microseconds.
    pub starts_at: i64,
    /// Unix microseconds, 0 when it has no set end.
    pub ends_at: i64,
    /// Where it is, if this device has been told (the place is sent to the event's channel, encrypted; the guild's server never has it).
    pub place: Option<String>,
    /// Hex id of the channel its place was sent to.
    pub channel: Option<String>,
    pub creator: String,
    pub interested: usize,
    pub i_am_interested: bool,
    /// Whether you may change or cancel it.
    pub can_edit: bool,
}

/// One incoming webhook as the settings list shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookView {
    pub id: String,
    pub name: String,
    pub channel: String,
    pub created_by: String,
    /// The URL path a script POSTs to; present only on the device that made it, since the log keeps just a hash.
    pub url: Option<String>,
    pub can_revoke: bool,
}

/// A safety number and where it stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyView {
    pub number: String,
    pub status: SafetyStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SafetyStatus {
    Unverified,
    Verified,
    /// You verified a different number before: this is not the account you checked.
    Changed,
}

/// One computer of this account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceView {
    pub id: String,
    pub this_computer: bool,
    /// Unix seconds.
    pub added_at: i64,
    pub revoked: bool,
    pub expired: bool,
}

/// One invite as the invite list shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteView {
    pub id: String,
    pub created_by: String,
    /// Present for invites this device made; nobody else has the secret.
    pub link: Option<String>,
    /// Unix seconds; `None` never expires.
    pub expires_at: Option<i64>,
    /// 0 is unlimited.
    pub max_uses: u64,
    pub uses: u64,
    pub can_revoke: bool,
}

use cryptiom_constants::frontend::client::client::BEAT;

pub(crate) struct LiveGuild {
    admin: GuildAdmin,
    /// Declared statuses of the members who are online, by account hex.
    presence: std::collections::BTreeMap<String, Presence>,
    invite_links: std::collections::BTreeMap<String, String>,
    webhook_urls: std::collections::BTreeMap<String, String>,
    /// The log as last seen, to notice a server that lost part of it.
    known_log: Vec<cryptiom_guild_state::GuildEvent>,
    /// A standing problem with this server's history, in words for the person.
    warning: Option<String>,
    pub(crate) id: GuildId,
    pub(crate) server: Enrollment,
    pub(crate) name: String,
    conn: Option<(GuildServer<PinnedTls>, GuildSession)>,
    channels: Vec<LiveChannel>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelView {
    pub id: ChannelId,
    pub name: String,
    pub voice: bool,
    /// For a voice channel: who is in the call.
    pub participants: Vec<ParticipantView>,
    /// Who holds this channel's keys. `None` until the first check.
    pub keyed: Option<KeyedView>,
}

/// Who can read a channel, so a person can tell whether anyone extra is listening in. Built from the channel's
/// own key group, not from anything the server says: every device certificate in it is checked against its
/// owner's account key log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyedView {
    /// People holding the keys through at least one verified device, with how many devices each has there.
    pub keyed: Vec<(String, usize)>,
    /// People who should hold them (members who can view the channel) but do not yet: usually someone who just joined.
    pub waiting: Vec<String>,
    /// People holding the keys who should not: not a member, or not allowed to view the channel.
    pub unexpected: Vec<(String, usize)>,
    /// Devices in the key group whose certificate does not verify against any account's key log.
    pub unverified_devices: usize,
}

impl KeyedView {
    pub fn devices(&self) -> usize {
        self.keyed
            .iter()
            .chain(&self.unexpected)
            .map(|(_, n)| n)
            .sum::<usize>()
            + self.unverified_devices
    }
    /// True when the people holding keys are exactly who should, and every device checks out.
    pub fn matches(&self) -> bool {
        self.unexpected.is_empty() && self.unverified_devices == 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParticipantView {
    /// Hex of issuer || subject.
    pub account: String,
    pub name: String,
    pub speaking: bool,
    pub muted: bool,
    pub deafened: bool,
    /// A moderator muted or deafened them.
    pub server_muted: bool,
    pub server_deafened: bool,
    /// Holds priority speaker.
    pub priority: bool,
    /// Broadcasting: the red LIVE mark.
    pub live: bool,
}

/// The call this device is in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallView {
    pub guild: GuildId,
    pub channel: ChannelId,
    pub muted: bool,
    pub deafened: bool,
    pub error: Option<String>,
    /// Hex accounts heard speaking in the last moment.
    pub speaking: Vec<String>,
    /// The MLS epoch the call's media keys come from.
    pub epoch: u64,
    /// How the connections of the call are doing.
    pub quality: cryptiom_client_model::app::CallQuality,
    /// When the call began by this computer's clock (Unix microseconds; 0 if unknown): the server keeps the start, and this works out the length from it.
    pub started_micros: i64,
}

struct ActiveCall {
    /// When this device last told the server it is still in the call.
    last_heartbeat: Instant,
    guild: GuildId,
    channel: ChannelId,
    handle: CallHandle,
    until: UtcMicros,
    muted: bool,
    deafened: bool,
    /// What a moderator has done to this device's call state (the server's word, last seen).
    server_muted: bool,
    server_deafened: bool,
    /// Whether this device says it is broadcasting (the red LIVE mark others see).
    live: bool,
    slot: u32,
    ring: crate::keyring::Keyring,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuildView {
    pub id: GuildId,
    pub name: String,
    pub channels: Vec<ChannelView>,
}

/// New messages found by a poll.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    pub guild: GuildId,
    pub channel: ChannelId,
    pub messages: Vec<StoredMessage>,
}

pub struct Client {
    /// Where sound goes and how loud each person in a call is, as the window last said (see `cryptiom_client_model::audio`).
    audio_settings: cryptiom_client_model::audio::Audio,
    store: ProfileStore,
    profile: Profile,
    pub(crate) me: DeviceIdentity,
    dev: MlsDevice,
    home: Enrollment,
    pub(crate) ident: IdentityServer<PinnedTls>,
    tokens: Tokens,
    peers: PeerKeys,
    guilds: Vec<LiveGuild>,
    dms: Vec<DmEntry>,
    dm_cursor: u64,
    call: Option<ActiveCall>,
    /// Usernames by hex account id, learned from the Identity Server.
    names: std::collections::HashMap<String, String>,
    notices: Vec<String>,
    /// What this client declares to the guilds it is in.
    status: Presence,
    /// When statuses were last sent and fetched; `None` means do it on the next poll.
    last_beat: Option<Instant>,
    /// Files of emoji and sounds already fetched this run, by hex hash.
    expression_files: std::collections::HashMap<String, std::sync::Arc<Vec<u8>>>,
    /// Reminders already given this session: (event id, which reminder).
    reminded: std::collections::HashSet<(String, u8)>,
    /// What this account may do on its identity server, and the team there (None until asked, or when it holds no role).
    team: Option<TeamView>,
    /// Set once, when this account was made as the first on its identity server: the app tells its owner so.
    owner_welcome: bool,
    /// A call to join next, because a moderator moved this device out of the one it was in.
    pending_follow: Option<(GuildId, ChannelId)>,
    /// The thread the next message sent is written in (taken by the send).
    next_thread: Option<[u8; 16]>,
    /// When waiting applications were last looked at.
    applications_checked: Option<Instant>,
    /// Set when a beat changed who is shown online, so the app can redraw.
    presence_changed: bool,
    /// Pings from guilds, and which guilds are being looked at (see `pings`).
    pings: pings::PingState,
    rejoin_grace: Duration,
    /// The community list as last written to the account vault.
    synced_guilds: Vec<(String, [u8; 16], String)>,
    /// Other people's verified profile cards and avatars, and whether ours still has to be published.
    cards: crate::card::Cards,
    /// Reports addressed to this device, and the messages they made visible.
    reports: reports::ReportState,
    /// What makes and uses passkeys, if the app set one.
    pub(crate) passkeys: Option<Box<dyn crate::passkeys::PasskeyProvider>>,
}

/// Rotates the keys of every channel of a guild, taking `target`'s devices out of each key group.
impl LiveGuild {
    pub(crate) fn server_link(&self) -> String {
        self.server.to_link()
    }
}

fn rotate_all(
    c: &mut Client,
    conn: &mut GuildServer<PinnedTls>,
    session: &GuildSession,
    gi: usize,
    guild: &GuildId,
    target: &AccountRef,
) -> Result<()> {
    for ci in 0..live_mut!(c, gi).channels.len() {
        // Each rotation adds a guild event, so the head must be fresh every time.
        let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
        conn.remove_from_channel(
            session,
            &c.me,
            &c.dev,
            &c.peers,
            &state,
            &mut live_channel_mut!(c, gi, ci).session,
            target,
        )?;
    }
    Ok(())
}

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
        let (home, then_join) = if home_link.trim().starts_with("cryptiom://share/") {
            let (_, _, home) = parse_share_link(home_link).map_err(local)?;
            (home.ok_or_else(|| local("this invite does not say which server to make your account on; paste your server's link first"))?, Some(home_link.trim().to_owned()))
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
    fn sync_guild_list(&mut self) {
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
                    .map(|(server, guild, name)| {
                        Obj::new()
                            .put(0, server.as_str())
                            .put(1, guild.as_slice())
                            .put(2, name.as_str())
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
    pub(crate) fn vault_guild_list(&mut self) -> Result<Vec<(String, [u8; 16], String)>> {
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
                let gr = cryptiom_wire::Reader::new(g, &[0, 1, 2]).ok()?;
                Some((
                    gr.text(0).ok()?.to_owned(),
                    gr.bytes_n::<16>(1).ok()?,
                    gr.text(2).ok()?.to_owned(),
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

    fn pinned_vault_entry<'a>(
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
    fn verify_vault_entry_signature(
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

    fn record_vault_entry_pin(&mut self, entry: &cryptiom_account_vault::VaultEntry) -> Result<()> {
        let old_verified = self.profile.verified.clone();
        if pin_vault_entry(&mut self.profile, entry)? && let Err(error) = self.store.save(&self.profile) {
            self.profile.verified = old_verified;
            return Err(error);
        }
        Ok(())
    }

    fn open_and_pin_vault_entry(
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

    /// Opens an existing profile and signs in.
    pub fn unlock(
        profile_path: &std::path::Path,
        passphrase: &str,
        mut passkeys: Option<Box<dyn crate::passkeys::PasskeyProvider>>,
    ) -> Result<Self> {
        let (store, profile) = ProfileStore::open(profile_path, passphrase)?;
        let me = DeviceIdentity::import(&profile.identity)?;
        let cert = me
            .log
            .devices()
            .find(|d| d.cert.device_id == me.device_id())
            .map(|d| d.cert.clone())
            .ok_or_else(|| local("this device has no certificate"))?;
        let dev = MlsDevice::restore(&me.device, &cert, &profile.mls_state).map_err(local)?;
        let home = Enrollment::parse(
            profile
                .home
                .as_deref()
                .ok_or_else(|| local("the profile has no home server"))?,
        )
        .map_err(local)?;
        let mut ident = IdentityServer::open(transport(&home)?, pinned(&home)?)?;
        let tokens = match sign_in(
            &mut ident,
            &me,
            profile.password_verifier.as_deref(),
            passkeys.as_deref_mut(),
        ) {
            Ok(t) => t,
            Err(ClientError::Server {
                code: ErrorCode::Forbidden,
                ..
            }) => {
                return Err(local(
                    "Your account is not active yet. If this server needs an administrator to approve registrations, ask them to approve yours.",
                ));
            }
            Err(e) => return Err(e),
        };
        let mut guilds = Vec::new();
        for g in &profile.guilds {
            let mut channels = Vec::new();
            for c in &g.channels {
                let session =
                    ChannelSession::restore(ChannelSnapshot::decode(&c.snapshot)?, &dev, &me)?;
                channels.push(LiveChannel {
                    id: ChannelId::from_bytes(unhex(&c.id)?),
                    name: c.name.clone(),
                    voice: c.voice,
                    roster: vec![],
                    session,
                    history: c.history.clone(),
                    keyed: None,
                });
            }
            guilds.push(LiveGuild {
                admin: GuildAdmin::default(),
                presence: Default::default(),
                invite_links: g.invite_links.iter().cloned().collect(),
                webhook_urls: g.webhook_urls.iter().cloned().collect(),
                known_log: g
                    .log
                    .iter()
                    .filter_map(|h| {
                        unhex_vec(h).and_then(|b| cryptiom_guild_state::GuildEvent::decode(&b).ok())
                    })
                    .collect(),
                warning: None,
                id: GuildId::from_bytes(unhex(&g.guild)?),
                server: Enrollment::parse(&g.server).map_err(local)?,
                name: g.name.clone(),
                conn: None,
                channels,
            });
        }
        let (dms, dm_cursor) = (profile.dms.clone(), profile.dm_cursor);
        Ok(Self {
            store,
            profile,
            me,
            dev,
            home,
            ident,
            tokens,
            peers: PeerKeys::default(),
            guilds,
            dms,
            dm_cursor,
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
            cards: crate::card::Cards {
                dirty: true,
                ..Default::default()
            },
            reports: Default::default(),
            passkeys,
        })
    }

    pub fn handle(&self) -> &str {
        &self.me.handle
    }

    pub fn home(&self) -> &Enrollment {
        &self.home
    }

    pub fn guilds(&self) -> Vec<GuildView> {
        let speaking: Vec<u32> = self
            .call
            .as_ref()
            .map(|c| c.handle.status.lock_or_recover().speaking())
            .unwrap_or_default();
        self.guilds
            .iter()
            .map(|g| GuildView {
                id: g.id,
                name: g.name.clone(),
                channels: g
                    .channels
                    .iter()
                    .map(|c| ChannelView {
                        id: c.id,
                        name: c.name.clone(),
                        voice: c.voice,
                        keyed: c.keyed.clone(),
                        participants: c
                            .roster
                            .iter()
                            .map(|p| {
                                let account = Self::peer_hex(&p.account);
                                ParticipantView {
                                    name: self.display_name(&account),
                                    speaking: speaking.contains(&p.slot)
                                        && self.call.as_ref().is_some_and(|k| k.channel == c.id),
                                    muted: p.muted,
                                    deafened: p.deafened,
                                    server_muted: p.server_muted,
                                    server_deafened: p.server_deafened,
                                    priority: p.priority,
                                    live: p.live,
                                    account,
                                }
                            })
                            .collect(),
                    })
                    .collect(),
            })
            .collect()
    }

    pub fn history(&self, guild: &GuildId, channel: &ChannelId) -> &[StoredMessage] {
        self.guilds
            .iter()
            .find(|g| &g.id == guild)
            .and_then(|g| g.channels.iter().find(|c| &c.id == channel))
            .map_or(&[], |c| c.history.as_slice())
    }

    /// The hex form of this account, as stored in message senders.
    pub fn my_sender_id(&self) -> String {
        hex(&[
            self.me.account.issuer.as_bytes().as_slice(),
            self.me.account.subject.as_bytes().as_slice(),
        ]
        .concat())
    }

    /// What `guild` calls someone: their nickname there, else the name they use everywhere.
    pub fn display_name_in(&self, guild: &GuildId, account: &str) -> String {
        self.guilds
            .iter()
            .find(|g| g.id == *guild)
            .and_then(|g| g.admin.members.iter().find(|m| m.account == account))
            .and_then(|m| m.nickname.clone())
            .unwrap_or_else(|| self.display_name(account))
    }

    /// A name for someone, from what they have called themselves in messages we have seen.
    pub fn display_name(&self, account: &str) -> String {
        if account == self.my_sender_id() {
            return if self.profile.card.card.display_name.is_empty() {
                self.me.handle.clone()
            } else {
                self.profile.card.card.display_name.clone()
            };
        }
        if let Some((view, _)) = self.cards.seen.get(account)
            && !view.card.display_name.is_empty()
        {
            return view.card.display_name.clone();
        }
        if let Some(n) = self.names.get(account) {
            return n.clone();
        }
        let from_guilds = self
            .guilds
            .iter()
            .flat_map(|g| &g.channels)
            .flat_map(|c| &c.history)
            .rev()
            .find(|m| m.sender == account && !m.name.is_empty())
            .map(|m| m.name.clone());
        let from_dms = self
            .dms
            .iter()
            .find(|d| d.peer == account && !d.name.is_empty())
            .map(|d| d.name.clone());
        from_guilds
            .or(from_dms)
            .unwrap_or_else(|| account.chars().take(8).collect())
    }

    pub(crate) fn save_profile(&mut self) -> Result<()> {
        self.save()
    }

    /// A client from parts that are already signed in (used after pairing a new computer).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn assemble(
        store: ProfileStore,
        profile: Profile,
        me: DeviceIdentity,
        dev: MlsDevice,
        home: Enrollment,
        ident: IdentityServer<PinnedTls>,
        tokens: Tokens,
        passkeys: Option<Box<dyn crate::passkeys::PasskeyProvider>>,
    ) -> Self {
        Self {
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
            cards: crate::card::Cards {
                dirty: true,
                ..Default::default()
            },
            reports: Default::default(),
            passkeys,
        }
    }

    pub(crate) fn note(&mut self, message: String) {
        self.notices.push(message);
    }

    pub(crate) fn guilds_for_pairing(&self) -> Vec<&LiveGuild> {
        self.guilds.iter().collect()
    }

    /// Lists a community this account is in, with no channels yet: the next poll joins them with this computer's keys.
    pub(crate) fn add_known_guild(&mut self, server: Enrollment, id: [u8; 16], name: String) {
        self.guilds.push(LiveGuild {
            admin: GuildAdmin::default(),
            presence: Default::default(),
            invite_links: Default::default(),
            webhook_urls: Default::default(),
            known_log: vec![],
            warning: None,
            id: GuildId::from_bytes(id),
            server,
            name,
            conn: None,
            channels: vec![],
        });
    }

    /// Joins the channels of every listed community. One that cannot be reached now says so and is tried again later.
    pub(crate) fn join_known_guilds(&mut self) {
        for gi in 0..self.guilds.len() {
            if let Err(e) = self.poll_one(gi) {
                let name = self
                    .guilds
                    .get(gi)
                    .map(|g| g.name.clone())
                    .unwrap_or_default();
                self.notices
                    .push(format!("Could not join {name} yet: {}", e.user_message()));
            }
        }
    }

    fn save(&mut self) -> Result<()> {
        self.profile.identity = self.me.export();
        self.profile.mls_state = self.dev.export_state().map_err(local)?;
        self.profile.guilds = self
            .guilds
            .iter()
            .map(|g| GuildEntry {
                server: g.server.to_link(),
                guild: hex(g.id.as_bytes()),
                name: g.name.clone(),
                invite_links: g
                    .invite_links
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                webhook_urls: g
                    .webhook_urls
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                log: g.known_log.iter().map(|e| hex(&e.encode())).collect(),
                channels: g
                    .channels
                    .iter()
                    .map(|c| ChannelEntry {
                        id: hex(c.id.as_bytes()),
                        name: c.name.clone(),
                        snapshot: c.session.snapshot().encode(),
                        history: c.history.clone(),
                        voice: c.voice,
                    })
                    .collect(),
            })
            .collect();
        self.profile.dms = self.dms.clone();
        self.profile.dm_cursor = self.dm_cursor;
        self.store.save(&self.profile)?;
        // Whenever the set of communities changed, keep the account vault's copy current.
        self.sync_guild_list();
        Ok(())
    }

    pub(crate) fn fresh_access(&mut self) -> Result<String> {
        if self.tokens.access_expires_at.as_unix_micros() - UtcMicros::now().as_unix_micros()
            < 60_000_000
        {
            // The session is nearly over: renew it with this device's key, and sign in again only if that is refused.
            self.tokens = match self.ident.refresh(&self.me, &self.tokens) {
                Ok(t) => t,
                Err(_) => sign_in(
                    &mut self.ident,
                    &self.me,
                    self.profile.password_verifier.as_deref(),
                    self.passkeys.as_deref_mut(),
                )?,
            };
        }
        Ok(self.tokens.access.clone())
    }

    fn connect_guild(
        &mut self,
        server: &Enrollment,
    ) -> Result<(GuildServer<PinnedTls>, GuildSession)> {
        let access = self.fresh_access()?;
        let mut conn = GuildServer::open(transport(server)?, pinned(server)?)?;
        match conn.login(&mut self.ident, &access, &self.me) {
            Ok(session) => Ok((conn, session)),
            // The guild does not know our realm yet. Present it (the nonce is spent, so on a fresh connection), then log in.
            Err(ClientError::Server {
                code: ErrorCode::Forbidden,
                message,
                ..
            }) if message.contains("realm is not trusted") => {
                let mut conn = GuildServer::open(transport(server)?, pinned(server)?)?;
                conn.introduce_realm(&self.home.to_link())
                    .map_err(|e| match e {
                        ClientError::Server { message, .. } => local(format!(
                            "This server does not accept your account's realm: {message}"
                        )),
                        other => other,
                    })?;
                let mut conn = GuildServer::open(transport(server)?, pinned(server)?)?;
                let session = conn.login(&mut self.ident, &access, &self.me)?;
                Ok((conn, session))
            }
            Err(e) => Err(e),
        }
    }

    fn ensure_conn(&mut self, gi: usize) -> Result<()> {
        if live_mut!(self, gi).conn.is_none() {
            let server = live_mut!(self, gi).server.clone();
            let c = self.connect_guild(&server)?;
            live_mut!(self, gi).conn = Some(c);
        }
        Ok(())
    }

    /// Runs `f`, reconnecting once if the connection or the login had gone stale.
    fn with_retry<R>(&mut self, gi: usize, mut f: impl FnMut(&mut Self) -> Result<R>) -> Result<R> {
        self.ensure_conn(gi)?;
        match f(self) {
            Err(e) if e.needs_reconnect() => {
                if let Some(g) = self.guilds.get_mut(gi) {
                    g.conn = None;
                }
                self.ensure_conn(gi)?;
                f(self)
            }
            other => other,
        }
    }

    /// Lends the guild's connection out while `f` also uses the rest of the client. A connection that
    /// failed in a way that needs a fresh login is dropped, so the next attempt makes a new one.
    fn with_conn<R>(
        &mut self,
        gi: usize,
        f: impl FnOnce(&mut GuildServer<PinnedTls>, &GuildSession, &mut Self) -> Result<R>,
    ) -> Result<R> {
        let (mut conn, session) = self.guilds.get_mut(gi).and_then(|g| g.conn.take()).ok_or_else(|| local("not connected to this server (the connection was lost while another request was using it); try again"))?;
        let r = f(&mut conn, &session, self);
        if !matches!(&r, Err(e) if e.needs_reconnect()) {
            live_mut!(self, gi).conn = Some((conn, session));
        }
        r
    }

    fn index(&self, guild: &GuildId) -> Result<usize> {
        self.guilds
            .iter()
            .position(|g| &g.id == guild)
            .ok_or_else(|| local("you are not in that guild"))
    }

    // ---- members, roles and moderation ------------------------------------------------------------

    /// Things the person should be told (for example, that they were removed from a server). Returns and clears them.
    pub fn take_notices(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notices)
    }

    pub fn admin(&self, guild: &GuildId) -> Option<&GuildAdmin> {
        self.guilds
            .iter()
            .find(|g| &g.id == guild)
            .map(|g| &g.admin)
    }

    /// Looks up names for people we have not seen yet (a few per call, so a big guild fills in over time).
    fn learn_names(&mut self, accounts: &[AccountRef]) {
        let Ok(access) = self.fresh_access() else {
            return;
        };
        for a in accounts
            .iter()
            .filter(|a| a.issuer == self.me.account.issuer)
            .take(12)
        {
            let id = Self::peer_hex(a);
            if self.names.contains_key(&id) {
                continue;
            }
            if let Ok(h) = self.ident.handle_of(&access, a) {
                self.names.insert(id, h);
            }
        }
    }

    /// Who holds a channel's keys right now, compared with who should (see [`KeyedView`]).
    fn keyed_report(&self, state: &GuildState, ch: &LiveChannel) -> Option<KeyedView> {
        let certs = ch.session.keyed_certs().ok()?;
        let mut per: std::collections::BTreeMap<AccountRef, usize> = Default::default();
        let mut unverified = 0;
        for cert in &certs {
            if self.peers.check_cert(cert) {
                *per.entry(cert.account).or_default() += 1;
            } else {
                unverified += 1;
            }
        }
        let allowed = |a: &AccountRef| {
            state.is_member(a)
                && state
                    .permissions_in(a, &ch.id)
                    .contains(Permissions::VIEW_CHANNEL)
        };
        let name = |a: &AccountRef| self.display_name(&Self::peer_hex(a));
        let waiting = state
            .members()
            .filter(|a| allowed(a) && !per.contains_key(a))
            .map(name)
            .collect();
        let unexpected = per
            .iter()
            .filter(|(a, _)| !allowed(a))
            .map(|(a, n)| (name(a), *n))
            .collect();
        let mut keyed: Vec<(String, usize)> = per
            .iter()
            .filter(|(a, _)| allowed(a))
            .map(|(a, n)| (name(a), *n))
            .collect();
        keyed.sort_by_key(|(n, _)| n.to_lowercase());
        Some(KeyedView {
            keyed,
            waiting,
            unexpected,
            unverified_devices: unverified,
        })
    }

    /// The place of an event, as last told to the channel it names.
    fn event_place(&self, gi: usize, channel: &ChannelId, event: &str) -> Option<String> {
        self.guilds.get(gi)?.channels.iter().find(|c| c.id == *channel)?.history.iter().rev().find_map(|h| h.system.as_ref().filter(|s| s.kind == "event_place" && s.subject == event).map(|s| s.text.clone()))
    }

    fn refresh_admin(&mut self, gi: usize, state: &GuildState) -> Result<()> {
        let accounts: Vec<AccountRef> = state
            .members()
            .copied()
            .chain(state.banned().copied())
            .chain(state.applications().map(|(a, _, _)| *a))
            .collect();
        self.learn_names(&accounts);
        let me = self.me.account;
        let my_rank = state.rank(&me);
        // Copied out first: the closures below cannot return an error, and the guild could not change under them anyway.
        let (presence, invite_links, webhook_urls, warning) = {
            let g = live!(self, gi);
            (
                g.presence.clone(),
                g.invite_links.clone(),
                g.webhook_urls.clone(),
                g.warning.clone(),
            )
        };
        let view = |c: &Self, a: &AccountRef| {
            let persona = state.persona(a).and_then(crate::card::Card::decode_persona);
            let account = Self::peer_hex(a);
            let nickname = state.nickname(a).map(str::to_owned);
            let name = nickname.clone().or_else(|| persona.as_ref().filter(|(card, _)| !card.display_name.is_empty()).map(|(card, _)| card.display_name.clone())).unwrap_or_else(|| c.display_name(&account));
            MemberView {
            account,
            name,
            nickname,
            embed_links: state.base_permissions(a).contains(Permissions::EMBED_LINKS),
            is_owner: state.owner() == a,
            is_me: *a == me,
            roles: state
                .member_roles(a)
                .map(|rs| {
                    rs.iter()
                        .filter_map(|r| state.role(r))
                        .filter(|r| r.id != *state.guild_id().as_bytes())
                        .map(|r| meta_name(&r.meta))
                        .collect()
                })
                .unwrap_or_default(),
            color: state
                .member_roles(a)
                .into_iter()
                .flatten()
                .filter_map(|r| state.role(r))
                .filter(|r| r.id != *state.guild_id().as_bytes())
                .filter(|r| meta_color(&r.meta) != 0)
                .max_by_key(|r| r.position)
                .map_or(0, |r| meta_color(&r.meta)),
            timed_out_until: state.timed_out_until(a).map(|t| t.as_unix_micros()),
            status: presence.get(&Self::peer_hex(a)).copied(),
            card: persona.map(|(card, avatar)| crate::card::CardView { card, avatar: avatar.map(|h| hex(&h)).or_else(|| c.avatar_id_of(&Self::peer_hex(a))) }).or_else(|| {
                self.cards.seen.get(&Self::peer_hex(a)).map(|(v, _)| v.clone())
            }),
            can_moderate: *a != me
                && state.owner() != a
                && state.rank(a) < my_rank
                && state
                    .base_permissions(&me)
                    .intersects(Permissions::KICK | Permissions::BAN | Permissions::ADMINISTRATOR),
            }
        };
        let mut members: Vec<MemberView> = state.members().map(|a| view(self, a)).collect();
        members.sort_by_key(|m| (!m.is_owner, m.name.to_lowercase()));
        let banned = state.banned().map(|a| view(self, a)).collect();
        let mut roles: Vec<RoleView> = state
            .roles()
            .map(|r| RoleView {
                id: hex(&r.id),
                name: if r.id == *state.guild_id().as_bytes() {
                    "@everyone".into()
                } else {
                    meta_name(&r.meta)
                },
                permissions: r.permissions.bits(),
                position: r.position,
                is_everyone: r.id == *state.guild_id().as_bytes(),
                color: meta_color(&r.meta),
                default: r.is_default(),
            })
            .collect();
        roles.sort_by_key(|r| std::cmp::Reverse(r.position));
        let now = UtcMicros::now();
        let can_manage = state
            .base_permissions(&me)
            .intersects(Permissions::MANAGE_GUILD | Permissions::ADMINISTRATOR);
        let mut invites: Vec<InviteView> = state
            .invites()
            .filter(|r| {
                !r.revoked
                    && !r.invite.is_expired(now)
                    && (r.invite.max_uses == 0 || r.uses < r.invite.max_uses)
            })
            .map(|r| {
                let id = hex(&r.invite.invite_id.0);
                InviteView {
                    created_by: self.display_name(&Self::peer_hex(&r.invite.issuer)),
                    link: invite_links.get(&id).cloned(),
                    expires_at: (r.invite.expires_at.as_unix_micros()
                        < crate::guild::NEVER_EXPIRES / 2)
                        .then(|| r.invite.expires_at.as_unix_micros() / 1_000_000),
                    max_uses: r.invite.max_uses,
                    uses: r.uses,
                    can_revoke: can_manage || r.invite.issuer == me,
                    id,
                }
            })
            .collect();
        invites.sort_by(|a, b| a.id.cmp(&b.id));
        let can_hooks = state
            .base_permissions(&me)
            .intersects(Permissions::MANAGE_WEBHOOKS | Permissions::ADMINISTRATOR);
        let mut webhooks: Vec<WebhookView> = state
            .webhooks()
            .filter(|r| !r.revoked)
            .map(|r| {
                let id = hex(&r.webhook.id);
                WebhookView {
                    name: r.webhook.name.clone(),
                    channel: hex(r.webhook.channel_id.as_bytes()),
                    created_by: self.display_name(&Self::peer_hex(&r.created_by)),
                    url: webhook_urls.get(&id).cloned(),
                    can_revoke: can_hooks || r.created_by == me,
                    id,
                }
            })
            .collect();
        webhooks.sort_by(|a, b| a.id.cmp(&b.id));
        let mut layout: Vec<LayoutView> = state
            .channels()
            // What you may not view is not shown at all: not the channel, and with a category you may not view, nothing in it either.
            .filter(|ch| ch.attached_to.is_none() && state.permissions_in(&me, &ch.id).contains(Permissions::VIEW_CHANNEL))
            .map(|ch| LayoutView {
                id: hex(ch.id.as_bytes()),
                name: meta_name(&ch.meta),
                kind: match ch.kind {
                    ChannelKind::Category => NewChannel::Category,
                    k if k.is_voice() => NewChannel::Voice,
                    _ => NewChannel::Text,
                },
                parent: ch.parent.map(|p| hex(p.as_bytes())),
                position: ch.position,
                can_manage: state
                    .permissions_in(&me, &ch.id)
                    .contains(Permissions::MANAGE_CHANNELS),
                bitrate_kbps: if ch.kind.is_voice() { meta_bitrate(&ch.meta) } else { 0 },
                lossless: ch.kind.is_voice() && meta_lossless(&ch.meta),
                overwrites: overwrite_snaps(&ch.overwrites),
            })
            .collect();
        layout.sort_by(|a, b| (a.position, &a.name, &a.id).cmp(&(b.position, &b.name, &b.id)));
        live_mut!(self, gi).admin = GuildAdmin {
            layout,
            members,
            roles,
            banned,
            profile: meta_profile(state.meta()),
            expressions: {
                let held = state.base_permissions(&me);
                state
                    .expressions()
                    .into_iter()
                    .map(|(e, creator)| ExpressionView {
                        id: hex(&e.id),
                        sound: e.kind == cryptiom_guild_state::ExpressionKind::Sound,
                        name: e.name.clone(),
                        media_type: e.media_type.clone(),
                        size: e.size,
                        hash: hex(&e.hash),
                        creator: self.display_name(&Self::peer_hex(creator)),
                        can_edit: held.contains(Permissions::MANAGE_EXPRESSIONS) || (*creator == me && held.contains(Permissions::CREATE_EXPRESSIONS)),
                    })
                    .collect()
            },
            events: {
                let held = state.base_permissions(&me);
                state
                    .events()
                    .into_iter()
                    .map(|(e, creator)| EventView {
                        id: hex(&e.id),
                        title: e.title.clone(),
                        description: e.description.clone(),
                        starts_at: e.starts_at.as_unix_micros(),
                        ends_at: e.ends_at.as_unix_micros(),
                        place: e.channel.and_then(|ch| self.event_place(gi, &ch, &hex(&e.id))),
                        channel: e.channel.map(|c| hex(c.as_bytes())),
                        creator: self.display_name(&Self::peer_hex(creator)),
                        interested: state.event_interest(&e.id).count(),
                        i_am_interested: state.event_interest(&e.id).any(|a| *a == me),
                        can_edit: held.contains(Permissions::MANAGE_EVENTS) || (*creator == me && held.contains(Permissions::CREATE_EVENTS)),
                    })
                    .collect()
            },
            questions: state.application_questions().to_vec(),
            applications: state
                .applications()
                .map(|(a, _, answers)| {
                    let account = Self::peer_hex(a);
                    applications::ApplicationView { name: self.display_name(&account), account, answers: answers.to_vec() }
                })
                .collect(),
            channel_permissions: state.channels().map(|ch| (ch.id, state.permissions_in(&me, &ch.id).bits())).collect(),
            my_permissions: state.base_permissions(&me).bits(),
            moved: state.moves().map(|(old, _)| (Self::peer_hex(old), Self::peer_hex(&state.resolve(old)))).collect(),
            invites,
            webhooks,
            warning,
        };
        Ok(())
    }

    /// Signs and submits one guild event, then refreshes everything.
    fn guild_event(&mut self, guild: &GuildId, body: EventBody) -> Result<()> {
        let gi = self.index(guild)?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                conn.submit_event(session, &c.me, &state, body.clone())
                    .map(|_| ())
            })
        })?;
        self.poll_one(gi)?;
        self.save()
    }

    fn account_from_hex(s: &str) -> Result<AccountRef> {
        Self::peer_from_hex(s)
    }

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

    /// Whether this device still holds the key group of a channel. False for anything it has lost access to.
    pub fn holds_keys_for(&self, channel: &ChannelId) -> bool {
        self.dev.load_group(*channel).ok().flatten().is_some()
    }

    fn remove_member(&mut self, guild: &GuildId, member: &str, ban: bool) -> Result<()> {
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

    /// Makes a role. It sits just below your own highest role.
    pub fn create_role(&mut self, guild: &GuildId, name: &str, color: u32, permissions: u64) -> Result<()> {
        self.create_role_with(guild, &RoleSpec { name: name.to_owned(), color, permissions, default: false })
    }

    /// Makes a role from everything the role editor sets.
    pub fn create_role_with(&mut self, guild: &GuildId, spec: &RoleSpec) -> Result<()> {
        let gi = self.index(guild)?;
        let position = live_mut!(self, gi).admin.roles.iter().filter(|r| !r.is_everyone).map(|r| r.position).max().unwrap_or(0) + 1;
        let id: [u8; 16] = cryptiom_crypto_suite::random::array().map_err(local)?;
        self.upsert_role(guild, id, position, spec)
    }

    /// Changes a role's name, color, permissions and whether it is given to newcomers. Its place in the order stays.
    pub fn edit_role(&mut self, guild: &GuildId, role: &str, spec: &RoleSpec) -> Result<()> {
        let gi = self.index(guild)?;
        let position = live_mut!(self, gi).admin.roles.iter().find(|r| r.id == role).map(|r| r.position).ok_or_else(|| local("no such role"))?;
        self.upsert_role(guild, unhex(role)?, position, spec)
    }

    fn upsert_role(&mut self, guild: &GuildId, id: [u8; 16], position: u32, spec: &RoleSpec) -> Result<()> {
        let permissions = Permissions::from_wire(spec.permissions).ok_or_else(|| local("unknown permission bits"))?;
        let everyone = id == *guild.as_bytes();
        let meta = if everyone { Vec::new() } else { role_meta(spec.name.trim(), spec.color) };
        let flags = if spec.default && !everyone { Role::DEFAULT } else { 0 };
        self.guild_event(guild, EventBody::RoleUpsert { role: Role { id, meta, permissions, position, flags } })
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

    /// Changes the server's name, description, tags and default notification level. Needs the right to manage the server.
    pub fn set_server_profile(&mut self, guild: &GuildId, profile: &ServerProfile) -> Result<()> {
        let clean = |s: &str, n: usize| -> String { s.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(n).collect() };
        let name = clean(&profile.name, MAX_SERVER_NAME);
        if name.chars().count() < 2 {
            return Err(local("a server's name is at least 2 characters"));
        }
        let traits: Vec<String> = profile.traits.iter().map(|t| clean(t, MAX_SERVER_TRAIT)).filter(|t| !t.is_empty()).take(MAX_SERVER_TRAITS).collect();
        let description: String = profile.description.trim().chars().take(MAX_SERVER_DESCRIPTION).collect();
        let default_notify = profile.default_notify.filter(|n| *n <= 2);
        self.guild_event(guild, EventBody::SettingsUpdate { meta: profile_meta(&ServerProfile { name, description, traits, default_notify }) })
    }

    /// Sets what this guild calls someone; empty removes it. Your own needs the right to change nickname, someone else's the right to manage them.
    pub fn set_nickname(&mut self, guild: &GuildId, member: &str, nickname: &str) -> Result<()> {
        let target = Self::account_from_hex(member)?;
        self.guild_event(guild, EventBody::NicknameSet { target, nickname: nickname.trim().to_owned() })
    }

    /// Adds a custom emoji (a picture) or a soundboard sound. There is no limit on how many a guild has. The file is checked here first: a
    /// picture must be what its extension says, and a sound must be one this app can play.
    pub fn add_expression(&mut self, guild: &GuildId, sound: bool, name: &str, file_name: &str, bytes: Vec<u8>) -> Result<()> {
        use cryptiom_guild_state::{Expression, ExpressionKind};
        let kind = if sound { ExpressionKind::Sound } else { ExpressionKind::Emoji };
        let name = name.trim().trim_matches(':');
        if !Expression::valid_name(name) {
            return Err(local("a name is 2 to 32 letters, digits or underscores"));
        }
        let media_type = if sound {
            let media = crate::sound::media_type_for_sound(file_name).ok_or_else(|| local("that does not look like a sound file (MP3, Ogg, Opus, FLAC, WAV, AAC...)"))?;
            // Decoded once now so that a file nobody can play is not added.
            crate::sound::decode(&bytes, media)?;
            media
        } else {
            image_media_type(&bytes).ok_or_else(|| local("an emoji is a PNG, JPEG, GIF or WebP picture"))?
        };
        let hash = cryptiom_attachments::sign_only_digest(&bytes);
        let gi = self.index(guild)?;
        self.with_retry(gi, |c| c.with_conn(gi, |conn, session, _| conn.upload_expression(session, guild, &hash, &bytes)))?;
        let id: [u8; 16] = cryptiom_crypto_suite::random::array().map_err(local)?;
        let expression = Expression { id, kind, name: name.to_owned(), media_type: media_type.to_owned(), hash, size: bytes.len() as u64 };
        self.guild_event(guild, EventBody::ExpressionUpsert { expression })?;
        self.expression_files.insert(hex(&hash), std::sync::Arc::new(bytes));
        Ok(())
    }

    /// Renames an emoji or sound.
    pub fn rename_expression(&mut self, guild: &GuildId, id: &str, name: &str) -> Result<()> {
        let old = self.guild_expression(guild, id)?;
        let name = name.trim().trim_matches(':');
        if !cryptiom_guild_state::Expression::valid_name(name) {
            return Err(local("a name is 2 to 32 letters, digits or underscores"));
        }
        self.guild_event(guild, EventBody::ExpressionUpsert { expression: cryptiom_guild_state::Expression { name: name.to_owned(), ..old } })
    }

    pub fn delete_expression(&mut self, guild: &GuildId, id: &str) -> Result<()> {
        self.guild_event(guild, EventBody::ExpressionDelete { expression_id: unhex(id)? })
    }

    fn guild_expression(&mut self, guild: &GuildId, id: &str) -> Result<cryptiom_guild_state::Expression> {
        let gi = self.index(guild)?;
        let id: [u8; 16] = unhex(id)?;
        self.with_conn(gi, |conn, session, c| Ok(conn.state(session, guild, &mut c.ident, &mut c.peers)?.expressions().into_iter().find(|(e, _)| e.id == id).map(|(e, _)| e.clone())))?.ok_or_else(|| local("no such emoji or sound"))
    }

    /// The file of an emoji or sound by its hex hash: from this run's memory, or fetched (and checked against the hash).
    pub fn expression_file(&mut self, guild: &GuildId, hash: &str) -> Result<std::sync::Arc<Vec<u8>>> {
        if let Some(f) = self.expression_files.get(hash) {
            return Ok(f.clone());
        }
        let wanted: [u8; 32] = unhex(hash)?;
        let gi = self.index(guild)?;
        let bytes = self.with_retry(gi, |c| c.with_conn(gi, |conn, session, _| conn.download_expression(session, guild, &wanted)))?;
        let bytes = std::sync::Arc::new(bytes);
        self.expression_files.insert(hash.to_owned(), bytes.clone());
        Ok(bytes)
    }

    /// Plays a soundboard sound to everyone in the call you are in (which must be in this guild). Needs the right to use the soundboard
    /// there, and a microphone that is not muted. The sound goes out the way your voice does, so a moderator's mute silences it too.
    pub fn play_sound(&mut self, guild: &GuildId, hash: &str) -> Result<()> {
        let (call_guild, channel) = self.call.as_ref().map(|c| (c.guild, c.channel)).ok_or_else(|| local("join a voice channel first"))?;
        if call_guild != *guild {
            return Err(local("you are in a call in another server"));
        }
        if !self.my_permissions_in(guild, &channel)?.contains(Permissions::USE_SOUNDBOARD) {
            return Err(local("you may not use the soundboard here"));
        }
        if self.call.as_ref().is_some_and(|c| c.muted || c.server_muted) {
            return Err(local("unmute yourself to play a sound"));
        }
        let media = self.guilds.iter().find(|g| g.id == *guild).and_then(|g| g.admin.expressions.iter().find(|e| e.hash == hash)).map(|e| e.media_type.clone()).ok_or_else(|| local("no such sound"))?;
        let bytes = self.expression_file(guild, hash)?;
        let pcm = crate::sound::decode(&bytes, &media)?;
        if let Some(c) = &self.call {
            c.handle.play_sound(pcm);
        }
        Ok(())
    }

    /// Stops the sound being played into the call.
    pub fn stop_sound(&mut self) {
        if let Some(c) = &self.call {
            c.handle.stop_sound();
        }
    }

    /// Plans an event (`id` empty) or changes one. Times are Unix microseconds; `ends_at` 0 means no set end. The place is not put in the
    /// guild's record: it is sent, encrypted, to `channel` (whose members are the ones who may learn it).
    #[allow(clippy::too_many_arguments)] // everything an event has
    pub fn save_event(&mut self, guild: &GuildId, id: Option<&str>, title: &str, description: &str, starts_at: i64, ends_at: i64, place: &str, channel: Option<&ChannelId>) -> Result<()> {
        let id: [u8; 16] = match id.filter(|i| !i.is_empty()) {
            Some(i) => unhex(i)?,
            None => cryptiom_crypto_suite::random::array().map_err(local)?,
        };
        let place = place.trim();
        if !place.is_empty() && channel.is_none() {
            return Err(local("choose the channel whose members are told where it is"));
        }
        let event = cryptiom_guild_state::ScheduledEvent { id, title: title.trim().to_owned(), description: description.trim().to_owned(), starts_at: UtcMicros::from_unix_micros(starts_at), ends_at: UtcMicros::from_unix_micros(ends_at), channel: channel.copied() };
        self.guild_event(guild, EventBody::EventUpsert { event })?;
        if let (false, Some(ch)) = (place.is_empty(), channel) {
            let body = Obj::new().put(0, "event_place").put(1, id.as_slice()).put(2, place.chars().take(200).collect::<String>()).build();
            self.send_out(guild, ch, |_| Outgoing::System { body: &body }, "")?;
        }
        Ok(())
    }

    /// Reminders that are due now for events you said you are interested in: one a quarter of an hour before, and one when it starts. Each is
    /// given once per run. Returns the words to show.
    pub fn event_reminders(&mut self) -> Vec<String> {
        const AHEAD: i64 = 15 * 60 * 1_000_000;
        const WINDOW: i64 = 10 * 60 * 1_000_000;
        let now = UtcMicros::now().as_unix_micros();
        let mut due = Vec::new();
        for g in &self.guilds {
            for e in g.admin.events.iter().filter(|e| e.i_am_interested) {
                let stage = if now >= e.starts_at && now < e.starts_at + WINDOW { 1 } else if now >= e.starts_at - AHEAD && now < e.starts_at { 0 } else { continue };
                if self.reminded.contains(&(e.id.clone(), stage)) {
                    continue;
                }
                let place = e.place.as_deref().map(|p| format!(" at {p}")).unwrap_or_default();
                let words = if stage == 1 { format!("{} in {} is starting now{place}.", e.title, g.name) } else { format!("{} in {} starts in {} minutes{place}.", e.title, g.name, ((e.starts_at - now) / 60_000_000).max(1)) };
                due.push((e.id.clone(), stage, words));
            }
        }
        due.into_iter().map(|(id, stage, words)| {
            self.reminded.insert((id, stage));
            words
        }).collect()
    }

    pub fn delete_event(&mut self, guild: &GuildId, id: &str) -> Result<()> {
        self.guild_event(guild, EventBody::EventDelete { event_id: unhex(id)? })
    }

    /// Says whether you are interested in an event.
    pub fn event_interest(&mut self, guild: &GuildId, id: &str, interested: bool) -> Result<()> {
        self.guild_event(guild, EventBody::EventInterest { event_id: unhex(id)?, interested })
    }

    /// Ends every timeout and temporary change on someone now.
    pub fn end_timeout(&mut self, guild: &GuildId, member: &str) -> Result<()> {
        let target = Self::account_from_hex(member)?;
        self.guild_event(guild, EventBody::TimedClear { target })
    }

    pub fn delete_role(&mut self, guild: &GuildId, role: &str) -> Result<()> {
        self.guild_event(
            guild,
            EventBody::RoleDelete {
                role_id: unhex(role)?,
            },
        )
    }

    pub fn set_role(
        &mut self,
        guild: &GuildId,
        member: &str,
        role: &str,
        assign: bool,
    ) -> Result<()> {
        let (target, role_id) = (Self::account_from_hex(member)?, unhex(role)?);
        self.guild_event(
            guild,
            if assign {
                EventBody::RoleAssign { target, role_id }
            } else {
                EventBody::RoleUnassign { target, role_id }
            },
        )
    }

    /// Publishes a public persona for this member in this guild only. The update is carried by the
    /// signed guild log, so other members can verify its author and receive it with state replay.
    pub fn set_guild_persona(&mut self, guild: &GuildId, card: crate::card::Card) -> Result<()> {
        card.check()?;
        let avatar = self.my_avatar_id().and_then(|id| unhex::<16>(&id).ok());
        let meta = card.encode_persona(avatar);
        self.guild_event(guild, EventBody::PersonaUpdate { meta })
    }

    /// Removes this member's guild-specific persona and falls back to their account profile.
    pub fn clear_guild_persona(&mut self, guild: &GuildId) -> Result<()> {
        self.guild_event(guild, EventBody::PersonaUpdate { meta: vec![] })
    }

    // ---- voice ------------------------------------------------------------------------------------

    /// Adds a voice channel (it gets a text chat automatically).
    pub fn add_voice_channel(&mut self, guild: &GuildId, name: &str) -> Result<ChannelId> {
        self.create_channel(guild, name, NewChannel::Voice, None)
    }

    pub fn call(&self) -> Option<CallView> {
        self.call.as_ref().map(|c| {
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
            }
        })
    }

    /// The bitrate a voice channel was given (0 when none).
    fn channel_bitrate(&self, guild: &GuildId, channel: &ChannelId) -> u32 {
        let id = hex(channel.as_bytes());
        self.guilds.iter().find(|g| g.id == *guild).and_then(|g| g.admin.layout.iter().find(|l| l.id == id)).map_or(0, |l| l.bitrate_kbps)
    }

    /// Whether lossless voice is allowed in a voice channel.
    fn channel_lossless(&self, guild: &GuildId, channel: &ChannelId) -> bool {
        let id = hex(channel.as_bytes());
        self.guilds.iter().find(|g| g.id == *guild).and_then(|g| g.admin.layout.iter().find(|l| l.id == id)).is_some_and(|l| l.lossless)
    }

    /// The sound settings as a call in `channel` uses them: the person's own, except that the bitrate is the channel's, and that lossless voice is Opus for music
    /// unless the channel allows it.
    fn call_settings(&self, guild: &GuildId, channel: &ChannelId) -> cryptiom_client_model::audio::Audio {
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
                ch.meta = voice_meta(&meta_name(&ch.meta), kbps, lossless);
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
    fn push_call_audio(&self) {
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
        self.call = Some(ActiveCall {
            last_heartbeat: Instant::now(),
            guild: *guild,
            channel: *channel,
            handle,
            until: grant.session_until,
            muted: false,
            deafened: false,
            server_muted: false,
            server_deafened: false,
            live: false,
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
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, _| {
                conn.voice_leave(session, &call.guild)
            })
        })?;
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
        call.handle.set_muted(muted);
        call.handle.set_deafened(deafened);
        let guild = call.guild;
        let gi = self.index(&guild)?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, _| {
                conn.voice_state(session, &guild, muted, deafened, live, priority)
            })
        })
    }

    /// Receives the keys other participants sent, replaces this device's key when the roster or the channel's keys
    /// changed (or it is ten minutes old), and sends the current key to everyone in the call who lacks it.
    fn call_key_upkeep(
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
    fn call_key_work(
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
        let devices: BTreeSet<cryptiom_core::DeviceId> = roster.iter().map(|p| p.device).collect();
        let me = self.me.device_id();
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

    /// Per-poll upkeep of voice channels: who is in them, and (for the one you are in) new keys and a fresh
    /// relay ticket before the old one ends.
    fn voice_upkeep(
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
            // Still here: said to the server every ten seconds, so that a closed or crashed app leaves the list on its own. (A refusal is not an error here: if the
            // server has dropped this device from the call, the next list says so and the call ends.)
            if self.call.as_ref().is_some_and(|c| c.last_heartbeat.elapsed() >= Duration::from_secs(cryptiom_constants::backend::guild_service::voice::HEARTBEAT_SECS)) {
                if let Err(e) = conn.voice_heartbeat(session, &guild) {
                    tracing::warn!(error = %e, "the server did not take this device's heartbeat for the call");
                }
                if let Some(c) = self.call.as_mut() {
                    c.last_heartbeat = Instant::now();
                }
            }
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

    // ---- direct messages ----------------------------------------------------------------------------

    pub fn dms(&self) -> &[DmEntry] {
        &self.dms
    }

    fn peer_hex(a: &AccountRef) -> String {
        hex(&[
            a.issuer.as_bytes().as_slice(),
            a.subject.as_bytes().as_slice(),
        ]
        .concat())
    }

    fn peer_from_hex(s: &str) -> Result<AccountRef> {
        let raw: [u8; 32] = unhex(s)?;
        Ok(AccountRef::from_bytes(&raw))
    }

    /// Starts (or finds) a conversation with someone of this realm by username. Returns the peer id.
    pub fn start_dm(&mut self, handle: &str) -> Result<String> {
        let handle = handle.trim().trim_start_matches('@');
        if handle.is_empty() {
            return Err(local("type a username"));
        }
        let access = self.fresh_access()?;
        let peer = self.ident.lookup(&access, handle)?;
        let id = Self::peer_hex(&peer);
        if !self.dms.iter().any(|d| d.peer == id) {
            self.dms.push(DmEntry {
                peer: id.clone(),
                name: handle.to_owned(),
                accepted: true,
                history: vec![],
            });
        } else if let Some(d) = self.dms.iter_mut().find(|d| d.peer == id) {
            d.name = handle.to_owned();
        }
        self.save()?;
        Ok(id)
    }

    /// Opens a conversation with a known person (from a member list), whatever realm they are on.
    pub fn start_dm_with(&mut self, peer: &str) -> Result<String> {
        let peer_ref = Self::peer_from_hex(peer)?;
        if peer_ref == self.me.account {
            return Err(local("that is you"));
        }
        let id = Self::peer_hex(&peer_ref);
        let name = self.display_name(&id);
        match self.dms.iter_mut().find(|d| d.peer == id) {
            Some(d) if d.name.is_empty() => d.name = name,
            Some(_) => {}
            None => self.dms.push(DmEntry {
                peer: id.clone(),
                name,
                accepted: true,
                history: vec![],
            }),
        }
        self.save()?;
        Ok(id)
    }

    /// Sends a direct message, end-to-end encrypted to each of the recipient's devices.
    pub fn dm_send(&mut self, peer: &str, text: &str) -> Result<()> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(());
        }
        let peer_ref = Self::peer_from_hex(peer)?;
        let access = self.fresh_access()?;
        self.ensure_peer_keys(&peer_ref)?;
        let log = self.peers_log(&peer_ref)?;
        let at = UtcMicros::now();
        let payload = seal_payload(&self.me, &peer_ref, &log, at, text)?;
        let env = DmEnvelope::sign(&self.me.device, self.me.account, peer_ref, at, payload)
            .map_err(local)?;
        // Writing to someone means their replies are welcome: accept them so they land in the inbox.
        let first = self
            .dms
            .iter()
            .find(|d| d.peer == peer)
            .is_none_or(|d| d.history.iter().all(|m| !m.mine_hint(&self.my_sender_id())));
        self.ident.dm_send(&access, &env.encode()).map_err(|e| match e {
            ClientError::Server { code: ErrorCode::Forbidden, message, .. } if message.contains("blocked you") => local("You can't message this person: they have blocked you."),
            ClientError::Server { code: ErrorCode::NotFound, message, .. } if message.contains("unknown realm") => local("Your account's server does not exchange messages with that person's server. Ask whoever runs it to connect the two."),
            other => other,
        })?;
        if first {
            let _ = self.ident.dm_accept(&access, &peer_ref);
        }
        let me = self.my_sender_id();
        let at_index = match self.dms.iter().position(|d| d.peer == peer) {
            Some(i) => i,
            None => {
                self.dms.push(DmEntry {
                    peer: peer.to_owned(),
                    name: String::new(),
                    accepted: true,
                    history: vec![],
                });
                self.dms.len() - 1
            }
        };
        let entry = self
            .dms
            .get_mut(at_index)
            .ok_or_else(|| local("could not find the conversation that was just created"))?;
        entry.accepted = true;
        entry.history.push(StoredMessage {
            seq: 0,
            id: hex(&env.client_msg_id),
            sender: me,
            name: self.me.handle.clone(),
            text: text.to_owned(),
            at: at.as_unix_micros(),
            readable: true,
            ..Default::default()
        });
        self.save()
    }

    /// Makes sure we hold the certified keys of someone: from our own realm's server for people there, and for
    /// people of other realms through a server we share with them (that server fetches their log from their own
    /// realm, and we check the realm's signature ourselves).
    fn ensure_peer_keys(&mut self, who: &AccountRef) -> Result<()> {
        if who.issuer == self.me.account.issuer {
            self.peers.refresh(&mut self.ident, [*who])?;
            return Ok(());
        }
        if !self.peers.needs_refresh(who) {
            return Ok(());
        }
        let id = Self::peer_hex(who);
        let mut order: Vec<usize> = (0..self.guilds.len()).collect();
        order.sort_by_key(|&gi| {
            !self
                .guilds
                .get(gi)
                .is_some_and(|g| g.admin.members.iter().any(|m| m.account == id))
        });
        for gi in order {
            let who = *who;
            let _ = self.with_conn(gi, |conn, session, c| {
                conn.learn(session, &mut c.ident, &mut c.peers, vec![who])
            });
            if self.peers.knows(&who) {
                return Ok(());
            }
        }
        Err(local(
            "People on other servers can be messaged only through a server you are in that knows their server, so their keys can be checked.",
        ))
    }

    /// The safety number you share with `peer`, from the two accounts' key logs, and whether you have confirmed it.
    /// The number depends only on each account's first log event, so it does not change when keys are rotated;
    /// if it ever changes, you are talking to a different account than the one you verified.
    pub fn safety_number(&mut self, peer: &str) -> Result<SafetyView> {
        let who = Self::peer_from_hex(peer)?;
        self.ensure_peer_keys(&who)?;
        self.peers.refresh(&mut self.ident, [self.me.account])?;
        self.safety_view(peer)
    }

    /// The same from what is already known, without asking any server.
    pub fn safety_view(&self, peer: &str) -> Result<SafetyView> {
        let who = Self::peer_from_hex(peer)?;
        let (Some(mine), Some(theirs)) =
            (self.peers.log_of(&self.me.account), self.peers.log_of(&who))
        else {
            return Err(local(
                "could not find both accounts' key logs, so there is no safety number to show yet",
            ));
        };
        let number =
            cryptiom_account_keys::safety_number(&mine.genesis_hash(), &theirs.genesis_hash())
                .map_err(|e| local(format!("computing the safety number: {e}")))?;
        let status = match self.profile.verified.iter().find(|(p, _)| p == peer) {
            None => SafetyStatus::Unverified,
            Some((_, n)) if *n == number => SafetyStatus::Verified,
            Some(_) => SafetyStatus::Changed,
        };
        Ok(SafetyView { number, status })
    }

    /// Records that you compared the safety number with `peer` and it matched (or forgets that).
    pub fn set_verified(&mut self, peer: &str, verified: bool) -> Result<()> {
        let view = self.safety_number(peer)?;
        self.profile.verified.retain(|(p, _)| p != peer);
        if verified {
            self.profile.verified.push((peer.to_owned(), view.number));
        }
        self.save()
    }

    /// Whether a person's saved verification is intact, using only what is already known: `None` when never verified.
    pub fn verification(&self, peer: &str) -> Option<SafetyStatus> {
        self.profile
            .verified
            .iter()
            .any(|(p, _)| p == peer)
            .then(|| {
                self.safety_view(peer)
                    .map_or(SafetyStatus::Verified, |v| v.status)
            })
    }

    fn peers_log(&self, who: &AccountRef) -> Result<cryptiom_account_keys::AccountKeyLog> {
        self.peers
            .log_of(who)
            .ok_or_else(|| local("could not find that person's keys"))
    }

    /// Whom `text` names, for the mentions declared in the message's header: members by name, roles by name, `@everyone` and `@online`.
    /// The last three need the permission to mention everyone; without it they are only text. `@online` is left to the server, which knows
    /// who is online when it accepts the message.
    fn prepare_mentions(&self, gi: usize, state: &GuildState, channel: &ChannelId, text: &str) -> Result<cryptiom_messaging::Mentions> {
        use cryptiom_client_model::members::{Target, accounts_named, find_mentions};
        let Some(g) = self.guilds.get(gi) else { return Ok(Default::default()) };
        let special = state.permissions_in(&self.me.account, channel).contains(Permissions::MENTION_EVERYONE);
        let roster: Vec<(String, String)> = g.admin.members.iter().map(|m| (m.name.clone(), m.account.clone())).collect();
        let roles: Vec<(String, String)> = g.admin.roles.iter().filter(|r| r.name != "@everyone").map(|r| (r.name.clone(), r.id.clone())).collect();
        let me = self.my_sender_id();
        let mut out = cryptiom_messaging::Mentions::default();
        let mut accounts: Vec<String> = Vec::new();
        // Mentions as they are stored (`<@account>`): exact, whatever the person is called. Only people who are in the guild count.
        for token in cryptiom_client_model::members::find_tokens(text) {
            match token.target {
                Target::Account(a) => {
                    // A mention of someone who has since moved to another identity server still reaches them.
                    let now = cryptiom_client_model::members::current_account(&g.admin.moved, &a).to_owned();
                    if roster.iter().any(|(_, m)| *m == now) {
                        accounts.push(now);
                    }
                }
                Target::Role(id) if special => {
                    if let Ok(role) = unhex::<16>(&id)
                        && !out.roles.contains(&role)
                    {
                        out.roles.push(role);
                    }
                }
                _ => {}
            }
        }
        // Mentions typed as a name that were not turned into the stored form (a message from a client that does not): by name, and only when
        // the name is one person's.
        for found in find_mentions(text, &roster, &roles, special) {
            match found.target {
                Target::Account(_) => {
                    let named = accounts_named(&roster, &found.label);
                    if named.len() == 1 {
                        accounts.extend(named);
                    }
                }
                Target::Role(id) => {
                    if let Ok(role) = unhex::<16>(&id)
                        && !out.roles.contains(&role)
                    {
                        out.roles.push(role);
                    }
                }
                Target::Everyone => out.everyone = true,
                Target::Online => out.online = true,
            }
        }
        // A reply that pings its author names them too.
        if let Some(author) = self.pings.reply_target {
            accounts.push(Self::peer_hex(&author));
        }
        accounts.retain(|a| *a != me);
        accounts.sort();
        accounts.dedup();
        out.accounts = accounts.iter().filter_map(|a| Self::peer_from_hex(a).ok()).collect();
        if !out.within_limits() {
            return Err(local(format!("a message can name at most {} people and {} roles; use a role or @everyone for more", cryptiom_messaging::MAX_MENTIONED_ACCOUNTS, cryptiom_messaging::MAX_MENTIONED_ROLES)));
        }
        Ok(out)
    }

    /// The members this device's messages are to be kept from (ignored or blocked by you), after making sure the key logs of
    /// everyone else are known, because a restricted message is wrapped for each of their devices.
    fn prepare_exclusions(&mut self, state: &GuildState) -> Vec<AccountRef> {
        let hidden: Vec<AccountRef> = self
            .profile
            .ignored
            .iter()
            .chain(self.profile.blocked.iter())
            .filter_map(|h| Self::peer_from_hex(h).ok())
            .filter(|a| state.is_member(a))
            .collect();
        if hidden.is_empty() {
            return hidden;
        }
        let unknown: Vec<AccountRef> = state
            .members()
            .filter(|a| {
                **a != self.me.account && !self.peers.knows(a) && a.issuer == self.me.account.issuer
            })
            .copied()
            .collect();
        if !unknown.is_empty() {
            let _ = self.peers.refresh(&mut self.ident, unknown);
        }
        hidden
    }

    // ---- ignoring and blocking ----

    /// People you ignore, as hex account ids.
    pub fn ignored(&self) -> &[String] {
        &self.profile.ignored
    }

    /// People you have blocked, as hex account ids.
    pub fn blocked(&self) -> &[String] {
        &self.profile.blocked
    }

    /// Whether messages from this account are hidden from you (ignored or blocked).
    pub fn is_hidden(&self, account: &str) -> bool {
        self.profile
            .ignored
            .iter()
            .chain(self.profile.blocked.iter())
            .any(|a| a == account)
    }

    /// Hides someone's messages from you. Only you know: nobody is told. From now on your own messages to channels are
    /// sealed so they cannot read them (see `restricted`), and you can undo it with [`unignore`](Self::unignore).
    pub fn ignore(&mut self, account: &str) -> Result<()> {
        if account == self.my_sender_id() {
            return Err(local("you cannot ignore yourself"));
        }
        Self::peer_from_hex(account)?;
        if !self.profile.ignored.iter().any(|a| a == account) {
            self.profile.ignored.push(account.to_owned());
        }
        self.save()
    }

    pub fn unignore(&mut self, account: &str) -> Result<()> {
        self.profile.ignored.retain(|a| a != account);
        self.save()
    }

    /// Blocks someone: their messages are hidden from you like an ignore, your realm refuses their direct messages and tells them
    /// they are blocked, and your own channel messages are sealed so they cannot read them.
    pub fn block(&mut self, account: &str) -> Result<()> {
        if account == self.my_sender_id() {
            return Err(local("you cannot block yourself"));
        }
        let peer = Self::peer_from_hex(account)?;
        let access = self.fresh_access()?;
        self.ident.dm_block(&access, &peer)?;
        if !self.profile.blocked.iter().any(|a| a == account) {
            self.profile.blocked.push(account.to_owned());
        }
        self.save()
    }

    pub fn unblock(&mut self, account: &str) -> Result<()> {
        let peer = Self::peer_from_hex(account)?;
        let access = self.fresh_access()?;
        self.ident.dm_unblock(&access, &peer)?;
        self.profile.blocked.retain(|a| a != account);
        self.save()
    }

    pub fn dm_accept(&mut self, peer: &str) -> Result<()> {
        let peer_ref = Self::peer_from_hex(peer)?;
        let access = self.fresh_access()?;
        self.ident.dm_accept(&access, &peer_ref)?;
        if let Some(d) = self.dms.iter_mut().find(|d| d.peer == peer) {
            d.accepted = true;
        }
        self.save()
    }

    pub fn dm_decline(&mut self, peer: &str) -> Result<()> {
        let peer_ref = Self::peer_from_hex(peer)?;
        let access = self.fresh_access()?;
        self.ident.dm_decline(&access, &peer_ref)?;
        self.dms.retain(|d| d.peer != peer);
        self.save()
    }

    /// Fetches new direct messages (and requests). Returns whether anything changed.
    pub fn poll_dms(&mut self) -> Result<bool> {
        let access = self.fresh_access()?;
        let mut changed = false;
        let inbox = self.ident.dm_inbox(&access, self.dm_cursor, 0)?;
        let requests = self.ident.dm_requests(&access, 0, 0)?;
        let top = inbox.iter().map(|i| i.seq).max();
        for (accepted, items) in [(true, inbox), (false, requests)] {
            for item in items {
                changed |= self.take_dm(accepted, &item).unwrap_or_else(|e| {
                    tracing::debug!(error = %e, "skipped a message that did not verify");
                    false
                });
            }
        }
        if let Some(top) = top {
            // Stored on this device: the server no longer needs to hold them.
            self.dm_cursor = top;
            self.ident.dm_purge(&access, top)?;
            changed = true;
        }
        if changed {
            self.save()?;
        }
        Ok(changed)
    }

    fn take_dm(&mut self, accepted: bool, item: &crate::identity::DmItem) -> Result<bool> {
        let env =
            DmEnvelope::decode(&item.envelope).map_err(|e| ClientError::BadReply(e.to_string()))?;
        if env.sender != item.sender || env.recipient != self.me.account {
            return Err(ClientError::BadReply(
                "an envelope does not match its delivery".into(),
            ));
        }
        if let Err(e) = self.ensure_peer_keys(&env.sender) {
            if env.sender.issuer != self.me.account.issuer {
                self.notices.push("Someone on another server wrote to you, but their keys could not be checked (none of your servers knows theirs), so the message was discarded.".into());
            }
            return Err(e);
        }
        let key = <PeerKeys as cryptiom_guild_state::DeviceKeys>::device_key(
            &self.peers,
            &env.sender,
            &env.sender_device,
        )
        .ok_or_else(|| ClientError::BadReply("unknown sender device".into()))?;
        env.verify(&key)
            .map_err(|_| ClientError::BadReply("a message's signature is wrong".into()))?;
        let id = hex(&env.client_msg_id);
        let peer = Self::peer_hex(&env.sender);
        let known = self.dms.iter().find(|d| d.peer == peer);
        if known.is_some_and(|d| d.history.iter().any(|m| m.id == id)) {
            // Already stored; but an accepted sender's older requests arrive again in the inbox.
            if accepted
                && let Some(d) = self.dms.iter_mut().find(|d| d.peer == peer)
                && !d.accepted
            {
                d.accepted = true;
                return Ok(true);
            }
            return Ok(false);
        }
        let (text, name) = open_payload(&self.me, &env.sender, env.sent_at, &env.payload)?;
        let mine = env.sender == self.me.account;
        let msg = StoredMessage {
            seq: item.seq,
            id,
            sender: peer.clone(),
            name: if mine {
                self.me.handle.clone()
            } else {
                name.clone()
            },
            text,
            at: item.received_at.as_unix_micros(),
            readable: true,
            ..Default::default()
        };
        let at_index = match self.dms.iter().position(|d| d.peer == peer) {
            Some(i) => i,
            None => {
                self.dms.push(DmEntry {
                    peer: peer.clone(),
                    name: name.clone(),
                    accepted,
                    history: vec![],
                });
                self.dms.len() - 1
            }
        };
        let entry = self
            .dms
            .get_mut(at_index)
            .ok_or_else(|| local("could not find the conversation that was just created"))?;
        if accepted {
            entry.accepted = true;
        }
        if entry.name.is_empty() && !name.is_empty() {
            entry.name = name;
        }
        entry.history.push(msg);
        entry.history.sort_by_key(|m| m.at);
        Ok(true)
    }

    // ---- guilds ---------------------------------------------------------------------------------

    /// Makes a guild on a Guild Server (`server_link` is its enrollment) with a first channel, `#general`.
    pub fn create_guild(&mut self, server_link: &str, name: &str) -> Result<GuildId> {
        let server = Enrollment::parse(server_link).map_err(local)?;
        let (mut conn, session) = self.connect_guild(&server)?;
        let gid = conn.create_guild(
            &session,
            &self.me,
            name_meta(name),
            Permissions::DEFAULT_EVERYONE,
        )?;
        // Says which account log is ours, so that a later move to another identity server can be checked by everyone.
        let state = conn.state(&session, &gid, &mut self.ident, &mut self.peers)?;
        conn.submit_event(&session, &self.me, &state, EventBody::ArkPin { genesis: self.me.log.genesis_hash() })?;
        let state = conn.state(&session, &gid, &mut self.ident, &mut self.peers)?;
        let channel = ChannelId::new_v7();
        let ch = Channel {
            id: channel,
            meta: name_meta("general"),
            kind: ChannelKind::Text,
            overwrites: vec![],
            history: HistoryPolicy::FromJoin,
            slow_mode_secs: 0,
            parent: None,
            position: 0,
            user_limit: 0,
            nsfw: false,
            attached_to: None,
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
            webhook_urls: Default::default(),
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
                keyed: None,
            }],
        });
        self.save()?;
        Ok(gid)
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
        self.peers = PeerKeys::default();
        self.synced_guilds.clear();
        let old = std::mem::take(&mut self.guilds);
        for g in old {
            let (id, server) = (g.id, g.server.clone());
            let moved = self.connect_guild(&server).and_then(|(mut conn, session)| {
                let state = conn.state(&session, &id, &mut self.ident, &mut self.peers)?;
                conn.submit_event(&session, &self.me, &state, EventBody::AccountMove { from: old_account, log: proof.clone() })?;
                let state = conn.state(&session, &id, &mut self.ident, &mut self.peers)?;
                // The log has already put this account where the old one was, so the way in it cites is the old one's (the owner's is 0).
                let seq = if *state.owner() == self.me.account { 0 } else { state.admissions().iter().find(|a| a.account == self.me.account).map_or(state.head().seq, |a| a.seq) };
                Ok((conn, session, seq))
            });
            match moved.and_then(|(conn, session, seq)| self.enter_guild(conn, session, id, server, seq)) {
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
        self.save()?;
        Ok(codes)
    }

    // ---- the identity server's team ----

    pub fn team(&self) -> Option<&TeamView> {
        self.team.as_ref()
    }

    /// True once, if this account was the first on its server (so it is the owner), for the welcome the app shows.
    pub fn take_owner_welcome(&mut self) -> bool {
        std::mem::take(&mut self.owner_welcome)
    }

    /// Asks the identity server what this account may do, and (if it may manage anything) who is on the team and who waits.
    pub fn refresh_team(&mut self) -> Result<()> {
        let access = self.fresh_access()?;
        let (owner, rights) = self.ident.team_me(&access)?;
        if !owner && rights == 0 {
            self.team = None;
            return Ok(());
        }
        let code = self.team.take().and_then(|t| t.code);
        let mut view = TeamView { owner, rights, code, ..Default::default() };
        let can = |bit: u64| owner || rights & (bit | 1 << 4) != 0;
        if can(1 << 3) {
            let (roles, members) = self.ident.team_list(&access)?;
            view.roles = roles.into_iter().map(|(id, name, r, rank)| (hex(&id), name, r, rank)).collect();
            view.members = members.into_iter().map(|(a, name, held)| (a, name, held.iter().map(|h| hex(h)).collect())).collect();
        }
        if can(1 << 0) {
            let waiting = self.ident.team_pending(&access)?;
            view.pending = waiting.into_iter().map(|(a, h, answers)| (hex(&[a.issuer.as_bytes().as_slice(), a.subject.as_bytes().as_slice()].concat()), h, answers)).collect();
        }
        if can(1 << 2) {
            view.registration = Some(self.ident.team_registration(&access)?);
        }
        if can(1 << 3) {
            view.passkeys = Some(self.ident.team_passkeys(&access)?);
        }
        self.team = Some(view);
        Ok(())
    }

    /// Makes a registration code good for `days` days and `uses` uses; it is kept for the screen to show once.
    pub fn team_make_code(&mut self, days: u32, uses: u32) -> Result<()> {
        let access = self.fresh_access()?;
        let code = self.ident.team_invite(&access, days, uses)?;
        self.refresh_team()?;
        if let Some(t) = &mut self.team {
            t.code = Some(code);
        }
        Ok(())
    }

    /// Changes how people may register (`invite-only`, `public` or `approval`) and the application form (no questions: no form).
    pub fn team_set_registration(&mut self, mode: &str, questions: &[String]) -> Result<()> {
        let access = self.fresh_access()?;
        self.ident.team_set_registration(&access, mode, questions)?;
        self.refresh_team()
    }

    /// Turns passkeys on or off for this server, or changes their relying-party id and accepted origins.
    pub fn team_set_passkeys(&mut self, enabled: bool, rp_id: &str, origins: &[String]) -> Result<()> {
        let access = self.fresh_access()?;
        self.ident.team_set_passkeys(&access, enabled, rp_id, origins)?;
        self.refresh_team()
    }

    /// `suspend`, `unsuspend`, `delete`, `approve` or `reject`, on an account given as hex or as a username.
    pub fn team_act(&mut self, who: &str, action: &str) -> Result<()> {
        let access = self.fresh_access()?;
        let account = self.team_account(&access, who)?;
        self.ident.team_act(&access, account, action)?;
        self.refresh_team()
    }

    pub fn team_save_role(&mut self, id: Option<&str>, name: &str, rights: u64, rank: u32) -> Result<()> {
        let access = self.fresh_access()?;
        let id = id.filter(|s| !s.is_empty()).map(unhex::<16>).transpose()?;
        self.ident.team_save_role(&access, id, name, rights, rank)?;
        self.refresh_team()
    }

    pub fn team_remove_role(&mut self, id: &str) -> Result<()> {
        let access = self.fresh_access()?;
        self.ident.team_remove_role(&access, &unhex::<16>(id)?)?;
        self.refresh_team()
    }

    /// Gives a role to, or takes it from, someone named by username or account.
    pub fn team_assign(&mut self, who: &str, role: &str, on: bool) -> Result<()> {
        let access = self.fresh_access()?;
        let account = self.team_account(&access, who)?;
        self.ident.team_assign(&access, account, &unhex::<16>(role)?, on)?;
        self.refresh_team()
    }

    fn team_account(&mut self, access: &str, who: &str) -> Result<AccountRef> {
        let who = who.trim();
        if who.len() == 64 && who.chars().all(|c| c.is_ascii_hexdigit()) {
            return Self::account_from_hex(who);
        }
        self.ident.lookup(access, &who.to_lowercase())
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
                    meta: name_meta(name),
                    kind: ch_kind,
                    overwrites: inherited,
                    history: HistoryPolicy::FromJoin,
                    slow_mode_secs: 0,
                    parent,
                    position,
                    user_limit: 0,
                    nsfw: false,
                    attached_to: None,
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
    fn change_channel(&mut self, guild: &GuildId, id: ChannelId, edit: impl FnOnce(&mut Channel, &GuildState) -> Result<()>) -> Result<()> {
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
                let (id, invite) =
                    conn.create_invite(session, &c.me, &state, &server.address, settings)?;
                Ok((id, share_link(&invite, &server, Some(&home))))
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
        let (invite, server, _home) = parse_share_link(link).map_err(local)?;
        let parsed = parse_link(&invite).map_err(|_| local("the invite is damaged"))?;
        if self.guilds.iter().any(|g| g.id == parsed.guild) {
            return Err(local("you are already in that guild"));
        }
        let (mut conn, session) = self.connect_guild(&server)?;
        let state = conn.state(&session, &parsed.guild, &mut self.ident, &mut self.peers)?;
        if state.invite(&parsed.invite_id).is_some_and(|r| r.invite.requires_approval) {
            return Err(local("this server asks you to apply: your application has to be accepted first"));
        }
        let seq = conn.join_guild(&session, &self.me, &parsed, &state)?;
        self.enter_guild(conn, session, parsed.guild, server, seq)
    }

    /// Everything after being let in: joins the channels' groups and adds the guild to this client.
    fn enter_guild(&mut self, mut conn: GuildServer<PinnedTls>, session: GuildSession, guild: GuildId, server: Enrollment, seq: u64) -> Result<GuildId> {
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
            .map(|c| (c.id, meta_name(&c.meta), c.kind.is_voice()))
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
            known_log: vec![],
            warning: None,
            id: guild,
            server,
            name: meta_name(state.meta()),
            conn: Some((conn, session)),
            channels,
        });
        self.save()?;
        Ok(guild)
    }

    // ---- messages ---------------------------------------------------------------------------------

    /// Sends a message the way the person chose, as a reply that pings the author of the message it answers (as Discord does by default).
    pub fn send_as(&mut self, guild: &GuildId, channel: &ChannelId, text: &str, reply_to: Option<&str>, mode: &SendMode) -> Result<()> {
        self.send_as_replying(guild, channel, text, reply_to, true, mode)
    }

    /// Like [`send_as`](Self::send_as), but says whether a reply pings the author of the message it answers. Turned off, the reply still
    /// points at the message; it just does not tell its author.
    pub fn send_as_replying(&mut self, guild: &GuildId, channel: &ChannelId, text: &str, reply_to: Option<&str>, ping: bool, mode: &SendMode) -> Result<()> {
        self.pings.reply_target = if ping {
            reply_to.filter(|r| !r.is_empty()).and_then(|id| self.history(guild, channel).iter().find(|m| m.id == id)).and_then(|m| Self::peer_from_hex(&m.sender).ok())
        } else {
            None
        };
        let sent = self.send_as_unpinged(guild, channel, text, reply_to, mode);
        self.pings.reply_target = None;
        sent
    }

    /// Sends a message the way the person chose: to everyone in the channel, to particular people and roles only, or unencrypted.
    fn send_as_unpinged(
        &mut self,
        guild: &GuildId,
        channel: &ChannelId,
        text: &str,
        reply_to: Option<&str>,
        mode: &SendMode,
    ) -> Result<()> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(());
        }
        let reply: Option<[u8; 16]> = reply_to.filter(|r| !r.is_empty()).map(unhex).transpose()?;
        let handle = self.me.handle.clone();
        match mode {
            SendMode::Everyone => match reply_to.filter(|r| !r.is_empty()) {
                Some(r) => self.send_reply(guild, channel, text, r),
                None => self.send(guild, channel, text),
            },
            SendMode::Unencrypted => {
                if text.chars().count() > crate::guild::MAX_PLAIN_TEXT {
                    return Err(local(format!(
                        "an unencrypted message is at most {} characters",
                        crate::guild::MAX_PLAIN_TEXT
                    )));
                }
                self.send_out(
                    guild,
                    channel,
                    |t| Outgoing::Plain {
                        text: t,
                        name: &handle,
                        reply_to: reply,
                    },
                    text,
                )
            }
            SendMode::Only { accounts, roles } => {
                let gi = self.index(guild)?;
                let ci = live_mut!(self, gi)
                    .channels
                    .iter()
                    .position(|c| &c.id == channel)
                    .ok_or_else(|| local("unknown channel"))?;
                self.with_retry(gi, |c| {
                    c.with_conn(gi, |conn, session, c| {
                        let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                        let left_out = c.only_exclusions(&state, accounts, roles)?;
                        let mentions = c.prepare_mentions(gi, &state, channel, text)?;
                        let session_ch = &mut live_channel_mut!(c, gi, ci).session;
                        session_ch.exclude = left_out;
                        session_ch.mentions = mentions;
                        session_ch.thread = c.next_thread.take();
                        conn.send(
                            session,
                            &c.me,
                            &c.dev,
                            &c.peers,
                            &state,
                            &mut live_channel_mut!(c, gi, ci).session,
                            Outgoing::Text {
                                text,
                                name: &handle,
                                reply_to: reply,
                            },
                        )
                        .map(|_| ())
                    })
                })?;
                self.poll_one(gi).map(|_| ())?;
                self.save()
            }
        }
    }

    /// Everyone in the guild except the chosen people, everyone holding a chosen role, and you: the members a message for
    /// "only these" is kept from. People you ignore or block are never let back in by choosing them.
    fn only_exclusions(
        &mut self,
        state: &GuildState,
        accounts: &[String],
        roles: &[String],
    ) -> Result<Vec<AccountRef>> {
        let mut allowed: Vec<AccountRef> = accounts
            .iter()
            .filter_map(|h| Self::peer_from_hex(h).ok())
            .collect();
        let role_ids: Vec<[u8; 16]> = roles.iter().filter_map(|r| unhex(r).ok()).collect();
        if !role_ids.is_empty() {
            for a in state.members() {
                if state
                    .member_roles(a)
                    .is_some_and(|have| role_ids.iter().any(|r| have.contains(r)))
                {
                    allowed.push(*a);
                }
            }
        }
        let hidden: Vec<AccountRef> = self
            .profile
            .ignored
            .iter()
            .chain(self.profile.blocked.iter())
            .filter_map(|h| Self::peer_from_hex(h).ok())
            .collect();
        allowed.retain(|a| *a != self.me.account && state.is_member(a) && !hidden.contains(a));
        if allowed.is_empty() {
            return Err(local(
                "choose at least one person or role who can read this message (people you ignore or block are never included)",
            ));
        }
        let unknown: Vec<AccountRef> = allowed
            .iter()
            .filter(|a| !self.peers.knows(a) && a.issuer == self.me.account.issuer)
            .copied()
            .collect();
        if !unknown.is_empty() {
            let _ = self.peers.refresh(&mut self.ident, unknown);
        }
        Ok(state
            .members()
            .filter(|a| **a != self.me.account && !allowed.contains(a))
            .copied()
            .collect())
    }

    pub fn send(&mut self, guild: &GuildId, channel: &ChannelId, text: &str) -> Result<()> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(());
        }
        let gi = self.index(guild)?;
        let ci = live_mut!(self, gi)
            .channels
            .iter()
            .position(|c| &c.id == channel)
            .ok_or_else(|| local("unknown channel"))?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let name = c.me.handle.clone();
                let hidden = c.prepare_exclusions(&state);
                let mentions = c.prepare_mentions(gi, &state, channel, text)?;
                let session_ch = &mut live_channel_mut!(c, gi, ci).session;
                session_ch.exclude = hidden;
                session_ch.mentions = mentions;
                session_ch.thread = c.next_thread.take();
                conn.send_text(
                    session,
                    &c.me,
                    &c.dev,
                    &c.peers,
                    &state,
                    &mut live_channel_mut!(c, gi, ci).session,
                    text,
                    &name,
                )
                .map(|_| ())
            })
        })?;
        self.poll_one(gi).map(|_| ())?;
        self.save()
    }

    /// What a thread says about itself (its name, whether it is private, its members, whether it is put away), if the channel has told this device.
    fn thread_row(&self, guild: &GuildId, channel: &ChannelId, thread: &str) -> Option<(String, StoredSystem)> {
        self.history(guild, channel).iter().find_map(|h| h.system.as_ref().filter(|s| s.kind == "thread" && s.subject == thread).map(|s| (h.sender.clone(), s.clone())))
    }

    /// Writes in a thread. `thread` is the id of the message a public thread hangs from, or of a private thread. The first reply under a
    /// message starts its thread. In a private thread the message is sealed so that only its members can read it.
    pub fn send_in_thread(&mut self, guild: &GuildId, channel: &ChannelId, thread: &str, text: &str) -> Result<()> {
        let held = self.my_permissions_in(guild, channel)?;
        if !held.contains(Permissions::SEND_IN_THREADS) {
            return Err(local("you may not write in threads here"));
        }
        let thread_id: [u8; 16] = unhex(thread)?;
        let me = self.my_sender_id();
        match self.thread_row(guild, channel, thread) {
            Some((owner, s)) => {
                if s.archived && owner != me && !held.contains(Permissions::MANAGE_THREADS) {
                    return Err(local("this thread is put away; its owner can open it again"));
                }
                if s.private {
                    if owner != me && !s.members.contains(&me) {
                        return Err(local("you are not in this thread"));
                    }
                    let members: Vec<String> = s.members.iter().chain(std::iter::once(&owner)).cloned().collect();
                    return self.send_sealed_to(guild, channel, &members, Some(thread_id), text);
                }
            }
            None => {
                let started = self.history(guild, channel).iter().any(|m| m.thread == thread);
                if !started && !held.contains(Permissions::CREATE_PUBLIC_THREADS) {
                    return Err(local("you may not start threads here"));
                }
            }
        }
        self.next_thread = Some(thread_id);
        let sent = self.send(guild, channel, text);
        self.next_thread = None;
        sent
    }

    /// Sends a message only `members` can read (everyone else is left out of its keys).
    fn send_sealed_to(&mut self, guild: &GuildId, channel: &ChannelId, members: &[String], thread: Option<[u8; 16]>, text: &str) -> Result<()> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(());
        }
        let handle = self.me.handle.clone();
        let accounts: Vec<AccountRef> = members.iter().filter_map(|m| Self::peer_from_hex(m).ok()).collect();
        let gi = self.index(guild)?;
        let ci = live_mut!(self, gi).channels.iter().position(|c| &c.id == channel).ok_or_else(|| local("unknown channel"))?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let hex_accounts: Vec<String> = accounts.iter().map(Self::peer_hex).collect();
                let left_out = c.only_exclusions(&state, &hex_accounts, &[])?;
                let session_ch = &mut live_channel_mut!(c, gi, ci).session;
                session_ch.exclude = left_out;
                session_ch.thread = thread;
                conn.send(session, &c.me, &c.dev, &c.peers, &state, &mut live_channel_mut!(c, gi, ci).session, Outgoing::Text { text, name: &handle, reply_to: None }).map(|_| ())
            })
        })?;
        self.poll_one(gi).map(|_| ())?;
        self.save()
    }

    /// Sends a note about a thread (its name, members, whether it is put away): to the whole channel, or, for a private thread, only to
    /// its members.
    #[allow(clippy::too_many_arguments)] // everything a thread note says
    fn send_thread_note(&mut self, guild: &GuildId, channel: &ChannelId, id: &[u8; 16], name: &str, private: bool, archived: bool, members: &[String]) -> Result<()> {
        let flags = u64::from(private) | (u64::from(archived) << 1);
        let body = Obj::new().put(0, "thread").put(1, id.as_slice()).put(2, name).put(3, flags).put(4, Value::Array(members.iter().map(|m| Value::Text(m.clone())).collect())).build();
        if !private {
            return self.send_out(guild, channel, |_| Outgoing::System { body: &body }, "");
        }
        let gi = self.index(guild)?;
        let ci = live_mut!(self, gi).channels.iter().position(|c| &c.id == channel).ok_or_else(|| local("unknown channel"))?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let left_out = c.only_exclusions(&state, members, &[])?;
                live_channel_mut!(c, gi, ci).session.exclude = left_out;
                conn.send(session, &c.me, &c.dev, &c.peers, &state, &mut live_channel_mut!(c, gi, ci).session, Outgoing::System { body: &body }).map(|_| ())
            })
        })?;
        self.poll_one(gi).map(|_| ())?;
        self.save()
    }

    /// Starts a thread with a name. A public one hangs from the message `root`; a private one stands alone and only `members` (and you) can
    /// read it, because what is said in it is sealed to them. Returns the thread's id.
    pub fn create_thread(&mut self, guild: &GuildId, channel: &ChannelId, name: &str, private: bool, members: &[String], root: Option<&str>) -> Result<String> {
        let held = self.my_permissions_in(guild, channel)?;
        let need = if private { Permissions::CREATE_PRIVATE_THREADS } else { Permissions::CREATE_PUBLIC_THREADS };
        if !held.contains(need) {
            return Err(local(if private { "you may not start private threads here" } else { "you may not start threads here" }));
        }
        let name: String = name.trim().chars().take(100).collect();
        if name.is_empty() {
            return Err(local("a thread needs a name"));
        }
        let id: [u8; 16] = match (private, root.filter(|r| !r.is_empty())) {
            (false, Some(r)) => unhex(r)?,
            _ => cryptiom_crypto_suite::random::array().map_err(local)?,
        };
        let me = self.my_sender_id();
        let mut all: Vec<String> = members.iter().filter(|m| **m != me).cloned().collect();
        all.sort();
        all.dedup();
        if private {
            all.push(me);
        }
        self.send_thread_note(guild, channel, &id, &name, private, false, if private { &all } else { &[] })?;
        Ok(hex(&id))
    }

    /// Renames a thread, puts it away or opens it again, or (for a private thread) changes who is in it. Only its owner, or someone who
    /// manages threads, may. Someone added to a private thread reads what is said after that, not what came before.
    pub fn update_thread(&mut self, guild: &GuildId, channel: &ChannelId, thread: &str, name: Option<&str>, archived: Option<bool>, members: Option<&[String]>) -> Result<()> {
        let held = self.my_permissions_in(guild, channel)?;
        let me = self.my_sender_id();
        let (owner, current) = self.thread_row(guild, channel, thread).ok_or_else(|| local("that thread has not been named yet: name it first"))?;
        if owner != me && !held.contains(Permissions::MANAGE_THREADS) {
            return Err(local("only the thread's owner, or someone who manages threads, may change it"));
        }
        let name: String = name.map_or(current.text.clone(), |n| n.trim().chars().take(100).collect());
        if name.is_empty() {
            return Err(local("a thread needs a name"));
        }
        let mut people = members.map_or(current.members.clone(), <[String]>::to_vec);
        if current.private && !people.contains(&owner) {
            people.push(owner);
        }
        people.sort();
        people.dedup();
        let id: [u8; 16] = unhex(thread)?;
        self.send_thread_note(guild, channel, &id, &name, current.private, archived.unwrap_or(current.archived), if current.private { &people } else { &[] })
    }

    /// Asks the channel a question with 2 to 10 options. `ends_in` closes the voting after that long.
    #[allow(clippy::too_many_arguments)] // a question, its options, how it is counted, when it ends, and where it goes
    pub fn send_poll(&mut self, guild: &GuildId, channel: &ChannelId, question: &str, options: &[String], multi: bool, ends_in: Option<std::time::Duration>, thread: Option<&str>) -> Result<()> {
        let question = question.trim();
        let options: Vec<String> = options.iter().map(|o| o.trim().to_owned()).filter(|o| !o.is_empty()).collect();
        if question.is_empty() || question.chars().count() > crate::guild::MAX_POLL_QUESTION {
            return Err(local(format!("a poll's question is 1 to {} characters", crate::guild::MAX_POLL_QUESTION)));
        }
        if !(2..=crate::guild::MAX_POLL_OPTIONS).contains(&options.len()) || options.iter().any(|o| o.chars().count() > crate::guild::MAX_POLL_OPTION) {
            return Err(local(format!("a poll has 2 to {} options of at most {} characters", crate::guild::MAX_POLL_OPTIONS, crate::guild::MAX_POLL_OPTION)));
        }
        if !self.my_permissions_in(guild, channel)?.contains(Permissions::CREATE_POLLS) {
            return Err(local("you may not create polls here"));
        }
        let ends_at = ends_in.map_or(0, |d| UtcMicros::now().as_unix_micros().saturating_add(i64::try_from(d.as_micros()).unwrap_or(i64::MAX)));
        let handle = self.me.handle.clone();
        self.next_thread = thread.filter(|t| !t.is_empty()).map(unhex).transpose()?;
        let sent = self.send_out(guild, channel, |q| Outgoing::Poll { question: q, name: &handle, options: &options, multi, ends_at }, question);
        self.next_thread = None;
        sent
    }

    /// Votes on a poll (your earlier vote on it is replaced; no choices takes your vote back).
    pub fn vote(&mut self, guild: &GuildId, channel: &ChannelId, poll: &str, choices: &[u32]) -> Result<()> {
        let found = self.history(guild, channel).iter().find(|m| m.id == poll).and_then(|m| m.poll.clone()).ok_or_else(|| local("that poll is not here"))?;
        if found.ends_at != 0 && UtcMicros::now().as_unix_micros() > found.ends_at {
            return Err(local("voting on this poll has closed"));
        }
        if choices.iter().any(|c| (*c as usize) >= found.options.len()) || (!found.multi && choices.len() > 1) {
            return Err(local("that is not a choice in this poll"));
        }
        let target: [u8; 16] = unhex(poll)?;
        self.send_out(guild, channel, |_| Outgoing::Vote { target, choices }, "")
    }

    /// Whether you may rename, put away and change the members of anyone's threads in a channel.
    pub fn may_manage_threads(&self, guild: &GuildId, channel: &ChannelId) -> bool {
        self.my_permissions_in(guild, channel).is_ok_and(|p| p.contains(Permissions::MANAGE_THREADS))
    }

    /// What you may do in a channel, by the guild's rules as of the last time they were fetched.
    pub fn my_permissions_in(&self, guild: &GuildId, channel: &ChannelId) -> Result<Permissions> {
        let g = self.guilds.iter().find(|g| g.id == *guild).ok_or_else(|| local("unknown guild"))?;
        let bits = g.admin.channel_permissions.iter().find(|(c, _)| c == channel).map_or(g.admin.my_permissions, |(_, p)| *p);
        Ok(Permissions::from_bits_truncate(bits))
    }

    /// Sends a message that replies to an earlier one (`reply_to` is that message's id).
    pub fn send_reply(
        &mut self,
        guild: &GuildId,
        channel: &ChannelId,
        text: &str,
        reply_to: &str,
    ) -> Result<()> {
        let id: [u8; 16] = unhex(reply_to)?;
        let handle = self.me.handle.clone();
        self.send_out(
            guild,
            channel,
            |t| Outgoing::Text {
                text: t,
                name: &handle,
                reply_to: Some(id),
            },
            text,
        )
    }

    /// Edits one of your own messages.
    pub fn edit(
        &mut self,
        guild: &GuildId,
        channel: &ChannelId,
        message: &str,
        text: &str,
    ) -> Result<()> {
        let id: [u8; 16] = unhex(message)?;
        self.send_out(
            guild,
            channel,
            |t| Outgoing::Edit {
                target: id,
                text: t,
            },
            text,
        )
    }

    /// Adds or removes your reaction on a message.
    pub fn react(
        &mut self,
        guild: &GuildId,
        channel: &ChannelId,
        message: &str,
        emoji: &str,
        add: bool,
    ) -> Result<()> {
        let id: [u8; 16] = unhex(message)?;
        self.send_out(
            guild,
            channel,
            |e| Outgoing::Reaction {
                target: id,
                emoji: e,
                add,
            },
            emoji,
        )
    }

    /// Deletes a message (yours, or anyone's if you can manage messages).
    pub fn delete(&mut self, guild: &GuildId, channel: &ChannelId, message: &str) -> Result<()> {
        let id: [u8; 16] = unhex(message)?;
        self.send_out(guild, channel, |_| Outgoing::Delete { target: id }, "")
    }

    fn send_out<'a>(
        &mut self,
        guild: &GuildId,
        channel: &ChannelId,
        make: impl Fn(&'a str) -> Outgoing<'a>,
        arg: &'a str,
    ) -> Result<()> {
        let gi = self.index(guild)?;
        let ci = live_mut!(self, gi)
            .channels
            .iter()
            .position(|c| &c.id == channel)
            .ok_or_else(|| local("unknown channel"))?;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let hidden = c.prepare_exclusions(&state);
                let mentions = c.prepare_mentions(gi, &state, channel, arg)?;
                let session_ch = &mut live_channel_mut!(c, gi, ci).session;
                session_ch.exclude = hidden;
                session_ch.mentions = mentions;
                session_ch.thread = c.next_thread.take();
                conn.send(
                    session,
                    &c.me,
                    &c.dev,
                    &c.peers,
                    &state,
                    &mut live_channel_mut!(c, gi, ci).session,
                    make(arg),
                )
                .map(|_| ())
            })
        })?;
        self.poll_one(gi).map(|_| ())?;
        self.save()
    }

    /// Encrypts files from disk and sends them to a channel in one message, with an optional caption. Each file says whether it is
    /// marked as a spoiler (`true`), so one message can hold some that are hidden and some that are not. A file is read, encrypted and
    /// uploaded a piece at a time, so it never has to fit in memory.
    pub fn send_files(&mut self, guild: &GuildId, channel: &ChannelId, files: &[(std::path::PathBuf, bool)], caption: &str) -> Result<()> {
        let named: Vec<(std::path::PathBuf, String, bool)> = files.iter().map(|(path, spoiler)| (path.clone(), path.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_owned(), *spoiler)).collect();
        self.send_files_as(guild, channel, &named, caption)
    }

    /// [`Client::send_files`] with the name each file is sent under: `(path, name, spoiler)`. A name is only a name: any folder in it is dropped.
    pub fn send_files_as(&mut self, guild: &GuildId, channel: &ChannelId, files: &[(std::path::PathBuf, String, bool)], caption: &str) -> Result<()> {
        let outgoing = files
            .iter()
            .map(|(path, name, spoiler)| OutgoingFile { name: clean_file_name(name, path), source: FileSource::Path(path.clone()), spoiler: *spoiler })
            .collect();
        self.send_sources(guild, channel, outgoing, caption)
    }

    /// Like [`Client::send_files`], for files that are already in memory as `(name, bytes, spoiler)`: a picture pasted from the clipboard has no
    /// file, and is never written to disk. The bytes are encrypted and uploaded, then dropped.
    pub fn send_attachments(&mut self, guild: &GuildId, channel: &ChannelId, files: Vec<(String, Vec<u8>, bool)>, caption: &str) -> Result<()> {
        let outgoing = files.into_iter().map(|(name, bytes, spoiler)| OutgoingFile { name, source: FileSource::Memory(bytes), spoiler }).collect();
        self.send_sources(guild, channel, outgoing, caption)
    }

    fn send_sources(&mut self, guild: &GuildId, channel: &ChannelId, files: Vec<OutgoingFile>, caption: &str) -> Result<()> {
        if files.is_empty() {
            return Ok(());
        }
        if files.len() > MAX_FILES_PER_MESSAGE {
            return Err(local(format!("a message can carry at most {MAX_FILES_PER_MESSAGE} files")));
        }
        // First pass: learn each file's key and the hash of its ciphertext (its id). Nothing is kept; the file is encrypted again to send it.
        let mut prepared: Vec<(AttachmentRef, cryptiom_attachments::Sealer, FileSource)> = Vec::with_capacity(files.len());
        for f in files {
            let media = media_type_for(&f.name);
            let size = f.source.len().map_err(|e| local(format!("cannot read {}: {e}", f.name)))?;
            let sealer = cryptiom_attachments::Sealer::new(size, cryptiom_attachments::MAX_FILE_BYTES).map_err(|e| {
                local(match e {
                    cryptiom_attachments::AttachmentError::TooLarge => format!("{} is too large (the limit is 1 GB)", f.name),
                    other => other.to_string(),
                })
            })?;
            let id = sealer.id_of(f.source.open().map_err(|e| local(format!("cannot read {}: {e}", f.name)))?).map_err(|e| local(format!("cannot read {}: {e}", f.name)))?;
            let mut reference = sealer.clone().finish(id, media, &f.name);
            reference.spoiler = f.spoiler;
            prepared.push((reference, sealer, f.source));
        }
        let refs: Vec<AttachmentRef> = prepared.iter().map(|(r, _, _)| r.clone()).collect();
        let gi = self.index(guild)?;
        let ci = live_mut!(self, gi)
            .channels
            .iter()
            .position(|c| &c.id == channel)
            .ok_or_else(|| local("unknown channel"))?;
        let handle = self.me.handle.clone();
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
                let hidden = c.prepare_exclusions(&state);
                let chan = &mut live_channel_mut!(c, gi, ci).session;
                chan.exclude = hidden;
                for (file, sealer, source) in &prepared {
                    let mut ciphertext = sealer.reader(source.open().map_err(|e| local(format!("cannot read {}: {e}", file.file_name)))?);
                    conn.upload_attachment_stream(session, chan, &file.id, sealer.ciphertext_len(), &mut ciphertext)?;
                }
                let receipt = conn.send(session, &c.me, &c.dev, &c.peers, &state, chan, Outgoing::File { files: &refs, caption, name: &handle })?;
                for file in &refs {
                    conn.bind_attachment(session, guild, file, &receipt.message_id)?;
                }
                Ok(())
            })
        })?;
        self.poll_one(gi).map(|_| ())?;
        self.save()
    }

    /// The reference of a file attached to a message in this guild.
    fn file_reference(&mut self, guild: &GuildId, file_id: &str) -> Result<(usize, AttachmentRef)> {
        let gi = self.index(guild)?;
        let reference = live_mut!(self, gi)
            .channels
            .iter()
            .flat_map(|c| &c.history)
            .flat_map(|m| &m.files)
            .find(|f| f.id == file_id)
            .map(|f| f.reference.clone())
            .ok_or_else(|| local("unknown file"))?;
        let v = cbor::decode(&reference, cbor::Limits::new(64 * 1024)).map_err(local)?;
        Ok((gi, AttachmentRef::from_value(&v).map_err(local)?))
    }

    /// Makes sure the file's ciphertext is on this computer (downloading it once if not) and says where.
    fn cached_ciphertext(&mut self, guild: &GuildId, file_id: &str) -> Result<(AttachmentRef, std::path::PathBuf)> {
        let (gi, file) = self.file_reference(guild, file_id)?;
        if file.plaintext_size > cryptiom_attachments::MAX_FILE_BYTES {
            return Err(local(format!("{} is larger than the 1 GB a file may be", file.file_name)));
        }
        let dir = crate::filecache::cache_dir();
        let path = dir.join(hex(&file.id));
        if path.is_file() {
            return Ok((file, path));
        }
        crate::filecache::ensure_dir(&dir).map_err(|e| local(format!("cannot make the folder for downloaded files: {e}")))?;
        let part = path.with_extension("part");
        let most = cryptiom_attachments::Sealer::new(file.plaintext_size, u64::MAX).map_err(local)?.ciphertext_len();
        let downloaded = self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, _| {
                // A fresh file each try; a half-finished one is never mistaken for a whole one.
                let out = std::fs::File::create(&part).map_err(|e| local(format!("cannot write {}: {e}", part.display())))?;
                let mut out = crate::filecache::HashingWriter::new(std::io::BufWriter::new(out));
                conn.download_attachment_to(session, guild, &file.id, &mut out, most)?;
                let (mut writer, hash) = out.finish();
                std::io::Write::flush(&mut writer).map_err(|e| local(format!("cannot write {}: {e}", part.display())))?;
                Ok(hash)
            })
        });
        let hash = match downloaded {
            Ok(h) => h,
            Err(e) => {
                let _ = std::fs::remove_file(&part);
                return Err(e);
            }
        };
        if hash != file.id {
            let _ = std::fs::remove_file(&part);
            return Err(ClientError::BadReply("the server sent a file that is not the one in the message".into()));
        }
        std::fs::rename(&part, &path).map_err(|e| local(format!("cannot keep the downloaded file: {e}")))?;
        Ok((file, path))
    }

    /// Downloads (once) and decrypts a file attached to a message in this guild, into memory: for a picture that is about to be shown.
    /// The ciphertext stays on disk; the decrypted bytes never touch it.
    pub fn fetch_file(&mut self, guild: &GuildId, file_id: &str) -> Result<Vec<u8>> {
        let (file, path) = self.cached_ciphertext(guild, file_id)?;
        if file.plaintext_size > MAX_SHOWN_BYTES {
            return Err(local(format!("{} is too large to show here: save it instead", file.file_name)));
        }
        let mut plain = Vec::with_capacity(usize::try_from(file.plaintext_size).unwrap_or(0));
        let source = std::fs::File::open(&path).map_err(|e| local(format!("cannot read the downloaded file: {e}")))?;
        cryptiom_attachments::decrypt_to(&file, std::io::BufReader::new(source), &mut plain).map_err(|e| ClientError::BadReply(format!("the file is damaged: {e}")))?;
        Ok(plain)
    }

    /// Downloads (once) and decrypts a file straight into a new file at `dest`, a piece at a time. This is the one place the decrypted file
    /// is written anywhere, and only because the person asked to save it. Never overwrites.
    pub fn save_file(&mut self, guild: &GuildId, file_id: &str, dest: &std::path::Path) -> Result<()> {
        let (file, path) = self.cached_ciphertext(guild, file_id)?;
        let source = std::fs::File::open(&path).map_err(|e| local(format!("cannot read the downloaded file: {e}")))?;
        let out = std::fs::File::options().write(true).create_new(true).open(dest).map_err(|e| local(format!("could not save: {e}")))?;
        let result = cryptiom_attachments::decrypt_to(&file, std::io::BufReader::new(source), std::io::BufWriter::new(out));
        if let Err(e) = result {
            let _ = std::fs::remove_file(dest);
            return Err(ClientError::BadReply(format!("the file is damaged: {e}")));
        }
        Ok(())
    }

    /// Checks every guild for new channels and messages. Returns what is new.
    pub fn poll(&mut self) -> Result<Vec<Update>> {
        let mut out = Vec::new();
        for gi in self.poll_indices() {
            out.extend(self.poll_one(gi)?);
        }
        if self.last_beat.is_none_or(|t| t.elapsed() >= BEAT) {
            self.beat();
        }
        // Accepted applications become guilds in the list; the next snapshot shows them.
        self.check_applications()?;
        if !out.is_empty() {
            self.save()?;
        }
        Ok(out)
    }

    /// Chooses what to declare to every guild (the client's own choice; the server infers nothing). Sent now.
    pub fn set_status(&mut self, status: Presence) {
        self.status = status;
        self.note_visibility();
        self.beat();
    }

    /// Says whether you are typing in a channel (see `GuildServer::set_typing`). Best effort: typing never blocks anything.
    pub fn set_typing(&mut self, guild: &GuildId, channel: &ChannelId, typing: bool) -> Result<()> {
        let gi = self.index(guild)?;
        self.with_conn(gi, |conn, session, _| conn.set_typing(session, guild, channel, typing))
    }

    /// The names of the other people typing in a channel right now, not counting anyone you have ignored or blocked.
    pub fn typers(&mut self, guild: &GuildId, channel: &ChannelId) -> Result<Vec<String>> {
        let gi = self.index(guild)?;
        let who = self.with_conn(gi, |conn, session, _| conn.typing_in(session, guild, channel))?;
        self.learn_names(&who);
        let mut names: Vec<String> = who
            .iter()
            .map(Self::peer_hex)
            .filter(|a| !self.is_hidden(a))
            .map(|a| self.display_name(&a))
            .collect();
        names.sort_by_key(|n| n.to_lowercase());
        Ok(names)
    }

    /// True once after a refresh changed who is online or how.
    pub fn take_presence_changed(&mut self) -> bool {
        std::mem::take(&mut self.presence_changed)
    }

    pub fn status(&self) -> Presence {
        self.status
    }

    /// The card you show others, and your avatar picture if you have one.
    pub fn my_card(&self) -> (crate::card::Card, Option<Vec<u8>>) {
        (
            self.profile.card.card.clone(),
            self.profile.card.avatar.clone(),
        )
    }

    /// Changes what you show others: the card fields, and (with `Some`) the avatar picture's file contents or (with
    /// `Some(empty)`) removing it. Saved in your profile and published to every server at the next beat.
    pub fn set_my_card(&mut self, card: crate::card::Card, avatar: Option<Vec<u8>>) -> Result<()> {
        card.check()?;
        let avatar = match avatar {
            Some(a) if a.is_empty() => Some(None),
            Some(a) => {
                if a.len() > crate::card::MAX_AVATAR {
                    return Err(local(format!(
                        "that picture is {} KiB; avatars may be at most {} KiB",
                        a.len() / 1024,
                        crate::card::MAX_AVATAR / 1024
                    )));
                }
                if !crate::card::looks_like_image(&a) {
                    return Err(local("that file is not a PNG, JPEG, GIF or WebP picture"));
                }
                Some(Some(a))
            }
            None => None,
        };
        self.profile.card.card = card;
        let avatar_change = avatar.clone();
        if let Some(a) = avatar {
            self.profile.card.avatar = a;
        }
        self.cards.dirty = true;
        self.save()?;
        // The realm keeps a copy of the picture, so people can still get it when the servers' own copies are gone (they are held
        // in memory) and this computer is off.
        if let Some(a) = avatar_change {
            let outcome = self
                .fresh_access()
                .and_then(|access| self.ident.put_avatar(&access, a.as_deref()));
            if let Err(e) = outcome {
                self.note(format!("Your profile was saved, but your realm could not keep a copy of the picture ({}).", e.user_message()));
            }
        }
        self.beat();
        Ok(())
    }

    /// An avatar picture by its id (hex hash), once fetched.
    pub fn avatar_bytes(&self, id: &str) -> Option<&[u8]> {
        if let Some(mine) = &self.profile.card.avatar
            && crate::card::avatar_hash(mine)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
                == id
        {
            return Some(mine.as_slice());
        }
        self.cards.avatars.get(id).map(Vec::as_slice)
    }

    /// Avatars that arrived since the last call, by id, for the interface to load.
    pub fn take_new_avatars(&mut self) -> Vec<String> {
        std::mem::take(&mut self.cards.fresh_avatars)
    }

    /// The avatar id of anyone whose card we have verified (or ourselves), as hex of the picture's hash.
    pub fn avatar_id_of(&self, account: &str) -> Option<String> {
        if account == self.my_sender_id() {
            return self.my_avatar_id();
        }
        self.cards
            .seen
            .get(account)
            .and_then(|(v, _)| v.avatar.clone())
    }

    /// Your own avatar's id, if you have one.
    pub fn my_avatar_id(&self) -> Option<String> {
        self.profile.card.avatar.as_deref().map(|a| {
            crate::card::avatar_hash(a)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        })
    }

    /// Tells every guild we are going offline. Call when the app closes; if it is not called the declaration just expires.
    pub fn go_offline(&mut self) {
        let ids: Vec<GuildId> = self.guilds.iter().map(|g| g.id).collect();
        for (gi, guild) in ids.into_iter().enumerate() {
            let _ = self.with_conn(gi, |conn, session, _| {
                conn.set_presence(session, &guild, None)
            });
        }
    }

    /// Sends our status to every guild and learns who else is online. Best effort: a guild that does not answer
    /// keeps its last known list until the next beat.
    fn beat(&mut self) {
        self.last_beat = Some(Instant::now());
        let status = self.status;
        // Presence and cards are shared with the guilds on screen only: declaring them to every guild is thousands of calls every 15 seconds.
        for gi in self.watched_indices() {
            let Some(guild) = self.guilds.get(gi).map(|g| g.id) else { continue };
            let seen = self.with_conn(gi, |conn, session, _| {
                conn.set_presence(
                    session,
                    &guild,
                    Some(status).filter(|s| *s != Presence::Invisible),
                )?;
                conn.presence(session, &guild)
            });
            if let Ok(list) = seen {
                let map: std::collections::BTreeMap<String, Presence> =
                    list.iter().map(|(a, p)| (Self::peer_hex(a), *p)).collect();
                let Some(g) = self.guilds.get_mut(gi) else {
                    continue;
                };
                for m in &mut g.admin.members {
                    m.status = map.get(&m.account).copied();
                }
                self.presence_changed |= g.presence != map;
                g.presence = map;
            }
            self.exchange_cards(gi, guild);
        }
    }

    /// Publishes our card to one guild (when it changed or the guild is new to us), then reads everyone's, checks each against its
    /// author's key log, and fetches the pictures we do not have yet. Best effort, like presence.
    fn exchange_cards(&mut self, gi: usize, guild: GuildId) {
        let me_hex = self.my_sender_id();
        if self.cards.dirty || !self.cards.published_to.contains(guild.as_bytes()) {
            let (card, avatar) = (
                self.profile.card.card.clone(),
                self.profile.card.avatar.clone(),
            );
            let hash = avatar.as_deref().map(crate::card::avatar_hash);
            let signed = card.sign(
                hash,
                UtcMicros::now().as_unix_micros(),
                &self.me.device,
                &self.me.device_id(),
            );
            if self
                .with_conn(gi, |conn, session, _| {
                    conn.set_profile(session, &guild, &signed, avatar.as_deref())
                })
                .is_ok()
            {
                self.cards.published_to.insert(*guild.as_bytes());
            }
        }
        let Ok(list) = self.with_conn(gi, |conn, session, _| conn.profiles(session, &guild)) else {
            return;
        };
        let unknown: Vec<AccountRef> = list
            .iter()
            .map(|(a, _)| *a)
            .filter(|a| !self.peers.knows(a))
            .collect();
        if !unknown.is_empty() {
            let _ = self.peers.refresh(&mut self.ident, unknown);
        }
        let mut wanted: Vec<(AccountRef, String)> = vec![];
        for (who, bytes) in list {
            let hex_id = Self::peer_hex(&who);
            if hex_id == me_hex {
                continue;
            }
            // Their key log may not be cached yet; it is fetched when their messages are read, and the card is checked again next beat.
            let Some((card, avatar, sent_at)) = crate::card::Card::open(&bytes, &who, &self.peers)
            else {
                continue;
            };
            if self
                .cards
                .seen
                .get(&hex_id)
                .is_some_and(|(_, at)| *at >= sent_at)
            {
                continue;
            }
            let avatar = avatar.map(|h| h.iter().map(|b| format!("{b:02x}")).collect::<String>());
            if let Some(a) = &avatar
                && !self.cards.avatars.contains_key(a)
            {
                wanted.push((who, a.clone()));
            }
            self.cards.seen.insert(
                hex_id.clone(),
                (crate::card::CardView { card, avatar }, sent_at),
            );
            self.presence_changed = true;
        }
        for (who, id) in wanted.into_iter().take(6) {
            // The server's copy first; for someone of our own realm, the realm's copy if the server has none.
            let from_server =
                self.with_conn(gi, |conn, session, _| conn.avatar(session, &guild, &who));
            let fetched = match from_server {
                Ok(b) => Ok(b),
                Err(e) if who.issuer == self.me.account.issuer => self
                    .fresh_access()
                    .and_then(|access| self.ident.avatar_of(&access, &who))
                    .map_err(|_| e),
                Err(e) => Err(e),
            };
            if let Ok(bytes) = fetched
                && bytes.len() <= crate::card::MAX_AVATAR
                && crate::card::avatar_hash(&bytes)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
                    == id
            {
                self.cards.avatars.insert(id.clone(), bytes);
                self.cards.fresh_avatars.push(id);
            }
        }
        if self.cards.dirty && gi + 1 == self.guilds.len() {
            self.cards.dirty = false;
        }
    }

    fn poll_one(&mut self, gi: usize) -> Result<Vec<Update>> {
        match self.poll_guild(gi) {
            // The server says, in so many words, that this account is not in the guild (it was removed, or banned): that, and only that, ends what this device holds from
            // it, because it destroys the keys and the history for good. Every other refusal (a channel one may not read, a call one may not join, a server that could
            // not answer just now, rate limiting) is an error to report and try again, never a removal. The server's word is checked against the log it keeps,
            // which this device verifies for itself, before anything is destroyed.
            Err(e @ ClientError::Server {
                code: ErrorCode::NotAMember | ErrorCode::Banned,
                ..
            }) => match self.membership_gone(gi) {
                Some(banned) => {
                    tracing::warn!(error = %e, banned, "this account is no longer in the guild: removing it from this device");
                    self.purge_guild(gi, banned)?;
                    Ok(vec![])
                }
                None => {
                    tracing::warn!(error = %e, "the server said this account is not in the guild, but its log says it is: the guild was kept");
                    Err(e)
                }
            },
            other => other,
        }
    }

    /// Whether the guild's log, fetched now and verified here, says this account is no longer in the guild: `Some(true)` if it is banned, `Some(false)` if it is simply
    /// not a member, `None` if it is a member (or the log could not be had: no network, a server that could not answer). Not being able to ask is never "gone".
    fn membership_gone(&mut self, gi: usize) -> Option<bool> {
        let guild = self.guilds.get(gi)?.id;
        let answer = self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
                let (state, _) = conn.state_with_log(session, &guild, &mut c.ident, &mut c.peers)?;
                Ok((state.is_member(&c.me.account), state.is_banned(&c.me.account)))
            })
        });
        match answer {
            Ok((false, banned)) => Some(banned),
            _ => None,
        }
    }

    /// This device lost access to a guild. Everything that came from that access is destroyed now: the call, the
    /// key groups and epoch secrets of every channel, the message history, the cached keys of other people, and
    /// the saved profile is rewritten without any of it. The person is told.
    fn purge_guild(&mut self, gi: usize, banned: bool) -> Result<()> {
        let g = self.guilds.remove(gi);
        if self.call.as_ref().is_some_and(|c| c.guild == g.id)
            && let Some(c) = self.call.take()
        {
            c.handle.stop();
        }
        for ch in &g.channels {
            let _ = self.dev.forget_group(ch.id);
        }
        let name = if g.name.is_empty() { "that server" } else { &g.name };
        self.notices.push(if banned {
            format!("You were banned from {name}. Its messages and keys were removed from this device.")
        } else {
            format!("You are no longer in {name}. Its messages and keys were removed from this device.")
        });
        // Secret types zeroize as they drop; the history and the rest go with the guild entry.
        drop(g);
        self.peers = PeerKeys::default();
        let still_known: std::collections::HashSet<String> = self
            .guilds
            .iter()
            .flat_map(|g| {
                g.channels
                    .iter()
                    .flat_map(|c| c.history.iter().map(|m| m.sender.clone()))
            })
            .chain(self.dms.iter().map(|d| d.peer.clone()))
            .collect();
        self.names.retain(|k, _| still_known.contains(k));
        self.save()
    }

    /// Compares the server's log with the one seen before. A server restored from an older backup shows a shorter
    /// log: events this device signed are sent back to it, and the rest are reported. A log that disagrees with the
    /// earlier one is reported as a danger, and the earlier one is kept so the disagreement stays visible.
    fn check_history(
        &mut self,
        gi: usize,
        log: &[cryptiom_guild_state::GuildEvent],
        conn: &mut GuildServer<PinnedTls>,
        session: &GuildSession,
    ) -> Result<()> {
        use crate::guild::{LogCheck, compare_logs};
        let guild = live_mut!(self, gi).id;
        let before = live_mut!(self, gi).warning.clone();
        match compare_logs(&live_mut!(self, gi).known_log, log) {
            LogCheck::Consistent => {
                if log.len() > live_mut!(self, gi).known_log.len() {
                    live_mut!(self, gi).known_log = log.to_vec();
                    let _ = self.save();
                }
                live_mut!(self, gi).warning = None;
                if before.is_some() {
                    self.notices.push(format!(
                        "{} has its full history again.",
                        live_mut!(self, gi).name
                    ));
                }
            }
            LogCheck::Behind { missing } => {
                let known = live_mut!(self, gi).known_log.clone();
                let (mut next, mut sent) = (log.len(), 0);
                while let Some(ev) = known.get(next) {
                    if ev.author != self.me.account
                        || ev.device != self.me.device_id()
                        || conn.resubmit_event(session, &guild, ev).is_err()
                    {
                        break;
                    }
                    next += 1;
                    sent += 1;
                }
                let left = known.len() - next;
                live_mut!(self, gi).warning = (left > 0).then(|| format!("This server lost {left} recent change{} to this community, probably because it was restored from an older backup. {sent} {} sent back from this device; the rest need the people who made them to open the app. Until then, be careful with recent role, ban and invite changes.", if left == 1 { "" } else { "s" }, if sent == 1 { "was" } else { "were" }));
                if sent > 0 {
                    self.notices.push(format!(
                        "{} lost {missing} change{} after a restore; {sent} from you {} restored.",
                        live_mut!(self, gi).name,
                        if missing == 1 { "" } else { "s" },
                        if sent == 1 { "was" } else { "were" }
                    ));
                }
            }
            LogCheck::Fork { at } => {
                live_mut!(self, gi).warning = Some(format!(
                    "DANGER: this server's history differs from what you saw before, starting at event {at}. It may have been restored and then changed, or it may be lying. Do not trust new changes here until the owner confirms."
                ));
            }
        }
        if live_mut!(self, gi).warning != before
            && let Some(w) = live_mut!(self, gi).warning.clone()
        {
            self.notices.push(w);
        }
        Ok(())
    }

    fn poll_guild(&mut self, gi: usize) -> Result<Vec<Update>> {
        let guild = live_mut!(self, gi).id;
        self.with_retry(gi, |c| {
            c.with_conn(gi, |conn, session, c| {
            let (state, log) = conn.state_with_log(session, &guild, &mut c.ident, &mut c.peers)?;
            c.check_history(gi, &log, conn, session)?;
            // Not a member any more (removed or banned): the guild log is readable, so this is seen at once, before
            // any other request is refused.
            if !state.is_member(&c.me.account) {
                let (code, message) = if state.is_banned(&c.me.account) { (ErrorCode::Banned, "banned from this guild") } else { (ErrorCode::NotAMember, "no longer a member of this guild") };
                return Err(ClientError::Server { status: 403, code, message: message.into() });
            }
            c.refresh_admin(gi, &state)?;
            // A channel whose keys were rotated away from this device while it is still a member (an interrupted
            // removal of someone else, or a rotation aimed at a different device) is joined again.
            for ci in 0..live_mut!(c, gi).channels.len() {
                // Wait out a removal that may still be in progress before rejoining.
                if !live_channel_mut!(c, gi, ci).session.is_removed() || live_channel_mut!(c, gi, ci).session.removed_for() < c.rejoin_grace {
                    continue;
                }
                let Some(seq) = admission_of(&state, &c.me.account) else { continue };
                let id = live_channel_mut!(c, gi, ci).id;
                if let Ok(mut fresh) = conn.join_channel(session, &c.me, &c.dev, &c.peers, &state, id, seq) {
                    fresh.continue_from(&live_channel_mut!(c, gi, ci).session);
                    live_channel_mut!(c, gi, ci).session = fresh;
                }
            }
            // Channels created since we last looked.
            let known: Vec<ChannelId> = live_mut!(c, gi).channels.iter().map(|ch| ch.id).collect();
            let my_admission = admission_of(&state, &c.me.account);
            let mut state = state;
            let new: Vec<(ChannelId, String, bool)> = state.channels().filter(|ch| (ch.kind.carries_messages() || ch.kind.is_voice()) && !known.contains(&ch.id)).map(|ch| (ch.id, meta_name(&ch.meta), ch.kind.is_voice())).collect();
            for (id, name, voice) in new {
                let Some(seq) = my_admission else { continue };
                match conn.join_channel(session, &c.me, &c.dev, &c.peers, &state, id, seq) {
                    Ok(s) => {
                        live_mut!(c, gi).channels.push(LiveChannel { id, name, voice, roster: vec![], session: s, history: vec![], keyed: None });
                        state = conn.state(session, &guild, &mut c.ident, &mut c.peers)?;
                    }
                    // Say why rather than leaving a channel silently missing; the next poll tries again.
                    Err(e) => tracing::warn!(error = %e, channel = %name, "could not join a channel yet"),
                }
            }
            live_mut!(c, gi).name = meta_name(state.meta());
            let mut updates = Vec::new();
            for ci in 0..live_mut!(c, gi).channels.len() {
                if live_channel_mut!(c, gi, ci).voice {
                    c.voice_upkeep(gi, ci, &state, conn, session)?;
                    continue;
                }
                if live_channel_mut!(c, gi, ci).session.is_removed() {
                    continue;
                }
                let chan = &mut live_channel_mut!(c, gi, ci);
                let msgs = conn.read(session, &c.dev, &c.me, &c.peers, &state, &mut chan.session)?;
                // A computer whose certificate was revoked (lost, or replaced by a recovery) must not stay in the key group:
                // it still holds the keys, and its leaf stops anyone new from joining by external commit. Whoever notices
                // takes it out; if two do at once, the second simply finds it gone.
                let stale: Vec<cryptiom_core::DeviceId> = live_channel!(c, gi, ci).session.keyed_certs().unwrap_or_default().iter().filter(|cert| c.peers.log_of(&cert.account).is_some_and(|l| l.revoked_at(&cert.device_id).is_some())).map(|cert| cert.device_id).collect();
                for device in stale {
                    if let Err(e) = conn.remove_device_from_channel(session, &c.me, &c.dev, &c.peers, &state, &mut live_channel_mut!(c, gi, ci).session, &device) {
                        tracing::debug!(error = %e, "could not remove a revoked computer from a channel's keys yet");
                    }
                }
                // After the read, which applies any new key-group commits, so this is the group as it is now.
                let report = c.keyed_report(&state, live_channel!(c, gi, ci));
                let chan = &mut live_channel_mut!(c, gi, ci);
                chan.keyed = report;
                let mut fresh: Vec<StoredMessage> = Vec::new();
                // Webhook posts are plain and separately numbered; a server without them just has nothing to give.
                let seen = chan.history.iter().filter(|h| h.webhook).map(|h| h.seq).max().unwrap_or(0);
                if let Ok(posts) = conn.webhook_posts(session, &guild, &chan.id, seen) {
                    for p in posts {
                        let name = state.webhook(&p.webhook).map(|w| w.webhook.name.clone()).unwrap_or_default();
                        let row = StoredMessage { seq: p.seq, id: format!("webhook-{}-{}", hex(&p.webhook), p.seq), sender: format!("webhook:{}", hex(&p.webhook)), name, text: p.text, at: p.at.as_unix_micros(), readable: true, webhook: true, ..Default::default() };
                        chan.history.push(row.clone());
                        fresh.push(row);
                    }
                }
                if msgs.is_empty() && fresh.is_empty() {
                    continue;
                }
                let mut changed = false;
                let channel_id = chan.id;
                for m in msgs {
                    let sender = hex(&[m.sender.issuer.as_bytes().as_slice(), m.sender.subject.as_bytes().as_slice()].concat());
                    match m.kind {
                        MessageKind::Text if m.thread.as_deref().is_some_and(|t| !thread_allows(&chan.history, t, &sender, state.permissions_in(&m.sender, &channel_id))) => {
                            // From someone who may not write in that thread: not shown (it is not stored either).
                        }
                        MessageKind::Poll { options, multi, ends_at } => {
                            if state.permissions_in(&m.sender, &channel_id).contains(Permissions::CREATE_POLLS) {
                                let row = StoredMessage { seq: m.channel_seq, id: m.id, sender, name: m.name, text: m.text, at: m.accepted_at.as_unix_micros(), readable: true, sealing: m.sealing.to_u8(), thread: m.thread.unwrap_or_default(), poll: Some(StoredPoll { options, multi, ends_at }), ..Default::default() };
                                chan.history.push(row.clone());
                                fresh.push(row);
                            }
                        }
                        MessageKind::System { body } => {
                            let kind = body.get(0).and_then(Value::as_text).unwrap_or_default().to_owned();
                            let subject: Option<[u8; 16]> = body.get(1).and_then(Value::as_bytes).and_then(|b| b.try_into().ok());
                            let text = body.get(2).and_then(Value::as_text).unwrap_or_default().chars().take(400).collect::<String>();
                            if kind == "thread"
                                && let Some(id) = subject
                            {
                                let held = state.permissions_in(&m.sender, &channel_id);
                                let thread = hex(&id);
                                let flags = body.get(3).and_then(Value::as_u64).unwrap_or(0);
                                let members: Vec<String> = match body.get(4) {
                                    Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_text().map(str::to_owned)).take(100).collect(),
                                    _ => Vec::new(),
                                };
                                let existing = chan.history.iter().position(|h| h.system.as_ref().is_some_and(|s| s.kind == "thread" && s.subject == thread));
                                let name: String = text.chars().take(100).collect();
                                match existing {
                                    // Only the one who made a thread, or someone who manages threads, changes it. Whether it is private never changes.
                                    Some(i) => {
                                        let owner = chan.history.get(i).is_some_and(|h| h.sender == sender);
                                        if (owner || held.contains(Permissions::MANAGE_THREADS))
                                            && let Some(row) = chan.history.get_mut(i)
                                            && let Some(s) = row.system.as_mut()
                                        {
                                            s.text = name;
                                            s.archived = flags & 2 != 0;
                                            if s.private {
                                                s.members = members;
                                            }
                                        }
                                    }
                                    None => {
                                        let private = flags & 1 != 0;
                                        // A thread that hangs from a message is its writer's to name, unless someone manages threads.
                                        let root_ok = chan.history.iter().find(|h| h.id == thread).is_none_or(|root| root.sender == sender || held.contains(Permissions::MANAGE_THREADS));
                                        if root_ok && held.contains(if private { Permissions::CREATE_PRIVATE_THREADS } else { Permissions::CREATE_PUBLIC_THREADS }) && !name.trim().is_empty() {
                                            chan.history.push(StoredMessage { seq: m.channel_seq, id: m.id, sender, at: m.accepted_at.as_unix_micros(), readable: true, system: Some(StoredSystem { kind, subject: thread, text: name, members: if private { members } else { Vec::new() }, private, archived: flags & 2 != 0 }), ..Default::default() });
                                        }
                                    }
                                }
                            } else if kind == "event_place"
                                && let Some(id) = subject
                                && let Some((_, creator)) = state.events().into_iter().find(|(e, _)| e.id == id)
                                && (*creator == m.sender || state.permissions_in(&m.sender, &channel_id).contains(Permissions::MANAGE_EVENTS))
                            {
                                let subject = hex(&id);
                                match chan.history.iter_mut().find(|h| h.system.as_ref().is_some_and(|s| s.kind == "event_place" && s.subject == subject)) {
                                    Some(row) => row.system = Some(StoredSystem { kind, subject, text, ..Default::default() }),
                                    None => chan.history.push(StoredMessage { seq: m.channel_seq, id: m.id, sender, at: m.accepted_at.as_unix_micros(), readable: true, system: Some(StoredSystem { kind, subject, text, ..Default::default() }), ..Default::default() }),
                                }
                            }
                            changed = true;
                        }
                        MessageKind::Vote { target, choices } => {
                            let at = m.accepted_at.as_unix_micros();
                            if let Some(t) = chan.history.iter_mut().find(|h| h.id == target)
                                && let Some(p) = t.poll.clone()
                                && (p.ends_at == 0 || at <= p.ends_at)
                                && choices.iter().all(|c| (*c as usize) < p.options.len())
                                && (p.multi || choices.len() <= 1)
                            {
                                t.votes.retain(|v| v.by != sender);
                                let mut seen = Vec::new();
                                for c in choices {
                                    if !seen.contains(&c) {
                                        seen.push(c);
                                    }
                                }
                                if !seen.is_empty() {
                                    t.votes.push(StoredVote { by: sender, choices: seen });
                                }
                            }
                            changed = true;
                        }
                        MessageKind::Text => {
                            let row = StoredMessage { seq: m.channel_seq, id: m.id, sender, name: m.name, text: if m.readable { m.text } else { String::new() }, at: m.accepted_at.as_unix_micros(), readable: m.readable, sealing: m.sealing.to_u8(), mentions_you: m.mentions_you, mentions: m.mentions, msg_key: m.msg_key.map(|k| k.to_vec()).unwrap_or_default(), inner_key: m.inner_key.map(|k| k.to_vec()).unwrap_or_default(), reply_to: m.reply_to.unwrap_or_default(), thread: m.thread.unwrap_or_default(), files: m.files.iter().map(|f| StoredFile { id: hex(&f.id), name: f.file_name.clone(), media_type: f.media_type.clone(), size: f.plaintext_size, reference: cbor::encode(&f.to_value()).unwrap_or_default(), spoiler: f.spoiler }).collect(), ..Default::default() };
                            chan.history.push(row.clone());
                            fresh.push(row);
                        }
                        MessageKind::Edit { target } => {
                            // Only the author can edit their own message.
                            if let Some(t) = chan.history.iter_mut().find(|h| h.id == target && h.sender == sender && !h.deleted) {
                                t.text = m.text;
                                t.edited = true;
                            }
                            changed = true;
                        }
                        MessageKind::Reaction { target, emoji, add } => {
                            if let Some(t) = chan.history.iter_mut().find(|h| h.id == target) {
                                match t.reactions.iter_mut().find(|r| r.emoji == emoji) {
                                    Some(r) => {
                                        if add && !r.by.contains(&sender) {
                                            r.by.push(sender);
                                        } else if !add {
                                            r.by.retain(|b| b != &sender);
                                        }
                                    }
                                    None if add => t.reactions.push(StoredReaction { emoji, by: vec![sender] }),
                                    None => {}
                                }
                                // A reaction nobody holds any more is dropped.
                                t.reactions.retain(|r| !r.by.is_empty());
                            }
                            changed = true;
                        }
                        MessageKind::Delete { target } => {
                            // A tombstone comes from the server itself (which checked permission); an explicit
                            // delete is honoured for the author or for someone who can manage messages.
                            let by_unknown = m.sender.issuer.as_bytes() == &[0; 16];
                            let allowed = |author: &str| by_unknown || author == sender || state.permissions_in(&m.sender, &channel_id).contains(Permissions::MANAGE_MESSAGES);
                            if let Some(t) = chan.history.iter_mut().find(|h| h.id == target && allowed(&h.sender)) {
                                t.deleted = true;
                                t.text.clear();
                                t.reactions.clear();
                                // The files go with the message, including the ciphertext kept on this computer.
                                for f in t.files.drain(..) {
                                    let _ = std::fs::remove_file(crate::filecache::cache_dir().join(&f.id));
                                }
                            }
                            changed = true;
                        }
                    }
                }
                if fresh.is_empty() && !changed {
                    continue;
                }
                let stored = fresh;
                updates.push(Update { guild, channel: chan.id, messages: stored });
            }
            Ok(updates)
            })
        })
    }
}

#[cfg(test)]
mod address_tests {
    use super::*;
    use cryptiom_crypto_suite::sign::SigningKey;

    fn entry(version: u64, content: &str) -> cryptiom_account_vault::VaultEntry {
        cryptiom_account_vault::VaultEntry::seal(
            &[7; 32],
            &SigningKey::generate().unwrap(),
            GUILD_LIST_ENTRY,
            version,
            &Value::Text(content.into()),
        )
        .unwrap()
    }

    #[test]
    fn vault_pins_migrate_from_profiles_without_them_and_advance() {
        let mut profile = Profile::default();
        let first = entry(1, "first");
        assert!(pin_vault_entry(&mut profile, &first).unwrap());
        assert_eq!(
            vault_pin(&profile, &GUILD_LIST_ENTRY).unwrap(),
            Some((1, vault_entry_head(&first)))
        );

        let next = entry(2, "next");
        assert!(pin_vault_entry(&mut profile, &next).unwrap());
        assert_eq!(
            vault_pin(&profile, &GUILD_LIST_ENTRY).unwrap(),
            Some((2, vault_entry_head(&next)))
        );
    }

    #[test]
    fn vault_pins_reject_rollback_and_same_version_equivocation() {
        let mut profile = Profile::default();
        let current = entry(2, "current");
        pin_vault_entry(&mut profile, &current).unwrap();

        assert!(
            pin_vault_entry(&mut profile, &entry(1, "old"))
                .unwrap_err()
                .to_string()
                .contains("older")
        );
        assert!(
            pin_vault_entry(&mut profile, &entry(2, "different"))
                .unwrap_err()
                .to_string()
                .contains("different")
        );
    }

    #[test]
    fn damaged_vault_pins_fail_closed_without_affecting_safety_records() {
        let mut profile = Profile {
            verified: vec![("a-real-safety-record".into(), "number".into())],
            ..Default::default()
        };
        profile
            .verified
            .push((vault_pin_key(&GUILD_LIST_ENTRY), "not-a-pin".into()));
        assert!(vault_pin(&profile, &GUILD_LIST_ENTRY).is_err());
        assert_eq!(
            profile.verified[0],
            ("a-real-safety-record".into(), "number".into())
        );
    }

    #[test]
    fn the_relay_address_follows_the_host_that_was_reached() {
        let list = "192.168.1.10:7500,127.0.0.1:7500";
        assert_eq!(
            pick_relay(list, Some("127.0.0.1")).unwrap().to_string(),
            "127.0.0.1:7500"
        );
        assert_eq!(
            pick_relay(list, Some("192.168.1.10")).unwrap().to_string(),
            "192.168.1.10:7500"
        );
        assert_eq!(
            pick_relay(list, None).unwrap().to_string(),
            "192.168.1.10:7500",
            "no preference: the first"
        );
        assert_eq!(
            pick_relay(list, Some("elsewhere")).unwrap().to_string(),
            "192.168.1.10:7500"
        );
        assert!(pick_relay("", None).is_none());
    }
}

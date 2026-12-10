//! Talking to a Guild Server: login (RFC 0001 section 8.3), guilds, invites, channels and encrypted messages.
//!
//! Keys for a channel come from its MLS group. The first member creates the group; everyone else joins by
//! external commit citing their admission (RFC 0001 section 9.4), so nobody has to be online. Each epoch has
//! its own channel epoch secret; this device keeps the ones it was a member for, and cannot read messages
//! from before it joined.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use cryptiom_attachments::AttachmentRef;
use cryptiom_core::{AccountRef, ChannelId, DeviceId, ErrorCode, GuildId, Head, InstallationId, IssuerId, MessageId, SubjectId, UtcMicros};
use cryptiom_crypto_suite::SuiteId;
use cryptiom_crypto_suite::sign::{Signature, VerifyingKey};
use cryptiom_group_keys::ces::ChannelEpochSecret;
use cryptiom_group_keys::epoch::{ChannelEpochRecord, Recipients, ShardTarget};
use cryptiom_group_keys::mls::{MlsChannel, MlsDevice};
use cryptiom_group_keys::ratchet::{ReceiverChain, SenderChain};
use cryptiom_guild_state::{EventBody, GuildEvent, GuildState, Permissions, Webhook, WebhookId};
use cryptiom_invites::{Invite, InviteId, NewInvite, ParsedLink};
use cryptiom_messaging::{EncryptedEnvelope, Header, Inner, InnerKind, KeyRef, Receipt, SecurityMode, SignOnlyEnvelope, VisibleKind, peek_header};
use cryptiom_server_trust::{installation_id, verify_proof};
use cryptiom_sessions::{AccessAssertion, sign_guild_login};
use cryptiom_wire::{Obj, Reader, Value, cbor};

use crate::identity::{DeviceIdentity, IdentityServer, check};
use crate::peers::PeerKeys;
use crate::transport::{Response, Transport};
use crate::{ClientError, Result};

/// A guild login: the bearer token for this Guild Server.
#[derive(Clone, Debug)]
pub struct GuildSession {
    pub token: String,
}

/// The status a person declares. The client says it; nothing is inferred from activity by the server.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Presence {
    #[default]
    Online,
    Idle,
    DoNotDisturb,
    /// Shows as offline to everyone: the client declares nothing.
    Invisible,
}

impl Presence {
    fn code(self) -> Option<u64> {
        match self {
            Self::Online => Some(0),
            Self::Idle => Some(1),
            Self::DoNotDisturb => Some(2),
            Self::Invisible => None,
        }
    }

    fn from_code(c: u64) -> Option<Self> {
        Some(match c {
            0 => Self::Online,
            1 => Self::Idle,
            2 => Self::DoNotDisturb,
            _ => return None,
        })
    }
}

pub use cryptiom_constants::frontend::client::guild::NEVER_EXPIRES;

/// What someone choosing the options of a new invite decides, as on Discord.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InviteSettings {
    /// `None` never expires.
    pub expires_in: Option<Duration>,
    /// 0 is unlimited.
    pub max_uses: u64,
    /// People who use the link apply and wait for someone to let them in.
    pub requires_approval: bool,
    /// A role everyone who joins through the link gets (one the creator may hand out).
    pub role: Option<[u8; 16]>,
}

impl Default for InviteSettings {
    /// A week, no use limit, no approval: Discord's default.
    fn default() -> Self {
        Self { expires_in: Some(Duration::from_secs(7 * 86_400)), max_uses: 0, requires_approval: false, role: None }
    }
}

pub struct GuildServer<T: Transport> {
    t: T,
    pinned: VerifyingKey,
    verified_epoch: Option<u64>,
    pub installation: InstallationId,
    /// Single-use, tied to this connection: the login must be made on the connection that fetched it.
    nonce: [u8; 32],
    /// The realms this server trusts, fetched once per connection.
    realm_cache: Option<Vec<(cryptiom_core::IssuerId, VerifyingKey)>>,
}

/// What a message does when it arrives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageKind {
    Text,
    /// Replaces the text of an earlier message by the same sender.
    Edit { target: String },
    Reaction { target: String, emoji: String, add: bool },
    /// Removes a message: by its author, or by someone allowed to manage messages.
    Delete { target: String },
    /// A question with options to vote on; the question is the message's text.
    Poll { options: Vec<String>, multi: bool, ends_at: i64 },
    /// A note between the channel's members that is not a message: what is in it says what it is (see `StoredSystem`).
    System { body: Value },
    /// Someone's vote on a poll: the options they picked (replacing any earlier vote of theirs).
    Vote { target: String, choices: Vec<u32> },
}

pub use cryptiom_constants::frontend::client::guild::MAX_POLL_QUESTION;
pub use cryptiom_constants::frontend::client::guild::MAX_POLL_OPTION;
pub use cryptiom_constants::frontend::client::guild::MAX_POLL_OPTIONS;

/// Something to send into a channel.
pub enum Outgoing<'a> {
    Text { text: &'a str, name: &'a str, reply_to: Option<[u8; 16]> },
    Edit { target: [u8; 16], text: &'a str },
    Reaction { target: [u8; 16], emoji: &'a str, add: bool },
    Delete { target: [u8; 16] },
    /// A text message that is signed but not encrypted: the server can read it (RFC 0001 section 11.3).
    Plain { text: &'a str, name: &'a str, reply_to: Option<[u8; 16]> },
    /// A poll: a question and its options. `ends_at` is Unix microseconds, 0 for never.
    Poll { question: &'a str, name: &'a str, options: &'a [String], multi: bool, ends_at: i64 },
    /// A vote on a poll.
    Vote { target: [u8; 16], choices: &'a [u32] },
    /// A note between the channel's members (an event's place, a thread's name), encrypted like a message.
    System { body: &'a Value },
    /// A message carrying one encrypted file. The file must already be uploaded (see `upload_attachment`).
    File { files: &'a [AttachmentRef], caption: &'a str, name: &'a str },
}

/// A sealed report as the server holds it.
pub struct RawReport {
    pub id: [u8; 16],
    pub reporter: AccountRef,
    pub ciphertext: Vec<u8>,
    pub at: UtcMicros,
}

/// Someone in a voice or stage channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Participant {
    pub account: AccountRef,
    pub device: DeviceId,
    /// The number the relay shows on this person's packets.
    pub slot: u32,
    pub muted: bool,
    pub deafened: bool,
    /// May transmit (holds SPEAK; on a stage, has been given the floor).
    pub speaker: bool,
    /// A moderator muted or deafened them (the relay holds them to it).
    pub server_muted: bool,
    pub server_deafened: bool,
    /// Holds priority speaker: others are turned down while they talk.
    pub priority: bool,
    /// Broadcasting: the red LIVE mark.
    pub live: bool,
    /// When the call began, in Unix microseconds by THIS computer's clock (0 when the server did not say): the server's start, moved by how far its clock was from
    /// this one's when the roster arrived. The same for everyone in the call, give or take the network's delay.
    pub call_started_local_micros: i64,
}

/// What the media relay needs, from the Guild Server.
#[derive(Clone, Debug)]
pub struct MediaGrant {
    pub relay_address: String,
    pub slot: u32,
    pub session_key: [u8; 32],
    pub ticket: Vec<u8>,
    pub session_until: UtcMicros,
}

/// One decrypted message, with the proof the server accepted it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// Hex of the message id (the target of edits, reactions, replies and deletes).
    pub id: String,
    pub kind: MessageKind,
    pub reply_to: Option<String>,
    /// Files attached to the message; the keys to open them are inside.
    pub files: Vec<AttachmentRef>,
    pub channel_seq: u64,
    pub sender: AccountRef,
    pub device: DeviceId,
    pub text: String,
    /// The name the sender put in the message. It is signed by their device, but it is their own claim.
    pub name: String,
    /// The server's signed acceptance; its signature and chain position have been checked.
    pub accepted_at: UtcMicros,
    /// False when this device never held the key (the message predates this device's membership).
    pub readable: bool,
    /// How the sender protected it.
    pub sealing: Sealing,
    /// The key this message was opened with (`msg_key[n]`, RFC 0001 section 10.5), kept so that the person who read it can
    /// disclose it to moderators by reporting it. It opens this one message and nothing else.
    pub msg_key: Option<[u8; 32]>,
    /// For a message sealed for chosen people only: the key of that inner seal.
    pub inner_key: Option<[u8; 32]>,
    /// The message names you: your own mention tag is in it, or `@everyone` from someone who may use it.
    pub mentions_you: bool,
    /// The accounts this message names in its header (hex), so a reply can tell whether it pinged the person it answers.
    pub mentions: Vec<String>,
    /// The thread this message was written in (hex id of the message the thread hangs from), if any.
    pub thread: Option<String>,
}

/// How a message was protected by whoever sent it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sealing {
    /// Encrypted under the channel's keys, readable by everyone in the channel.
    #[default]
    Channel,
    /// Encrypted so that only the people the sender chose can read it.
    Restricted,
    /// Not encrypted: signed by the sender's device, readable by the server.
    Plain,
}

impl Sealing {
    pub fn to_u8(self) -> u8 {
        match self {
            Self::Channel => 0,
            Self::Restricted => 1,
            Self::Plain => 2,
        }
    }

    pub fn from_u8(n: u8) -> Self {
        match n {
            1 => Self::Restricted,
            2 => Self::Plain,
            _ => Self::Channel,
        }
    }
}

pub use cryptiom_constants::frontend::client::guild::MAX_PLAIN_TEXT;

use cryptiom_constants::frontend::client::guild::PLAIN_CONTENT_TYPE;

struct EpochKeys {
    ces: ChannelEpochSecret,
    receivers: HashMap<(DeviceId, u64), ReceiverChain>,
}

/// What this device holds to read and write one channel: its MLS group and a key schedule per epoch.
pub struct ChannelSession {
    pub guild: GuildId,
    pub channel: ChannelId,
    group: MlsChannel,
    epochs: BTreeMap<u64, EpochKeys>,
    current: u64,
    /// Distinguishes sender chains started on the same epoch (after a restart): a chain's keys must never
    /// be derived twice, or two messages would share a key.
    generation: u64,
    sender: SenderChain,
    sender_seq: u64,
    /// Position in the server's handshake log this device has applied up to.
    mls_pos: u64,
    /// Highest channel_seq already returned by `read`.
    last_seq: u64,
    /// A commit took this device out of the channel's group. The channel is unreadable from now on until it
    /// is re-joined (still a guild member) or purged (no longer one).
    removed: Option<std::time::Instant>,
    /// People whose reading of this device's messages is to be prevented (ignored or blocked): messages are then sent sealed to
    /// everyone else (see `restricted`). Set by the client before each send; not saved.
    pub exclude: Vec<AccountRef>,
    /// Whom the next message names, so its header can carry a tag for each. Set by the client before each send and used once; not saved.
    pub mentions: cryptiom_messaging::Mentions,
    /// The thread the next message is written in, if any (taken when sent).
    pub thread: Option<[u8; 16]>,
}

/// What must be saved to resume a channel after a restart. Contains secrets: store it encrypted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelSnapshot {
    pub guild: GuildId,
    pub channel: ChannelId,
    pub epochs: Vec<(u64, [u8; 32])>,
    pub current: u64,
    pub generation: u64,
    pub sender_seq: u64,
    pub mls_pos: u64,
    pub last_seq: u64,
}

impl ChannelSnapshot {
    pub fn encode(&self) -> Vec<u8> {
        let epochs = self.epochs.iter().map(|(e, k)| Obj::new().put(0, *e).put(1, *k).build()).collect();
        cbor::to_bytes(&Obj::new().put(0, self.guild.as_bytes()).put(1, self.channel.as_bytes()).put(2, Value::Array(epochs)).put(3, self.current).put(4, self.generation).put(5, self.sender_seq).put(6, self.mls_pos).put(7, self.last_seq).build())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let bad = |e: cryptiom_wire::WireError| ClientError::Local(format!("saved channel state is damaged: {e}"));
        let v = cbor::decode(bytes, cbor::Limits::new(4 * 1024 * 1024)).map_err(|e| ClientError::Local(e.to_string()))?;
        let r = Reader::new(&v, &[0, 1, 2, 3, 4, 5, 6, 7]).map_err(bad)?;
        let epochs = r.array(2).map_err(bad)?.iter().map(|e| {
            let er = Reader::new(e, &[0, 1])?;
            Ok((er.u64(0)?, er.bytes_n::<32>(1)?))
        }).collect::<std::result::Result<Vec<_>, cryptiom_wire::WireError>>().map_err(bad)?;
        Ok(Self { guild: GuildId::from_bytes(r.bytes_n(0).map_err(bad)?), channel: ChannelId::from_bytes(r.bytes_n(1).map_err(bad)?), epochs, current: r.u64(3).map_err(bad)?, generation: r.u64(4).map_err(bad)?, sender_seq: r.u64(5).map_err(bad)?, mls_pos: r.u64(6).map_err(bad)?, last_seq: r.u64(7).map_err(bad)? })
    }
}

fn local(e: impl std::fmt::Display) -> ClientError {
    ClientError::Local(e.to_string())
}

fn dec(body: &[u8]) -> Result<Value> {
    cbor::decode(body, cbor::Limits::new(16 * 1024 * 1024)).map_err(|e| ClientError::BadReply(e.to_string()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// What an external commit cites: the joiner's account and the sequence number of its admission event.
fn admission_ref(account: &AccountRef, seq: u64) -> Vec<u8> {
    [account.issuer.as_bytes().as_slice(), account.subject.as_bytes().as_slice(), &seq.to_be_bytes()].concat()
}

/// Whether an external commit's cited admission really exists in the guild's log.
fn admission_ok(state: &GuildState, aad: &[u8]) -> bool {
    let Ok(raw) = <[u8; 40]>::try_from(aad) else { return false };
    let Some((who, seq)) = raw.split_first_chunk::<32>() else { return false };
    let (account, seq) = (AccountRef::from_bytes(who), cryptiom_core::be_u64(seq));
    state.admissions().iter().any(|a| a.account == account && a.seq == seq) || (seq == 0 && *state.owner() == account)
}

/// This device's MLS identity, built from its certificate in the account log.
/// How the log a server gave relates to the log this device saw before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogCheck {
    /// Same events, or the server has more after them: normal.
    Consistent,
    /// The server's log is a prefix of ours with `missing` events we saw cut off: it was rolled back.
    Behind { missing: usize },
    /// The server's log disagrees with ours at event `at`: it is showing a different history.
    Fork { at: u64 },
}

/// Compares a server's log with the one this device already saw (the older log is never trusted over the newer
/// one by position alone: every event is compared by hash).
pub fn compare_logs(known: &[GuildEvent], server: &[GuildEvent]) -> LogCheck {
    let common = known.iter().zip(server).take_while(|(a, b)| a.hash() == b.hash()).count();
    if common < known.len().min(server.len()) {
        return LogCheck::Fork { at: common as u64 };
    }
    if server.len() < known.len() { LogCheck::Behind { missing: known.len() - server.len() } } else { LogCheck::Consistent }
}

/// A post made through a webhook: unsigned and unencrypted, so it is shown as unverified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookPostView {
    pub seq: u64,
    pub webhook: WebhookId,
    pub text: String,
    pub at: UtcMicros,
}

pub fn mls_device(me: &DeviceIdentity) -> Result<MlsDevice> {
    let cert = me.log.devices().find(|d| d.cert.device_id == me.device_id()).map(|d| d.cert.clone()).ok_or_else(|| local("this device has no certificate in the account log"))?;
    MlsDevice::new(&me.device, &cert).map_err(local)
}

impl<T: Transport> GuildServer<T> {
    /// Connects, checks the installation binding against `pinned`, and keeps the login nonce.
    pub fn open(mut t: T, pinned: VerifyingKey) -> Result<Self> {
        let epoch = t.connect()?;
        let v = dec(&check(t.call("GET", "/v1/hello", None, &[])?, &[200])?.body)?;
        let exporter = t.exporter().ok_or_else(|| ClientError::Network("no TLS exporter".into()))?;
        let proof = Signature::from_bytes(v.get(1).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| ClientError::BadReply("proof".into()))?);
        verify_proof(&pinned, &exporter, &proof).map_err(|_| ClientError::WrongServer("the binding proof does not verify"))?;
        let nonce = v.get(3).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| ClientError::BadReply("nonce".into()))?;
        Ok(Self { installation: installation_id(&pinned), t, pinned, verified_epoch: Some(epoch), nonce, realm_cache: None })
    }

    fn call(&mut self, method: &str, path: &str, bearer: Option<&str>, body: &[u8]) -> Result<Response> {
        let epoch = self.t.connect()?;
        if self.verified_epoch != Some(epoch) {
            // A new connection has a new binding and a new nonce: the caller must log in again on it.
            return Err(ClientError::Network("the connection was re-made; sign in again".into()));
        }
        self.t.call(method, path, bearer, body)
    }

    /// Like `call`, for a file too big for memory: see `Transport::transfer`.
    fn transfer(&mut self, method: &str, path: &str, bearer: Option<&str>, upload: Option<(u64, &mut dyn std::io::Read)>, sink: Option<(&mut dyn std::io::Write, u64)>) -> Result<Response> {
        let epoch = self.t.connect()?;
        if self.verified_epoch != Some(epoch) {
            return Err(ClientError::Network("the connection was re-made; sign in again".into()));
        }
        self.t.transfer(method, path, bearer, upload, sink)
    }

    /// Presents this person's home realm (an enrollment link) so a guild that accepts any realm can fetch their key
    /// log from it. Needs no session. A guild that denies the realm, or does not learn realms, refuses.
    pub fn introduce_realm(&mut self, link: &str) -> Result<()> {
        check(self.call("POST", "/v1/realms/introduce", None, link.as_bytes())?, &[200]).map(|_| ())
    }

    /// Logs in with a realm-signed assertion over this connection's nonce, bound to this server by the
    /// device's signature (RFC 0001 section 8.3). The Identity Server never learns which guild this is.
    pub fn login<I: Transport>(&mut self, identity: &mut IdentityServer<I>, access: &str, me: &DeviceIdentity) -> Result<GuildSession> {
        let assertion_bytes = identity.access_assertion(access, &self.nonce)?;
        let assertion = AccessAssertion::decode(&assertion_bytes).map_err(local)?;
        let sig = sign_guild_login(&me.device, &self.nonce, &self.installation, &assertion);
        let body = cbor::encode(&Obj::new().put(0, assertion_bytes).put(1, sig.to_bytes()).build()).map_err(local)?;
        let r = check(self.call("POST", "/v1/login", None, &body)?, &[200])?;
        let token: [u8; 32] = dec(&r.body)?.get(0).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| ClientError::BadReply("token".into()))?;
        Ok(GuildSession { token: hex(&token) })
    }

    // ---- guild state ----------------------------------------------------------------------------

    pub fn create_guild(&mut self, s: &GuildSession, me: &DeviceIdentity, meta: Vec<u8>, everyone: Permissions) -> Result<GuildId> {
        let id = GuildId::new_v7();
        let ev = GuildEvent::new(&me.device, me.account, None, UtcMicros::now(), EventBody::GuildCreate { guild_id: id, meta, min_suite: SuiteId::V1, everyone_permissions: everyone.bits() });
        let r = check(self.call("POST", "/v1/guilds", Some(&s.token), &ev.encode())?, &[201])?;
        let got = dec(&r.body)?;
        let returned: [u8; 16] = got.get(0).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| ClientError::BadReply("guild id".into()))?;
        if returned != *id.as_bytes() {
            return Err(ClientError::BadReply("the server created a different guild".into()));
        }
        Ok(id)
    }

    fn fetch_log(&mut self, s: &GuildSession, guild: &GuildId) -> Result<Vec<GuildEvent>> {
        let mut events: Vec<GuildEvent> = Vec::new();
        loop {
            let after = events.last().map(|e| format!("&after={}", e.seq)).unwrap_or_default();
            let r = check(self.call("GET", &format!("/v1/guilds/{}/log?limit=500{after}", hex(guild.as_bytes())), Some(&s.token), &[])?, &[200])?;
            let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("not a list".into())) };
            let n = items.len();
            for i in &items {
                events.push(GuildEvent::decode(i.as_bytes().ok_or_else(|| ClientError::BadReply("event".into()))?).map_err(|e| ClientError::BadReply(e.to_string()))?);
            }
            if n < 500 {
                return Ok(events);
            }
        }
    }

    /// The realms this server trusts, with their keys.
    pub fn realms(&mut self, s: &GuildSession) -> Result<Vec<(cryptiom_core::IssuerId, VerifyingKey)>> {
        if let Some(r) = &self.realm_cache {
            return Ok(r.clone());
        }
        let r = check(self.call("GET", "/v1/realms", Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("not a list".into())) };
        let list = items
            .iter()
            .map(|i| {
                let issuer: [u8; 16] = i.get(0).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| ClientError::BadReply("realm issuer".into()))?;
                let key: [u8; 32] = i.get(1).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| ClientError::BadReply("realm key".into()))?;
                Ok((cryptiom_core::IssuerId::from_bytes(issuer), VerifyingKey::from_bytes(&key).map_err(|_| ClientError::BadReply("realm key".into()))?))
            })
            .collect::<Result<Vec<_>>>()?;
        self.realm_cache = Some(list.clone());
        Ok(list)
    }

    /// An account's key log from another realm, fetched through this server and checked here: the realm's signed
    /// binding must verify under that realm's pinned key, and the log must replay and match the binding.
    fn foreign_log(&mut self, s: &GuildSession, account: &AccountRef, peers: &mut PeerKeys) -> Result<cryptiom_account_keys::AccountKeyLog> {
        let key = match peers.realm_key(&account.issuer) {
            Some(k) => k,
            None => {
                let k = self.realms(s)?.into_iter().find(|(i, _)| *i == account.issuer).map(|(_, k)| k).ok_or(ClientError::WrongServer("this server does not trust that account's realm"))?;
                peers.pin_realm(account.issuer, k)?;
                k
            }
        };
        let r = check(self.call("GET", &format!("/v1/accounts/{}/{}/log", hex(account.issuer.as_bytes()), hex(account.subject.as_bytes())), Some(&s.token), &[])?, &[200])?;
        let v = dec(&r.body)?;
        let binding = cryptiom_account_keys::AccountBinding::decode(v.get(0).and_then(Value::as_bytes).ok_or_else(|| ClientError::BadReply("binding".into()))?).map_err(|e| ClientError::BadReply(e.to_string()))?;
        binding.verify(&key).map_err(|_| ClientError::WrongServer("an account binding is not signed by its realm"))?;
        let Some(Value::Array(items)) = v.get(1) else { return Err(ClientError::BadReply("log".into())) };
        let events = items.iter().map(|i| cryptiom_account_keys::LogEvent::decode(i.as_bytes().unwrap_or_default()).map_err(|e| ClientError::BadReply(e.to_string()))).collect::<Result<Vec<_>>>()?;
        let log = cryptiom_account_keys::AccountKeyLog::from_events(events).map_err(|e| ClientError::BadReply(format!("an account log does not verify: {e}")))?;
        if binding.account != *account || binding.genesis_hash != log.genesis_hash() {
            return Err(ClientError::WrongServer("a binding is for a different log"));
        }
        Ok(log)
    }

    /// Learns the keys of `accounts`: people of the home realm from the home Identity Server, people of any other
    /// realm through this guild. Accounts that cannot be resolved are skipped (and their messages stay unverifiable).
    pub fn learn<I: Transport>(&mut self, s: &GuildSession, identity: &mut IdentityServer<I>, peers: &mut PeerKeys, accounts: Vec<AccountRef>) -> Result<()> {
        peers.pin_realm(identity.issuer, identity.realm_key)?;
        let mut home = Vec::new();
        for a in accounts {
            if a.issuer == identity.issuer {
                home.push(a);
            } else if peers.needs_refresh(&a) {
                match self.foreign_log(s, &a, peers) {
                    Ok(log) => peers.insert_log(a, log),
                    // A realm that is down, or an account it no longer has, must not make the whole guild unreadable.
                    Err(ClientError::Server { .. } | ClientError::Network(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        peers.refresh(identity, home)?;
        Ok(())
    }

    /// Fetches the guild's event log, learns every author's and member's keys from their account logs, and replays
    /// the log, verifying every signature and rule on this device. The server's say-so is not trusted.
    pub fn state<I: Transport>(&mut self, s: &GuildSession, guild: &GuildId, identity: &mut IdentityServer<I>, peers: &mut PeerKeys) -> Result<GuildState> {
        self.state_with_log(s, guild, identity, peers).map(|(state, _)| state)
    }

    /// Like [`state`](Self::state), also returning the log the server gave, so the caller can compare it with
    /// what it saw before (see [`compare_logs`]).
    pub fn state_with_log<I: Transport>(&mut self, s: &GuildSession, guild: &GuildId, identity: &mut IdentityServer<I>, peers: &mut PeerKeys) -> Result<(GuildState, Vec<GuildEvent>)> {
        let events = self.fetch_log(s, guild)?;
        // An event signed by a device the cached key log does not list means that person added a computer since the log
        // was fetched: fetch it again now rather than after the cache's lifetime.
        for e in &events {
            if peers.knows(&e.author) && peers.device_key_for(&e.author, &e.device).is_none() {
                peers.mark_stale(&e.author);
            }
        }
        let mut authors: Vec<AccountRef> = events.iter().map(|e| e.author).collect();
        authors.sort();
        authors.dedup();
        self.learn(s, identity, peers, authors)?;
        let state = GuildState::from_log(events.iter(), &*peers).map_err(|e| ClientError::BadReply(format!("the guild log does not verify: {e}")))?;
        // Members' certificates are needed to check MLS credentials, even for people who never authored an event.
        self.learn(s, identity, peers, state.members().copied().collect())?;
        Ok((state, events))
    }

    /// Sends an event that was already signed (by this device, earlier) back to the server unchanged, to restore a
    /// log that the server lost.
    pub fn resubmit_event(&mut self, s: &GuildSession, guild: &GuildId, ev: &GuildEvent) -> Result<()> {
        check(self.call("POST", &format!("/v1/guilds/{}/events", hex(guild.as_bytes())), Some(&s.token), &ev.encode())?, &[200]).map(|_| ())
    }

    /// Signs and submits an event on top of `state`'s head. Returns the new head.
    pub fn submit_event(&mut self, s: &GuildSession, me: &DeviceIdentity, state: &GuildState, body: EventBody) -> Result<Head> {
        let ev = GuildEvent::new(&me.device, me.account, Some(state.head()), UtcMicros::now(), body);
        let r = check(self.call("POST", &format!("/v1/guilds/{}/events", hex(state.guild_id().as_bytes())), Some(&s.token), &ev.encode())?, &[200])?;
        let v = dec(&r.body)?;
        Ok(Head::new(v.get(0).and_then(Value::as_u64).ok_or_else(|| ClientError::BadReply("head".into()))?, v.get(1).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| ClientError::BadReply("head".into()))?))
    }

    /// Makes a join link anyone can use (no admin has to be online). `address` is where this server is reachable.
    /// Returns the invite's id and the link (the secret exists only in the link, so the caller keeps it).
    pub fn create_invite(&mut self, s: &GuildSession, me: &DeviceIdentity, state: &GuildState, address: &str, settings: &InviteSettings) -> Result<(InviteId, String)> {
        let expires_at = match settings.expires_in {
            Some(d) => UtcMicros::from_unix_micros(UtcMicros::now().as_unix_micros().saturating_add(d.as_micros() as i64)),
            None => UtcMicros::from_unix_micros(NEVER_EXPIRES),
        };
        let (invite, secret) = Invite::create(&me.device, NewInvite { guild_id: state.guild_id(), issuer: me.account, roles: settings.role.into_iter().collect(), max_uses: settings.max_uses, expires_at, requires_approval: settings.requires_approval, server_installation: self.installation, address: address.to_owned() }).map_err(local)?;
        let (id, link) = (invite.invite_id, invite.link(&secret));
        self.submit_event(s, me, state, EventBody::InviteCreate { invite: Box::new(invite) })?;
        Ok((id, link))
    }

    pub fn revoke_invite(&mut self, s: &GuildSession, me: &DeviceIdentity, state: &GuildState, id: InviteId) -> Result<()> {
        self.submit_event(s, me, state, EventBody::InviteRevoke { invite_id: id }).map(|_| ())
    }

    /// Makes an incoming webhook for a channel. Returns its id and the URL path a script POSTs plain text to
    /// (append it to the server's address). The token in the path exists only here: the log keeps its hash.
    pub fn create_webhook(&mut self, s: &GuildSession, me: &DeviceIdentity, state: &GuildState, channel: ChannelId, name: &str) -> Result<(WebhookId, String)> {
        let token: [u8; 32] = cryptiom_crypto_suite::random::array().map_err(local)?;
        let id: WebhookId = cryptiom_crypto_suite::random::array().map_err(local)?;
        let webhook = Webhook { id, channel_id: channel, name: name.trim().to_owned(), token_hash: cryptiom_crypto_suite::hash::sha256(&token) };
        self.submit_event(s, me, state, EventBody::WebhookCreate { webhook })?;
        Ok((id, format!("/v1/guilds/{}/webhooks/{}/{}", hex(state.guild_id().as_bytes()), hex(&id), hex(&token))))
    }

    pub fn revoke_webhook(&mut self, s: &GuildSession, me: &DeviceIdentity, state: &GuildState, id: WebhookId) -> Result<()> {
        self.submit_event(s, me, state, EventBody::WebhookRevoke { webhook_id: id }).map(|_| ())
    }

    /// Webhook posts in a channel after `after`. They are plain and unverified: nobody signed them.
    pub fn webhook_posts(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId, after: u64) -> Result<Vec<WebhookPostView>> {
        let path = format!("/v1/guilds/{}/channels/{}/webhook-posts?after={after}", hex(guild.as_bytes()), hex(channel.as_bytes()));
        let r = check(self.call("GET", &path, Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("webhook posts".into())) };
        let bad = || ClientError::BadReply("webhook posts".into());
        items
            .iter()
            .map(|i| {
                Ok(WebhookPostView {
                    seq: i.get(0).and_then(Value::as_u64).ok_or_else(bad)?,
                    webhook: i.get(1).and_then(Value::as_bytes).and_then(|b| <[u8; 16]>::try_from(b).ok()).ok_or_else(bad)?,
                    text: i.get(2).and_then(Value::as_text).ok_or_else(bad)?.to_owned(),
                    at: UtcMicros::from_unix_micros(i.get(3).and_then(Value::as_i64).ok_or_else(bad)?),
                })
            })
            .collect()
    }

    /// The Installation Key this server was pinned by (what its receipts are signed with).
    pub fn installation_key(&self) -> &VerifyingKey {
        &self.pinned
    }

    /// The stored envelope and receipt of the message at `seq` in a channel, as a report quotes it.
    pub fn message_at(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId, seq: u64) -> Result<(Vec<u8>, Receipt)> {
        let path = format!("{}?after={}&limit=1", Self::path(guild, channel, "messages"), seq.saturating_sub(1));
        let r = check(self.call("GET", &path, Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("not a list".into())) };
        let item = items.first().filter(|i| i.get(0).and_then(Value::as_u64) == Some(seq)).ok_or_else(|| local("the server no longer has that message"))?;
        let envelope = item.get(1).and_then(Value::as_bytes).ok_or_else(|| local("that message has been deleted"))?.to_vec();
        let receipt = Receipt::from_value(item.get(2).ok_or_else(|| ClientError::BadReply("receipt".into()))?).map_err(|e| ClientError::BadReply(e.to_string()))?;
        receipt.verify_signature(&self.pinned).map_err(|_| ClientError::WrongServer("a receipt is not signed by this installation"))?;
        if !receipt.matches_envelope(&envelope) {
            return Err(ClientError::BadReply("a receipt does not match its message".into()));
        }
        Ok((envelope, receipt))
    }

    /// Files a sealed report bundle with the guild's moderators. The server cannot read it.
    pub fn submit_report(&mut self, s: &GuildSession, guild: &GuildId, sealed: &[u8]) -> Result<()> {
        let body = cbor::to_bytes(&Obj::new().put(0, 0u64).put(1, [0u8; 32]).put(2, sealed).build());
        check(self.call("POST", &format!("/v1/guilds/{}/reports", hex(guild.as_bytes())), Some(&s.token), &body)?, &[201]).map(|_| ())
    }

    /// The report bundles waiting for the guild's moderators (only they may list them).
    pub fn list_reports(&mut self, s: &GuildSession, guild: &GuildId) -> Result<Vec<RawReport>> {
        let r = check(self.call("GET", &format!("/v1/guilds/{}/reports", hex(guild.as_bytes())), Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("reports".into())) };
        let bad = || ClientError::BadReply("a report".into());
        items
            .iter()
            .map(|i| {
                let issuer: [u8; 16] = i.get(1).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(bad)?;
                let subject: [u8; 16] = i.get(2).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(bad)?;
                Ok(RawReport {
                    id: i.get(0).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(bad)?,
                    reporter: AccountRef::new(cryptiom_core::IssuerId::from_bytes(issuer), cryptiom_core::SubjectId::from_bytes(subject)),
                    ciphertext: i.get(4).and_then(Value::as_bytes).ok_or_else(bad)?.to_vec(),
                    at: UtcMicros::from_unix_micros(i.get(5).and_then(Value::as_i64).ok_or_else(bad)?),
                })
            })
            .collect()
    }

    /// Removes a report once it has been dealt with.
    pub fn delete_report(&mut self, s: &GuildSession, guild: &GuildId, id: &[u8; 16]) -> Result<()> {
        check(self.call("DELETE", &format!("/v1/guilds/{}/reports/{}", hex(guild.as_bytes()), hex(id)), Some(&s.token), &[])?, &[200]).map(|_| ())
    }

    /// Admits this account to the guild with an invite. Returns the admission's sequence number, which the
    /// channel joins cite. The guild must be the one the link names.
    pub fn join_guild(&mut self, s: &GuildSession, me: &DeviceIdentity, link: &ParsedLink, state: &GuildState) -> Result<u64> {
        if link.installation != self.installation || link.guild != state.guild_id() {
            return Err(local("this invite is for a different server or guild"));
        }
        Ok(self.submit_event(s, me, state, EventBody::Admission { invite_id: link.invite_id, secret: link.secret.0 })?.seq)
    }

    /// Asks to be let in with an invite that needs approval. The answers go with the request in the guild's log, where the guild's
    /// server can read them.
    pub fn request_join(&mut self, s: &GuildSession, me: &DeviceIdentity, link: &ParsedLink, state: &GuildState, answers: Vec<String>) -> Result<()> {
        if link.installation != self.installation || link.guild != state.guild_id() {
            return Err(local("this invite is for a different server or guild"));
        }
        self.submit_event(s, me, state, EventBody::JoinRequest { invite_id: link.invite_id, account_log_head: Head::new(0, [0; 32]), certs: vec![], answers }).map(|_| ())
    }

    // ---- voice (signalling; media goes through the relay) ----------------------------------------------

    fn voice_path(guild: &GuildId, channel: &ChannelId, rest: &str) -> String {
        format!("/v1/guilds/{}/voice/{}{rest}", hex(guild.as_bytes()), hex(channel.as_bytes()))
    }

    fn roster(v: &Value) -> Result<Vec<Participant>> {
        let Value::Array(items) = v else { return Err(ClientError::BadReply("not a list".into())) };
        items
            .iter()
            .map(|i| {
                let b = |k: u64| i.get(k).and_then(Value::as_bytes).and_then(|b| <[u8; 16]>::try_from(b).ok());
                let flag = |k: u64| matches!(i.get(k), Some(Value::Bool(true)));
                Ok(Participant {
                    account: AccountRef::new(cryptiom_core::IssuerId::from_bytes(b(0).ok_or_else(|| ClientError::BadReply("issuer".into()))?), cryptiom_core::SubjectId::from_bytes(b(1).ok_or_else(|| ClientError::BadReply("subject".into()))?)),
                    device: DeviceId::from_bytes(b(8).ok_or_else(|| ClientError::BadReply("device".into()))?),
                    slot: i.get(7).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).ok_or_else(|| ClientError::BadReply("slot".into()))?,
                    muted: flag(3),
                    deafened: flag(4),
                    speaker: flag(5),
                    server_muted: flag(9),
                    server_deafened: flag(10),
                    priority: flag(11),
                    live: flag(12),
                    call_started_local_micros: match (i.get(13).and_then(Value::as_i64), i.get(14).and_then(Value::as_i64)) {
                        (Some(started), Some(server_now)) if started > 0 => started - (server_now - UtcMicros::now().as_unix_micros()),
                        _ => 0,
                    },
                })
            })
            .collect()
    }

    /// Joins a voice or stage channel with a device-signed `call-join` (RFC 0001 section 16.2). Returns who is
    /// in the call, including you.
    pub fn voice_join(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, guild: &GuildId, channel: &ChannelId) -> Result<Vec<Participant>> {
        let cj = cryptiom_voice::CallJoin::sign(&me.device, *guild, *channel, me.account, UtcMicros::now(), dev.key_package().map_err(local)?).map_err(local)?;
        let r = check(self.call("POST", &Self::voice_path(guild, channel, ""), Some(&s.token), &cj.encode())?, &[200])?;
        Self::roster(&dec(&r.body)?)
    }

    pub fn voice_roster(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId) -> Result<Vec<Participant>> {
        let r = check(self.call("GET", &Self::voice_path(guild, channel, ""), Some(&s.token), &[])?, &[200])?;
        Self::roster(&dec(&r.body)?)
    }

    /// Asks this guild's server to ping this account, through its realm, about what names it (or about everything, per `level`). `token` is
    /// the one the account's realm made for this guild. Renewing is the same call; the server forgets a subscription after two days.
    pub fn ping_subscribe(&mut self, s: &GuildSession, guild: &GuildId, token: [u8; 32], level: cryptiom_pings::Level) -> Result<()> {
        let body = cbor::encode(&Obj::new().put(0, token.as_slice()).put(1, level.code()).build()).map_err(local)?;
        check(self.call("PUT", &format!("/v1/guilds/{}/pings", hex(guild.as_bytes())), Some(&s.token), &body)?, &[204]).map(|_| ())
    }

    /// Stops the pings about this guild.
    pub fn ping_unsubscribe(&mut self, s: &GuildSession, guild: &GuildId) -> Result<()> {
        check(self.call("DELETE", &format!("/v1/guilds/{}/pings", hex(guild.as_bytes())), Some(&s.token), &[])?, &[204]).map(|_| ())
    }

    /// Declares this client's status in a guild (`Invisible` declares nothing, which shows as offline).
    pub fn set_presence(&mut self, s: &GuildSession, guild: &GuildId, status: Option<Presence>) -> Result<()> {
        let body = match status.and_then(Presence::code) {
            Some(c) => cbor::encode(&Value::Array(vec![Value::Uint(c)])).map_err(local)?,
            None => vec![],
        };
        check(self.call("PUT", &format!("/v1/guilds/{}/presence", hex(guild.as_bytes())), Some(&s.token), &body)?, &[204]).map(|_| ())
    }

    /// Who declared themselves online in a guild, and how.
    pub fn presence(&mut self, s: &GuildSession, guild: &GuildId) -> Result<Vec<(AccountRef, Presence)>> {
        let r = check(self.call("GET", &format!("/v1/guilds/{}/presence", hex(guild.as_bytes())), Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("presence".into())) };
        let bad = || ClientError::BadReply("presence".into());
        let mut out = vec![];
        for item in items {
            let Value::Array(f) = item else { return Err(bad()) };
            let id = |i: usize| f.get(i).and_then(Value::as_bytes).and_then(|b| <[u8; 16]>::try_from(b).ok()).ok_or_else(bad);
            let who = AccountRef::new(IssuerId::from_bytes(id(0)?), SubjectId::from_bytes(id(1)?));
            if let Some(p) = f.get(2).and_then(Value::as_u64).and_then(Presence::from_code) {
                out.push((who, p));
            }
        }
        Ok(out)
    }

    /// Says whether this member is typing in a channel. The server takes typing as stopped 30 seconds after the last `true`, so a
    /// client that is still typing repeats it every 25 seconds.
    pub fn set_typing(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId, typing: bool) -> Result<()> {
        let body = cbor::encode(&Value::Array(vec![Value::Bool(typing)])).map_err(local)?;
        check(self.call("POST", &format!("/v1/guilds/{}/channels/{}/typing", hex(guild.as_bytes()), hex(channel.as_bytes())), Some(&s.token), &body)?, &[204]).map(|_| ())
    }

    /// Who else is typing in a channel right now.
    pub fn typing_in(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId) -> Result<Vec<AccountRef>> {
        let r = check(self.call("GET", &format!("/v1/guilds/{}/channels/{}/typing", hex(guild.as_bytes()), hex(channel.as_bytes())), Some(&s.token), &[])?, &[200])?;
        let bad = || ClientError::BadReply("typing".into());
        let Value::Array(items) = dec(&r.body)? else { return Err(bad()) };
        items
            .iter()
            .map(|item| {
                let Value::Array(f) = item else { return Err(bad()) };
                let id = |i: usize| f.get(i).and_then(Value::as_bytes).and_then(|b| <[u8; 16]>::try_from(b).ok()).ok_or_else(bad);
                Ok(AccountRef::new(IssuerId::from_bytes(id(0)?), SubjectId::from_bytes(id(1)?)))
            })
            .collect()
    }

    /// Publishes this member's signed profile card and, when it has one, the avatar picture.
    pub fn set_profile(&mut self, s: &GuildSession, guild: &GuildId, card: &[u8], avatar: Option<&[u8]>) -> Result<()> {
        let body = cbor::encode(&Obj::new().put(0, card).put_opt(1, avatar).build()).map_err(local)?;
        check(self.call("PUT", &format!("/v1/guilds/{}/profile", hex(guild.as_bytes())), Some(&s.token), &body)?, &[204]).map(|_| ())
    }

    /// Every member's published card: `(who, signed card bytes)`. The caller verifies each one.
    pub fn profiles(&mut self, s: &GuildSession, guild: &GuildId) -> Result<Vec<(AccountRef, Vec<u8>)>> {
        let r = check(self.call("GET", &format!("/v1/guilds/{}/profiles", hex(guild.as_bytes())), Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("profiles".into())) };
        let bad = || ClientError::BadReply("profiles".into());
        let mut out = vec![];
        for item in items {
            let Value::Array(f) = item else { return Err(bad()) };
            let id = |i: usize| f.get(i).and_then(Value::as_bytes).and_then(|b| <[u8; 16]>::try_from(b).ok()).ok_or_else(bad);
            let card = f.get(2).and_then(Value::as_bytes).ok_or_else(bad)?.to_vec();
            out.push((AccountRef::new(IssuerId::from_bytes(id(0)?), SubjectId::from_bytes(id(1)?)), card));
        }
        Ok(out)
    }

    /// One member's avatar picture, as the bytes they published.
    pub fn avatar(&mut self, s: &GuildSession, guild: &GuildId, who: &AccountRef) -> Result<Vec<u8>> {
        let path = format!("/v1/guilds/{}/profiles/{}/{}/avatar", hex(guild.as_bytes()), hex(who.issuer.as_bytes()), hex(who.subject.as_bytes()));
        Ok(check(self.call("GET", &path, Some(&s.token), &[])?, &[200])?.body)
    }

    /// Sends sealed call keys to other devices in the call you are in (the server only relays them).
    pub fn voice_post_keys(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId, items: &[(DeviceId, Vec<u8>)]) -> Result<()> {
        let rows = items.iter().map(|(d, b)| Value::Array(vec![Value::Bytes(d.as_bytes().to_vec()), Value::Bytes(b.clone())])).collect();
        let body = cbor::encode(&Value::Array(rows)).map_err(local)?;
        check(self.call("POST", &Self::voice_path(guild, channel, "/keys"), Some(&s.token), &body)?, &[204]).map(|_| ())
    }

    /// Sealed call keys other participants sent to this device after position `after`: `(position, sealed)`.
    pub fn voice_keys(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId, after: u64) -> Result<Vec<(u64, Vec<u8>)>> {
        let r = check(self.call("GET", &format!("{}?after={after}", Self::voice_path(guild, channel, "/keys")), Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("call keys".into())) };
        items
            .iter()
            .map(|i| {
                let Value::Array(f) = i else { return Err(ClientError::BadReply("call keys".into())) };
                let seq = f.first().and_then(Value::as_u64);
                let blob = f.get(1).and_then(Value::as_bytes);
                seq.zip(blob).map(|(n, b)| (n, b.to_vec())).ok_or_else(|| ClientError::BadReply("call keys".into()))
            })
            .collect()
    }

    pub fn voice_leave(&mut self, s: &GuildSession, guild: &GuildId) -> Result<()> {
        check(self.call("DELETE", &format!("/v1/guilds/{}/voice", hex(guild.as_bytes())), Some(&s.token), &[])?, &[200]).map(|_| ())
    }

    /// Says this device is still in its call (every ten seconds; see the server's `voice_heartbeat`).
    pub fn voice_heartbeat(&mut self, s: &GuildSession, guild: &GuildId) -> Result<()> {
        check(self.call("POST", &format!("/v1/guilds/{}/voice/heartbeat", hex(guild.as_bytes())), Some(&s.token), &[])?, &[200]).map(|_| ())
    }

    pub fn voice_state(&mut self, s: &GuildSession, guild: &GuildId, muted: bool, deafened: bool, live: bool, priority: bool) -> Result<()> {
        let body = cbor::encode(&Obj::new().put(0, muted).put(1, deafened).put(2, live).put(3, priority).build()).map_err(local)?;
        check(self.call("POST", &format!("/v1/guilds/{}/voice/state", hex(guild.as_bytes())), Some(&s.token), &body)?, &[200]).map(|_| ())
    }

    /// A moderator's action on someone in a call (see `Client::voice_moderate`): 0 mute, 1 unmute, 2 deafen, 3 undeafen, 4 move to `to`.
    pub fn voice_moderate(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId, target: &AccountRef, action: u64, to: Option<&ChannelId>) -> Result<()> {
        let body = cbor::encode(&Obj::new().put(0, target.issuer.as_bytes()).put(1, target.subject.as_bytes()).put(2, action).put_opt(3, to.map(|c| c.as_bytes().to_vec())).build()).map_err(local)?;
        check(self.call("POST", &Self::voice_path(guild, channel, "/moderate"), Some(&s.token), &body)?, &[200]).map(|_| ())
    }

    /// Where a moderator just sent this account, if they did.
    pub fn voice_moved(&mut self, s: &GuildSession, guild: &GuildId) -> Result<Option<ChannelId>> {
        let r = check(self.call("GET", &format!("/v1/guilds/{}/voice/moved", hex(guild.as_bytes())), Some(&s.token), &[])?, &[200])?;
        Ok(dec(&r.body)?.get(0).and_then(Value::as_bytes).and_then(|b| <[u8; 16]>::try_from(b).ok()).map(ChannelId::from_bytes))
    }

    /// A short-lived ticket and key for the media relay. Call again about every eight minutes.
    pub fn voice_media(&mut self, s: &GuildSession, guild: &GuildId, channel: &ChannelId) -> Result<MediaGrant> {
        let r = check(self.call("POST", &Self::voice_path(guild, channel, "/media"), Some(&s.token), &[])?, &[200])?;
        let v = dec(&r.body)?;
        Ok(MediaGrant {
            relay_address: v.get(0).and_then(Value::as_text).ok_or_else(|| ClientError::BadReply("relay".into()))?.to_owned(),
            slot: v.get(1).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).ok_or_else(|| ClientError::BadReply("slot".into()))?,
            session_key: v.get(2).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| ClientError::BadReply("key".into()))?,
            ticket: v.get(3).and_then(Value::as_bytes).ok_or_else(|| ClientError::BadReply("ticket".into()))?.to_vec(),
            session_until: UtcMicros::from_unix_micros(v.get(4).and_then(Value::as_i64).ok_or_else(|| ClientError::BadReply("until".into()))?),
        })
    }

    // ---- channels ---------------------------------------------------------------------------------

    fn path(guild: &GuildId, channel: &ChannelId, rest: &str) -> String {
        format!("/v1/guilds/{}/channels/{}/{rest}", hex(guild.as_bytes()), hex(channel.as_bytes()))
    }

    /// Publishes this epoch: the shard's public key in a signed guild event, the sealed epoch record, and the
    /// GroupInfo newcomers use to join without anyone online.
    fn publish_epoch(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, state: &GuildState, ch: &ChannelSession) -> Result<()> {
        let epoch = ch.group.epoch();
        let ces = &ch.epochs.get(&epoch).ok_or_else(|| local(format!("this device has no keys for epoch {epoch} of the channel, so it cannot publish it")))?.ces;
        let (_, root_pk) = ch.group.shard_root_keypair(dev).map_err(local)?;
        let group_info = ch.group.group_info(dev).map_err(local)?;
        let tree_hash = cryptiom_crypto_suite::hash::sha256(&group_info);
        // The shard commit carries no ces_commit: the epoch record that follows is what advances the epoch.
        self.submit_event(s, me, state, EventBody::ShardCommit { channel_id: ch.channel, shard_id: 0, shard_epoch: epoch, tree_hash, ces_commit: None, root_key: Some(root_pk.to_bytes()) })?;
        let rec = ChannelEpochRecord::build(&me.device, me.account, ces, ch.channel, epoch, UtcMicros::now(), vec![ShardTarget { shard_id: 0, shard_epoch: epoch, tree_hash, recipients: Recipients::Root(root_pk) }]).map_err(local)?;
        check(self.call("POST", &Self::path(&ch.guild, &ch.channel, "epochs"), Some(&s.token), &rec.encode())?, &[201])?;
        check(self.call("PUT", &Self::path(&ch.guild, &ch.channel, &format!("group-info/{epoch}")), Some(&s.token), &group_info)?, &[201])?;
        Ok(())
    }

    /// Starts a channel's key schedule: a new MLS group with this device as its only member.
    pub fn open_channel(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, state: &GuildState, channel: ChannelId) -> Result<ChannelSession> {
        let group = dev.create_group(channel).map_err(local)?;
        let mut ch = ChannelSession::new(state.guild_id(), channel, group, dev, me)?;
        self.publish_epoch(s, me, dev, state, &ch)?;
        ch.mls_pos = 0;
        Ok(ch)
    }

    /// Joins an existing channel by external commit, citing the admission at `admission_seq`. `state` must be
    /// fresh enough to include that admission.
    #[allow(clippy::too_many_arguments)] // the session, identity, MLS device and peers are all genuinely needed
    pub fn join_channel(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, peers: &PeerKeys, state: &GuildState, channel: ChannelId, admission_seq: u64) -> Result<ChannelSession> {
        let r = check(self.call("GET", &Self::path(&state.guild_id(), &channel, "group-info"), Some(&s.token), &[])?, &[200])?;
        let v = dec(&r.body)?;
        let info = v.get(1).and_then(Value::as_bytes).ok_or_else(|| ClientError::BadReply("group info".into()))?.to_vec();
        let (group, commit) = dev.external_join(&info, &admission_ref(&me.account, admission_seq), &|c| peers.check_cert(c)).map_err(|e| local(format!("could not join the channel: {e}")))?;
        let r = check(self.call("POST", &Self::path(&state.guild_id(), &channel, "mls"), Some(&s.token), &commit)?, &[201])?;
        let seq = dec(&r.body)?.get(0).and_then(Value::as_u64).ok_or_else(|| ClientError::BadReply("seq".into()))?;
        let mut ch = ChannelSession::new(state.guild_id(), channel, group, dev, me)?;
        // Handshake messages up to and including our own commit predate this device's membership.
        ch.mls_pos = seq;
        self.publish_epoch(s, me, dev, state, &ch)?;
        Ok(ch)
    }

    /// Takes every device of `target` out of the channel's MLS group, so they cannot derive any later epoch's
    /// keys (RFC 0001 section 9.5). Posts the commits and publishes the new epoch. Returns whether anything changed.
    #[allow(clippy::too_many_arguments)]
    pub fn remove_from_channel(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, peers: &PeerKeys, state: &GuildState, ch: &mut ChannelSession, target: &AccountRef) -> Result<bool> {
        self.sync_channel(s, me, dev, peers, state, ch)?;
        let in_group = ch.group.members(&|_| true).map_err(local)?;
        let doomed: Vec<DeviceId> = in_group.into_iter().filter(|d| peers.log_of(target).is_some_and(|l| l.devices().any(|e| &e.cert.device_id == d))).collect();
        if doomed.is_empty() {
            // Nothing of theirs to remove here, but the removal still needs this channel's keys to have been
            // rotated by the remover (so the guild event can prove it): a plain key update does that.
            let commit = ch.group.refresh(dev).map_err(local)?;
            let r = check(self.call("POST", &Self::path(&ch.guild, &ch.channel, "mls"), Some(&s.token), &commit)?, &[201])?;
            ch.mls_pos = dec(&r.body)?.get(0).and_then(Value::as_u64).ok_or_else(|| ClientError::BadReply("seq".into()))?;
            ch.new_epoch(dev, me)?;
            self.publish_epoch(s, me, dev, state, ch)?;
            return Ok(false);
        }
        for d in doomed {
            let commit = ch.group.remove(dev, &d, &|_| true).map_err(local)?;
            let r = check(self.call("POST", &Self::path(&ch.guild, &ch.channel, "mls"), Some(&s.token), &commit)?, &[201])?;
            ch.mls_pos = dec(&r.body)?.get(0).and_then(Value::as_u64).ok_or_else(|| ClientError::BadReply("seq".into()))?;
            ch.new_epoch(dev, me)?;
        }
        self.publish_epoch(s, me, dev, state, ch)?;
        Ok(true)
    }

    /// Asks this server to fetch the signed-in account's key log from its realm again now (after a computer was added or
    /// revoked), so the change takes effect here at once.
    pub fn refresh_my_log(&mut self, s: &GuildSession) -> Result<()> {
        check(self.call("POST", "/v1/account/refresh", Some(&s.token), &[])?, &[204]).map(|_| ())
    }

    /// Takes one device (a revoked computer of this account) out of the channel's key group, so it can read nothing sent
    /// after this. Returns whether it was in the group.
    #[allow(clippy::too_many_arguments)]
    pub fn remove_device_from_channel(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, peers: &PeerKeys, state: &GuildState, ch: &mut ChannelSession, device: &DeviceId) -> Result<bool> {
        self.sync_channel(s, me, dev, peers, state, ch)?;
        if !ch.group.members(&|_| true).map_err(local)?.contains(device) {
            return Ok(false);
        }
        let commit = ch.group.remove(dev, device, &|_| true).map_err(local)?;
        let r = check(self.call("POST", &Self::path(&ch.guild, &ch.channel, "mls"), Some(&s.token), &commit)?, &[201])?;
        ch.mls_pos = dec(&r.body)?.get(0).and_then(Value::as_u64).ok_or_else(|| ClientError::BadReply("seq".into()))?;
        ch.new_epoch(dev, me)?;
        self.publish_epoch(s, me, dev, state, ch)?;
        Ok(true)
    }

    /// Applies commits other members have posted since this device last looked. Returns how many epoch
    /// changes happened. Invalid or inapplicable commits are skipped, the same way by every member.
    pub fn sync_channel(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, peers: &PeerKeys, state: &GuildState, ch: &mut ChannelSession) -> Result<usize> {
        let mut changes = 0;
        loop {
            let r = check(self.call("GET", &format!("{}?after={}&limit=100", Self::path(&ch.guild, &ch.channel, "mls"), ch.mls_pos), Some(&s.token), &[])?, &[200])?;
            let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("not a list".into())) };
            if items.is_empty() {
                return Ok(changes);
            }
            for i in &items {
                let (Some(seq), Some(bytes)) = (i.get(0).and_then(Value::as_u64), i.get(1).and_then(Value::as_bytes)) else { continue };
                match ch.group.process_with_admission(dev, bytes, &|c| peers.check_cert(c), &|aad| admission_ok(state, aad)) {
                    Ok(change) if change.self_removed => {
                        // Out of the group: its later epochs cannot be derived, and nothing more can be sent.
                        ch.removed = Some(std::time::Instant::now());
                        ch.mls_pos = seq;
                        return Ok(changes);
                    }
                    Ok(_) => {
                        ch.new_epoch(dev, me)?;
                        changes += 1;
                    }
                    Err(_) => {}
                }
                ch.mls_pos = seq;
            }
        }
    }

    /// Uploads an encrypted file to a channel. The server checks it hashes to the id and keeps it unbound
    /// until a message that cites it is accepted (unbound uploads are deleted after a day).
    pub fn upload_attachment(&mut self, s: &GuildSession, ch: &ChannelSession, file: &AttachmentRef, ciphertext: &[u8]) -> Result<()> {
        let path = format!("/v1/guilds/{}/channels/{}/attachments/{}", hex(ch.guild.as_bytes()), hex(ch.channel.as_bytes()), hex(&file.id));
        check(self.call("PUT", &path, Some(&s.token), ciphertext)?, &[201]).map(|_| ())
    }

    /// Uploads encrypted file bytes as they are produced: `len` is the ciphertext's length, read from `ciphertext`. Nothing is held whole.
    pub fn upload_attachment_stream(&mut self, s: &GuildSession, ch: &ChannelSession, id: &[u8; 32], len: u64, ciphertext: &mut dyn std::io::Read) -> Result<()> {
        let path = format!("/v1/guilds/{}/channels/{}/attachments/{}", hex(ch.guild.as_bytes()), hex(ch.channel.as_bytes()), hex(id));
        check(self.transfer("PUT", &path, Some(&s.token), Some((len, ciphertext)), None)?, &[201]).map(|_| ())
    }

    /// Downloads a file's ciphertext straight into `sink` (a file on disk), at most `max` bytes. The caller checks it against the file's id.
    pub fn download_attachment_to(&mut self, s: &GuildSession, guild: &GuildId, id: &[u8; 32], sink: &mut dyn std::io::Write, max: u64) -> Result<()> {
        let path = format!("/v1/guilds/{}/attachments/{}", hex(guild.as_bytes()), hex(id));
        check(self.transfer("GET", &path, Some(&s.token), None, Some((sink, max)))?, &[200]).map(|_| ())
    }

    /// Stores the file of a custom emoji or sound under its hash (the server checks the hash).
    pub fn upload_expression(&mut self, s: &GuildSession, guild: &GuildId, hash: &[u8; 32], bytes: &[u8]) -> Result<()> {
        check(self.call("PUT", &format!("/v1/guilds/{}/expressions/{}", hex(guild.as_bytes()), hex(hash)), Some(&s.token), bytes)?, &[201]).map(|_| ())
    }

    /// Downloads the file of an emoji or sound and checks it against the hash the guild's record names.
    pub fn download_expression(&mut self, s: &GuildSession, guild: &GuildId, hash: &[u8; 32]) -> Result<Vec<u8>> {
        let r = check(self.call("GET", &format!("/v1/guilds/{}/expressions/{}", hex(guild.as_bytes()), hex(hash)), Some(&s.token), &[])?, &[200])?;
        if cryptiom_attachments::sign_only_digest(&r.body) != *hash {
            return Err(ClientError::BadReply("the server sent a file that is not the one the guild's record names".into()));
        }
        Ok(r.body)
    }

    /// Ties an uploaded file to the message that carries it.
    pub fn bind_attachment(&mut self, s: &GuildSession, guild: &GuildId, file: &AttachmentRef, message_id: &MessageId) -> Result<()> {
        let body = cbor::encode(&Obj::new().put(0, message_id.as_bytes()).build()).map_err(local)?;
        check(self.call("POST", &format!("/v1/guilds/{}/attachments/{}/bind", hex(guild.as_bytes()), hex(&file.id)), Some(&s.token), &body)?, &[200]).map(|_| ())
    }

    /// Downloads and decrypts a file. The server only ever holds ciphertext; the hash is checked before decrypting.
    pub fn download_attachment(&mut self, s: &GuildSession, guild: &GuildId, file: &AttachmentRef) -> Result<Vec<u8>> {
        let r = check(self.call("GET", &format!("/v1/guilds/{}/attachments/{}", hex(guild.as_bytes()), hex(&file.id)), Some(&s.token), &[])?, &[200])?;
        cryptiom_attachments::decrypt(file, &r.body).map_err(|e| ClientError::BadReply(format!("the file is damaged: {e}")))
    }

    /// Encrypts and sends a text message. See [`send`](Self::send).
    #[allow(clippy::too_many_arguments)]
    pub fn send_text(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, peers: &PeerKeys, state: &GuildState, ch: &mut ChannelSession, text: &str, name: &str) -> Result<Receipt> {
        self.send(s, me, dev, peers, state, ch, Outgoing::Text { text, name, reply_to: None })
    }

    /// Sends a message, edit, reaction or delete. Syncs first, so it is encrypted under the newest epoch, and
    /// retries briefly if the server has not yet seen the epoch another member just created.
    #[allow(clippy::too_many_arguments)]
    pub fn send(&mut self, s: &GuildSession, me: &DeviceIdentity, dev: &MlsDevice, peers: &PeerKeys, state: &GuildState, ch: &mut ChannelSession, out: Outgoing<'_>) -> Result<Receipt> {
        for attempt in 0..6 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_millis(150));
            }
            self.sync_channel(s, me, dev, peers, state, ch)?;
            match self.send_once(s, me, peers, state, ch, &out) {
                Err(ClientError::Server { code: ErrorCode::StaleEpoch, .. }) => {}
                other => return other,
            }
        }
        Err(ClientError::Local("the channel's keys are still changing; try again".into()))
    }

    /// The devices a restricted message is wrapped for: every device of every member who may see the channel, except the people
    /// being left out, and always your own.
    fn restricted_recipients(me: &DeviceIdentity, peers: &PeerKeys, state: &GuildState, ch: &ChannelSession) -> Vec<(DeviceId, cryptiom_crypto_suite::hpke::HpkePublicKey)> {
        let now = UtcMicros::now();
        let mut out = vec![];
        let mut add = |log: &cryptiom_account_keys::AccountKeyLog| {
            for d in log.devices().filter(|d| d.revoked_at.is_none() && d.cert.expires_at > now) {
                if let Ok(pk) = cryptiom_crypto_suite::hpke::HpkePublicKey::from_bytes(&d.cert.hpke_key) {
                    out.push((d.cert.device_id, pk));
                }
            }
        };
        add(&me.log);
        for account in state.members().filter(|a| **a != me.account && !ch.exclude.contains(a)) {
            if !state.permissions_in(account, &ch.channel).contains(Permissions::VIEW_CHANNEL) {
                continue;
            }
            if let Some(log) = peers.log_of(account) {
                add(&log);
            }
        }
        out
    }

    fn send_once(&mut self, s: &GuildSession, me: &DeviceIdentity, peers: &PeerKeys, state: &GuildState, ch: &mut ChannelSession, out: &Outgoing<'_>) -> Result<Receipt> {
        ch.sender_seq += 1;
        let targets = std::mem::take(&mut ch.mentions);
        let thread = ch.thread.take();
        let mut h = Header::new(if matches!(out, Outgoing::Delete { .. } | Outgoing::Plain { .. }) { SecurityMode::SignOnly } else { SecurityMode::Encrypted }, ch.guild, ch.channel, MessageId::new_v7(), me.account, me.device_id(), ch.sender_seq, UtcMicros::now(), state.head(), me.log.head(), Head::new(0, [0; 32]));
        // Whom the message names is declared in its signed header, so the server can tell them (see `messaging::mention`).
        if matches!(out, Outgoing::Text { .. } | Outgoing::File { .. } | Outgoing::Plain { .. } | Outgoing::Poll { .. }) {
            h.mentions = targets;
        }
        let env = if let Outgoing::Delete { target } = out {
            // A delete is visible to the server, which tombstones the target (RFC 0001 section 11.8).
            h.kind = Some(VisibleKind::Delete);
            h.target_id = Some(*target);
            SignOnlyEnvelope::sign(&me.device, h, "text/plain", vec![], vec![], None).map_err(local)?.encode()
        } else if let Outgoing::Plain { text, name, reply_to } = out {
            h.kind = Some(VisibleKind::SignOnlyMessage);
            let content = cbor::to_bytes(&Obj::new().put(0, *text).put(1, *name).build());
            SignOnlyEnvelope::sign(&me.device, h, PLAIN_CONTENT_TYPE, content, vec![], *reply_to).map_err(local)?.encode()
        } else {
            let key = ch.sender.next_key();
            h.key = Some(KeyRef { epoch: ch.current, generation: ch.generation, n: key.n });
            let restricted = !ch.exclude.is_empty();
            let recipients = if restricted { Self::restricted_recipients(me, peers, state, ch) } else { vec![] };
            let seal = |secret: Value| crate::restricted::seal(&ch.guild, &ch.channel, &recipients, &secret);
            let inner = match out {
                Outgoing::Text { text, name, reply_to } if restricted => {
                    let secret = Obj::new().put(0, *text).put(1, *name).put_opt(2, reply_to.map(|r| r.to_vec())).put(3, Value::Array(vec![])).put_opt(4, thread.map(|t| t.to_vec())).build();
                    Inner { kind: InnerKind::Message, body: Obj::new().put(0, "").put(1, "").put(2, seal(secret)?).build(), attachments: vec![], reply_to: None, thread_id: None }
                }
                Outgoing::Edit { target, text } if restricted => {
                    let secret = Obj::new().put(0, *text).build();
                    Inner { kind: InnerKind::Edit, body: Obj::new().put(0, target.as_slice()).put(1, "").put(2, seal(secret)?).build(), attachments: vec![], reply_to: None, thread_id: None }
                }
                Outgoing::File { files, caption, name } if restricted => {
                    let secret = Obj::new().put(0, *caption).put(1, *name).put(3, Value::Array(files.iter().map(AttachmentRef::to_value).collect())).put_opt(4, thread.map(|t| t.to_vec())).build();
                    Inner { kind: InnerKind::Message, body: Obj::new().put(0, "").put(1, "").put(2, seal(secret)?).build(), attachments: vec![], reply_to: None, thread_id: None }
                }
                Outgoing::System { body } if restricted => {
                    // For chosen people only: sealed so that only they can open it (a private thread's notes).
                    let secret = (*body).clone();
                    Inner { kind: InnerKind::System, body: Obj::new().put(2, seal(secret)?).build(), attachments: vec![], reply_to: None, thread_id: None }
                }
                Outgoing::System { body } => Inner { kind: InnerKind::System, body: (*body).clone(), attachments: vec![], reply_to: None, thread_id: None },
                Outgoing::Poll { question, name, options, multi, ends_at } if restricted => {
                    let secret = Obj::new().put(0, *question).put(1, *name).put(2, Value::Array(options.iter().map(|o| Value::Text(o.clone())).collect())).put(3, *multi).put_int(4, *ends_at).put_opt(5, thread.map(|t| t.to_vec())).build();
                    Inner { kind: InnerKind::Poll, body: Obj::new().put(0, "").put(1, "").put(5, seal(secret)?).build(), attachments: vec![], reply_to: None, thread_id: None }
                }
                Outgoing::Vote { target, choices } if restricted => {
                    let secret = Obj::new().put(0, Value::Array(choices.iter().map(|c| Value::from(*c)).collect())).build();
                    Inner { kind: InnerKind::Vote, body: Obj::new().put(0, target.as_slice()).put(2, seal(secret)?).build(), attachments: vec![], reply_to: None, thread_id: None }
                }
                Outgoing::Reaction { target, emoji, add } if restricted => {
                    let secret = Obj::new().put(0, *emoji).build();
                    Inner { kind: if *add { InnerKind::Reaction } else { InnerKind::ReactionRemove }, body: Obj::new().put(0, target.as_slice()).put(2, seal(secret)?).build(), attachments: vec![], reply_to: None, thread_id: None }
                }
                Outgoing::Poll { question, name, options, multi, ends_at } => Inner { kind: InnerKind::Poll, body: Obj::new().put(0, *question).put(1, *name).put(2, Value::Array(options.iter().map(|o| Value::Text(o.clone())).collect())).put(3, *multi).put_int(4, *ends_at).build(), attachments: vec![], reply_to: None, thread_id: thread },
                Outgoing::Vote { target, choices } => Inner { kind: InnerKind::Vote, body: Obj::new().put(0, target.as_slice()).put(1, Value::Array(choices.iter().map(|c| Value::from(*c)).collect())).build(), attachments: vec![], reply_to: None, thread_id: None },
                Outgoing::Text { text, name, reply_to } => Inner { kind: InnerKind::Message, body: Obj::new().put(0, *text).put(1, *name).build(), attachments: vec![], reply_to: *reply_to, thread_id: thread },
                Outgoing::Edit { target, text } => Inner { kind: InnerKind::Edit, body: Obj::new().put(0, target.as_slice()).put(1, *text).build(), attachments: vec![], reply_to: None, thread_id: None },
                Outgoing::Reaction { target, emoji, add } => Inner { kind: if *add { InnerKind::Reaction } else { InnerKind::ReactionRemove }, body: Obj::new().put(0, target.as_slice()).put(1, *emoji).build(), attachments: vec![], reply_to: None, thread_id: None },
                Outgoing::File { files, caption, name } => Inner { kind: InnerKind::Message, body: Obj::new().put(0, *caption).put(1, *name).build(), attachments: files.iter().map(AttachmentRef::to_value).collect(), reply_to: None, thread_id: thread },
                Outgoing::Delete { .. } | Outgoing::Plain { .. } => return Err(local("internal error: a signed-only message was sent down the encrypted-message path")),
            };
            EncryptedEnvelope::seal(&me.device, h, &inner, &key).map_err(local)?.encode()
        };
        let r = check(self.call("POST", &format!("/v1/guilds/{}/messages", hex(ch.guild.as_bytes())), Some(&s.token), &env)?, &[201])?;
        let receipt = Receipt::decode(&r.body).map_err(|e| ClientError::BadReply(e.to_string()))?;
        receipt.verify_signature(&self.pinned).map_err(|_| ClientError::WrongServer("the receipt is not signed by this installation"))?;
        if !receipt.matches_envelope(&env) {
            return Err(ClientError::BadReply("the receipt is for a different message".into()));
        }
        Ok(receipt)
    }

    /// Reads and decrypts messages not returned before. Each is checked: the server's receipt signature,
    /// the receipt-to-envelope match, and the sender's device signature.
    pub fn read(&mut self, s: &GuildSession, dev: &MlsDevice, me: &DeviceIdentity, peers: &PeerKeys, state: &GuildState, ch: &mut ChannelSession) -> Result<Vec<Message>> {
        self.sync_channel(s, me, dev, peers, state, ch)?;
        let r = check(self.call("GET", &format!("{}?after={}&limit=100", Self::path(&ch.guild, &ch.channel, "messages"), ch.last_seq), Some(&s.token), &[])?, &[200])?;
        let Value::Array(items) = dec(&r.body)? else { return Err(ClientError::BadReply("not a list".into())) };
        let mut out = Vec::new();
        for i in &items {
            let Some(seq) = i.get(0).and_then(Value::as_u64) else { continue };
            let receipt = Receipt::from_value(i.get(2).ok_or_else(|| ClientError::BadReply("receipt".into()))?).map_err(|e| ClientError::BadReply(e.to_string()))?;
            receipt.verify_signature(&self.pinned).map_err(|_| ClientError::WrongServer("a receipt is not signed by this installation"))?;
            ch.last_seq = ch.last_seq.max(seq);
            let mid = hex(receipt.message_id.as_bytes());
            let base = |sender, device, kind| Message { id: mid.clone(), kind, reply_to: None, files: vec![], channel_seq: seq, sender, device, text: String::new(), name: String::new(), accepted_at: receipt.server_accepted_at, readable: false, sealing: Sealing::Channel, msg_key: None, inner_key: None, mentions_you: false, mentions: Vec::new(), thread: None };
            // Does the message name you: your account, a role you hold, or everyone (from someone who may). `@online` is only known to the
            // server, which says so in a ping.
            let names_me = |h: &Header| -> bool {
                h.sender != me.account
                    && (h.mentions.accounts.contains(&me.account)
                        || state.member_roles(&me.account).is_some_and(|mine| h.mentions.roles.iter().any(|r| mine.contains(r)))
                        || (h.mentions.everyone && state.permissions_in(&h.sender, &h.channel_id).contains(Permissions::MENTION_EVERYONE)))
            };
            let Some(env_bytes) = i.get(1).and_then(Value::as_bytes) else {
                // The server tombstoned this message (it was deleted): there is no ciphertext left to read.
                out.push(base(AccountRef::new(cryptiom_core::IssuerId::from_bytes([0; 16]), cryptiom_core::SubjectId::from_bytes([0; 16])), DeviceId::from_bytes([0; 16]), MessageKind::Delete { target: mid.clone() }));
                continue;
            };
            if !receipt.matches_envelope(env_bytes) {
                return Err(ClientError::BadReply("a receipt does not match its message".into()));
            }
            let header = peek_header(env_bytes).map_err(|e| ClientError::BadReply(e.message.unwrap_or_default()))?;
            let sender_key = peers.device_key_for(&header.sender, &header.sender_device).ok_or_else(|| ClientError::BadReply("unknown sender device".into()))?;
            if header.mode == SecurityMode::SignOnly {
                let env = SignOnlyEnvelope::decode(env_bytes).map_err(|e| ClientError::BadReply(e.to_string()))?;
                env.verify(&sender_key).map_err(|e| ClientError::BadReply(format!("a message failed verification: {e}")))?;
                if let (Some(VisibleKind::Delete), Some(t)) = (header.kind, header.target_id) {
                    let mut m = base(header.sender, header.sender_device, MessageKind::Delete { target: hex(&t) });
                    m.readable = true;
                    out.push(m);
                } else if header.kind == Some(VisibleKind::SignOnlyMessage) {
                    let mut m = base(header.sender, header.sender_device, MessageKind::Text);
                    m.mentions_you = names_me(&header);
                    m.mentions = header.mentions.accounts.iter().map(|a| hex(&[a.issuer.as_bytes().as_slice(), a.subject.as_bytes().as_slice()].concat())).collect();
                    m.sealing = Sealing::Plain;
                    m.readable = true;
                    m.reply_to = env.reply_to.map(|r| hex(&r));
                    // Ours carry the text and display name as CBOR; anyone else's content is plain text.
                    let parsed = (env.content_type == PLAIN_CONTENT_TYPE).then(|| cbor::decode(&env.content, cbor::Limits::new(MAX_PLAIN_TEXT * 4 + 1024)).ok()).flatten().and_then(|v| Reader::new(&v, &[0, 1]).ok().map(|r| (r.text(0).unwrap_or_default().to_owned(), r.text(1).unwrap_or_default().chars().take(64).collect::<String>())));
                    match parsed {
                        Some((text, name)) => {
                            m.text = text;
                            m.name = name;
                        }
                        None => m.text = String::from_utf8_lossy(&env.content).into_owned(),
                    }
                    out.push(m);
                }
                continue;
            }
            let env = EncryptedEnvelope::decode(env_bytes).map_err(|e| ClientError::BadReply(e.to_string()))?;
            let h = &env.header;
            let mut m = base(h.sender, h.sender_device, MessageKind::Text);
            m.mentions_you = names_me(h);
            m.mentions = h.mentions.accounts.iter().map(|a| hex(&[a.issuer.as_bytes().as_slice(), a.subject.as_bytes().as_slice()].concat())).collect();
            if let Some(kr) = h.key
                && let Some(keys) = ch.epochs.get_mut(&kr.epoch)
            {
                let chain = match keys.receivers.entry((h.sender_device, kr.generation)) {
                    std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::hash_map::Entry::Vacant(e) => e.insert(ReceiverChain::new(&keys.ces, &h.sender_device, kr.generation).map_err(local)?),
                };
                let key = chain.key_for(kr.n, UtcMicros::now()).map_err(local)?;
                m.msg_key = Some(*key.as_bytes());
                let inner = env.open(&key, &sender_key).map_err(|e| ClientError::BadReply(format!("a message failed verification: {e}")))?;
                let target = || inner.body.get(0).and_then(Value::as_bytes).map(hex);
                match inner.kind {
                    InnerKind::Message if inner.body.get(2).and_then(Value::as_bytes).is_some() => {
                        // Sealed for particular people. If this device was left out it cannot open it, and the message stays
                        // unreadable (the screen says so).
                        let sealed = inner.body.get(2).and_then(Value::as_bytes).unwrap_or_default();
                        m.sealing = Sealing::Restricted;
                        if let Some((plain, inner_key)) = crate::restricted::open_keyed(sealed, &h.guild_id, &h.channel_id, &me.device_id(), &me.device_hpke)
                            && let Ok(r) = Reader::new(&plain, &[0, 1, 2, 3, 4])
                        {
                            m.inner_key = Some(inner_key);
                            m.text = r.text(0).unwrap_or_default().to_owned();
                            m.name = r.text(1).unwrap_or_default().chars().take(64).collect();
                            m.reply_to = r.opt_bytes_n::<16>(2).ok().flatten().map(|b| hex(&b));
                            m.thread = r.opt_bytes_n::<16>(4).ok().flatten().map(|b| hex(&b));
                            m.files = r.array(3).map(|a| a.iter().filter_map(|v| AttachmentRef::from_value(v).ok()).take(10).collect()).unwrap_or_default();
                            m.readable = true;
                        }
                    }
                    InnerKind::Edit if inner.body.get(2).and_then(Value::as_bytes).is_some() => {
                        let sealed = inner.body.get(2).and_then(Value::as_bytes).unwrap_or_default();
                        let Some(plain) = crate::restricted::open(sealed, &h.guild_id, &h.channel_id, &me.device_id(), &me.device_hpke) else { continue };
                        if let (Some(t), Ok(r)) = (target(), Reader::new(&plain, &[0])) {
                            m.kind = MessageKind::Edit { target: t };
                            m.text = r.text(0).unwrap_or_default().to_owned();
                            m.readable = true;
                        }
                    }
                    InnerKind::Message => {
                        if let Some(text) = inner.body.get(0).and_then(Value::as_text) {
                            m.text = text.to_owned();
                            m.name = inner.body.get(1).and_then(Value::as_text).unwrap_or_default().chars().take(64).collect();
                            m.reply_to = inner.reply_to.map(|r| hex(&r));
                            m.thread = inner.thread_id.map(|t| hex(&t));
                            m.files = inner.attachments.iter().filter_map(|a| AttachmentRef::from_value(a).ok()).take(10).collect();
                            m.readable = true;
                        }
                    }
                    InnerKind::Edit => {
                        if let (Some(t), Some(text)) = (target(), inner.body.get(1).and_then(Value::as_text)) {
                            m.kind = MessageKind::Edit { target: t };
                            m.text = text.to_owned();
                            m.readable = true;
                        }
                    }
                    InnerKind::Poll if inner.body.get(5).and_then(Value::as_bytes).is_some() => {
                        // A poll sealed for particular people; if this device was left out it shows as unreadable, like a message.
                        let sealed = inner.body.get(5).and_then(Value::as_bytes).unwrap_or_default();
                        m.sealing = Sealing::Restricted;
                        if let Some(plain) = crate::restricted::open(sealed, &h.guild_id, &h.channel_id, &me.device_id(), &me.device_hpke)
                            && let Ok(r) = Reader::new(&plain, &[0, 1, 2, 3, 4, 5])
                        {
                            let options: Vec<String> = r.array(2).map(|a| a.iter().filter_map(|o| o.as_text().map(|t| t.chars().take(MAX_POLL_OPTION).collect::<String>())).collect()).unwrap_or_default();
                            if (2..=MAX_POLL_OPTIONS).contains(&options.len()) {
                                m.text = r.text(0).unwrap_or_default().chars().take(MAX_POLL_QUESTION).collect();
                                m.name = r.text(1).unwrap_or_default().chars().take(64).collect();
                                m.thread = r.opt_bytes_n::<16>(5).ok().flatten().map(|b| hex(&b));
                                m.kind = MessageKind::Poll { options, multi: r.bool(3).unwrap_or(false), ends_at: r.i64(4).unwrap_or(0) };
                                m.readable = true;
                            }
                        }
                    }
                    InnerKind::Poll => {
                        let options: Vec<String> = inner.body.get(2).and_then(|v| if let Value::Array(a) = v { Some(a.iter().filter_map(|o| o.as_text().map(|t| t.chars().take(MAX_POLL_OPTION).collect::<String>())).collect()) } else { None }).unwrap_or_default();
                        if let Some(q) = inner.body.get(0).and_then(Value::as_text)
                            && (2..=MAX_POLL_OPTIONS).contains(&options.len())
                        {
                            m.text = q.chars().take(MAX_POLL_QUESTION).collect();
                            m.name = inner.body.get(1).and_then(Value::as_text).unwrap_or_default().chars().take(64).collect();
                            m.thread = inner.thread_id.map(|t| hex(&t));
                            m.kind = MessageKind::Poll { options, multi: matches!(inner.body.get(3), Some(Value::Bool(true))), ends_at: inner.body.get(4).and_then(Value::as_i64).unwrap_or(0) };
                            m.readable = true;
                        }
                    }
                    InnerKind::System if inner.body.get(2).and_then(Value::as_bytes).is_some() => {
                        let sealed = inner.body.get(2).and_then(Value::as_bytes).unwrap_or_default();
                        if let Some(plain) = crate::restricted::open(sealed, &h.guild_id, &h.channel_id, &me.device_id(), &me.device_hpke) {
                            m.kind = MessageKind::System { body: plain };
                            m.readable = true;
                        }
                    }
                    InnerKind::System => {
                        m.kind = MessageKind::System { body: inner.body.clone() };
                        m.readable = true;
                    }
                    InnerKind::Vote if inner.body.get(2).and_then(Value::as_bytes).is_some() => {
                        let sealed = inner.body.get(2).and_then(Value::as_bytes).unwrap_or_default();
                        let Some(plain) = crate::restricted::open(sealed, &h.guild_id, &h.channel_id, &me.device_id(), &me.device_hpke) else { continue };
                        if let (Some(t), Ok(r)) = (target(), Reader::new(&plain, &[0]))
                            && let Ok(c) = r.array(0)
                        {
                            let choices: Vec<u32> = c.iter().filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok())).take(MAX_POLL_OPTIONS).collect();
                            m.kind = MessageKind::Vote { target: t, choices };
                            m.readable = true;
                        }
                    }
                    InnerKind::Vote => {
                        if let (Some(t), Some(Value::Array(c))) = (target(), inner.body.get(1)) {
                            let choices: Vec<u32> = c.iter().filter_map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok())).take(MAX_POLL_OPTIONS).collect();
                            m.kind = MessageKind::Vote { target: t, choices };
                            m.readable = true;
                        }
                    }
                    InnerKind::Reaction | InnerKind::ReactionRemove if inner.body.get(2).and_then(Value::as_bytes).is_some() => {
                        let sealed = inner.body.get(2).and_then(Value::as_bytes).unwrap_or_default();
                        let Some(plain) = crate::restricted::open(sealed, &h.guild_id, &h.channel_id, &me.device_id(), &me.device_hpke) else { continue };
                        if let (Some(t), Ok(r)) = (target(), Reader::new(&plain, &[0])) {
                            m.kind = MessageKind::Reaction { target: t, emoji: r.text(0).unwrap_or_default().chars().take(40).collect(), add: inner.kind == InnerKind::Reaction };
                            m.readable = true;
                        }
                    }
                    InnerKind::Reaction | InnerKind::ReactionRemove => {
                        if let (Some(t), Some(e)) = (target(), inner.body.get(1).and_then(Value::as_text)) {
                            m.kind = MessageKind::Reaction { target: t, emoji: e.chars().take(40).collect(), add: inner.kind == InnerKind::Reaction };
                            m.readable = true;
                        }
                    }
                }
            }
            out.push(m);
        }
        Ok(out)
    }
}

impl ChannelSession {
    fn new(guild: GuildId, channel: ChannelId, group: MlsChannel, dev: &MlsDevice, me: &DeviceIdentity) -> Result<Self> {
        let epoch = group.epoch();
        let ces = group.epoch_secret(dev).map_err(local)?;
        let sender = SenderChain::new(&ces, &me.device_id(), 0).map_err(local)?;
        let mut epochs = BTreeMap::new();
        epochs.insert(epoch, EpochKeys { ces, receivers: HashMap::new() });
        Ok(Self { guild, channel, group, epochs, current: epoch, generation: 0, sender, sender_seq: 0, mls_pos: 0, last_seq: 0, removed: None, exclude: Vec::new(), mentions: Default::default(), thread: None })
    }

    /// The group moved to a new epoch: derive its secret and start a fresh sender chain.
    fn new_epoch(&mut self, dev: &MlsDevice, me: &DeviceIdentity) -> Result<()> {
        let epoch = self.group.epoch();
        let ces = self.group.epoch_secret(dev).map_err(local)?;
        self.generation += 1;
        self.sender = SenderChain::new(&ces, &me.device_id(), self.generation).map_err(local)?;
        self.epochs.insert(epoch, EpochKeys { ces, receivers: HashMap::new() });
        self.current = epoch;
        Ok(())
    }

    pub fn epoch(&self) -> u64 {
        self.current
    }

    /// Whether this device was taken out of the channel's key group.
    pub fn is_removed(&self) -> bool {
        self.removed.is_some()
    }

    /// How long ago this device was taken out of the group. A device that is still a guild member rejoins only
    /// after a grace period, so it cannot undo a removal that is still in progress.
    pub fn removed_for(&self) -> std::time::Duration {
        self.removed.map_or(std::time::Duration::ZERO, |t| t.elapsed())
    }

    /// A re-joined session continues where the old one stopped, so nothing is shown twice.
    pub fn continue_from(&mut self, old: &ChannelSession) {
        self.last_seq = old.last_seq;
        self.sender_seq = old.sender_seq;
    }

    /// Every device that currently holds this channel's keys, as the key group lists them. Not vouched for:
    /// the caller verifies each certificate against its owner's key log.
    pub fn keyed_certs(&self) -> Result<Vec<cryptiom_account_keys::DeviceCert>> {
        self.group.member_certs().map_err(local)
    }

    /// This device's position in the channel's key group: the leaf number that names its media keys.
    pub fn leaf_of(&self, device: &DeviceId) -> Option<u32> {
        self.group.member_index(device)
    }

    /// Whether this session's MLS group is still live on this device.
    pub fn is_active(&self) -> bool {
        self.group.is_active()
    }

    pub fn snapshot(&self) -> ChannelSnapshot {
        ChannelSnapshot { guild: self.guild, channel: self.channel, epochs: self.epochs.iter().map(|(e, k)| (*e, *k.ces.as_bytes())).collect(), current: self.current, generation: self.generation, sender_seq: self.sender_seq, mls_pos: self.mls_pos, last_seq: self.last_seq }
    }

    /// Resumes a channel after a restart. The MLS state must have been restored into `dev`. Sender keys
    /// restart on a new generation, so no key is ever used twice.
    pub fn restore(snap: ChannelSnapshot, dev: &MlsDevice, me: &DeviceIdentity) -> Result<Self> {
        let group = dev.load_group(snap.channel).map_err(local)?.ok_or_else(|| local("this device no longer holds the channel's group"))?;
        let epochs: BTreeMap<u64, EpochKeys> = snap.epochs.iter().map(|(e, k)| (*e, EpochKeys { ces: ChannelEpochSecret::from_bytes(*k), receivers: HashMap::new() })).collect();
        let generation = snap.generation + 1;
        let current = epochs.get(&snap.current).ok_or_else(|| local("saved channel state has no current epoch"))?;
        let sender = SenderChain::new(&current.ces, &me.device_id(), generation).map_err(local)?;
        Ok(Self { guild: snap.guild, channel: snap.channel, group, epochs, current: snap.current, generation, sender, sender_seq: snap.sender_seq, mls_pos: snap.mls_pos, last_seq: snap.last_seq, removed: None, exclude: Vec::new(), mentions: Default::default(), thread: None })
    }
}

#[cfg(test)]
mod log_tests {
    use super::*;
    use cryptiom_core::{IssuerId, SubjectId};
    use cryptiom_crypto_suite::sign::SigningKey;

    fn chain(key: &SigningKey, who: AccountRef, n: usize, tag: &[u8]) -> Vec<GuildEvent> {
        let mut log: Vec<GuildEvent> = vec![];
        for i in 0..n {
            let body = if i == 0 { EventBody::GuildCreate { guild_id: GuildId::from_bytes([1; 16]), meta: tag.to_vec(), min_suite: SuiteId::V1, everyone_permissions: 0 } } else { EventBody::SettingsUpdate { meta: tag.to_vec() } };
            let ev = GuildEvent::new(key, who, log.last().map(GuildEvent::head), UtcMicros::from_unix_micros(i as i64), body);
            log.push(ev);
        }
        log
    }

    #[test]
    fn a_shorter_log_is_a_rollback_a_longer_one_is_normal_and_a_different_one_is_a_fork() {
        let (key, who) = (SigningKey::generate().unwrap(), AccountRef::new(IssuerId::random(), SubjectId::random()));
        let known = chain(&key, who, 5, b"a");
        assert_eq!(compare_logs(&known, &known), LogCheck::Consistent);
        assert_eq!(compare_logs(&known[..3], &known), LogCheck::Consistent, "the server is ahead of what we saw");
        assert_eq!(compare_logs(&known, &known[..3]), LogCheck::Behind { missing: 2 });
        assert_eq!(compare_logs(&[], &known), LogCheck::Consistent, "nothing seen yet");

        // Same length or shorter, but a different event at position 3: a different history, not a rollback.
        let mut other = known[..3].to_vec();
        let alt = GuildEvent::new(&key, who, Some(other[2].head()), UtcMicros::from_unix_micros(99), EventBody::SettingsUpdate { meta: b"different".to_vec() });
        other.push(alt);
        assert_eq!(compare_logs(&known, &other), LogCheck::Fork { at: 3 });
        let diverged = chain(&key, who, 5, b"c");
        assert_eq!(compare_logs(&known, &diverged), LogCheck::Fork { at: 0 });
    }
}

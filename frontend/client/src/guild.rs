//! Talking to a Guild Server: login (RFC 0001 section 8.3), guilds, invites, channels and encrypted messages.
//!
//! Keys for a channel come from its MLS group. The first member creates the group; everyone else joins by
//! external commit citing their admission (RFC 0001 section 9.4), so nobody has to be online. Each epoch has
//! its own channel epoch secret; this device keeps the ones it was a member for, and cannot read messages
//! from before it joined.

use std::collections::{BTreeMap, HashMap};

use std::time::Duration;

use shared_attachments::AttachmentRef;

use shared_core::{AccountRef, ChannelId, DeviceId, ErrorCode, GuildId, Head, InstallationId, IssuerId, MessageId, SubjectId, UtcMicros};

use crypto_suite::SuiteId;

use crypto_suite::sign::{Signature, VerifyingKey};

use group_keys::ces::ChannelEpochSecret;

use group_keys::epoch::{ChannelEpochRecord, Recipients, ShardTarget};

use group_keys::mls::{MlsChannel, MlsDevice};

use group_keys::ratchet::{HistoryChain, SenderChain};

use guild_state::{EventBody, GuildEvent, GuildState, Permissions, Webhook, WebhookId};

use shared_invites::{Invite, InviteExtras, InviteId, NewInvite, ParsedLink};

use messaging::{EncryptedEnvelope, Header, Inner, InnerKind, KeyRef, Receipt, SecurityMode, SignOnlyEnvelope, VisibleKind, peek_header};

use server_trust::{installation_id, verify_proof};

use sessions::{AccessAssertion, sign_guild_login};

use wire::{Obj, Reader, Value, cbor};

use crate::identity::{DeviceIdentity, IdentityServer, check};

use crate::peers::PeerKeys;

use crate::transport::{Response, Transport};

use crate::{ClientError, Result};

pub use constants::frontend::client::guild::NEVER_EXPIRES;

pub struct GuildServer<T: Transport> {
    t: T,
    pinned: VerifyingKey,
    verified_epoch: Option<u64>,
    pub installation: InstallationId,
    /// Single-use, tied to this connection: the login must be made on the connection that fetched it.
    nonce: [u8; 32],
    /// The realms this server trusts, fetched once per connection.
    realm_cache: Option<Vec<(shared_core::IssuerId, VerifyingKey)>>,
}

pub use constants::frontend::client::guild::MAX_POLL_QUESTION;

pub use constants::frontend::client::guild::MAX_POLL_OPTION;

pub use constants::frontend::client::guild::MAX_POLL_OPTIONS;

pub use constants::frontend::client::guild::MAX_PLAIN_TEXT;

use constants::frontend::client::guild::PLAIN_CONTENT_TYPE;

#[cfg(test)]
mod log_tests;


mod session;
mod channels;
mod files;
mod invites;
mod log;
mod messages;
mod moving;
mod presence;
mod reports;
mod types;
mod util;
mod voice;

#[allow(unused_imports)]
pub use self::types::*;
#[allow(unused_imports)]
pub use self::session::*;
#[allow(unused_imports)]
pub use self::util::*;

impl<T: Transport> GuildServer<T> {
    /// Connects, checks the installation binding against `pinned`, and keeps the login nonce.
    pub fn open(mut t: T, pinned: VerifyingKey) -> Result<Self> {
        let epoch = t.connect()?;
        let v = dec(&check(t.call("GET", "/v1/hello", None, &[])?, &[200])?.body)?;
        Self::finish_open(t, epoch, &v, pinned)
    }

    /// Connects to a server known only by what it says about itself (a short invite link has a host name and a code, no key). The binding proof is checked against
    /// the key the server offers, which proves only that this connection ends at whoever holds that key: **the caller must check [`GuildServer::installation`]
    /// against something it trusts (the invite, which the code vouches for) before it signs in or sends anything.**
    pub fn open_offered(mut t: T) -> Result<Self> {
        let epoch = t.connect()?;
        let v = dec(&check(t.call("GET", "/v1/hello", None, &[])?, &[200])?.body)?;
        let offered: [u8; 32] = v.get(5).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| ClientError::BadReply("this server did not offer its key".into()))?;
        let key = VerifyingKey::from_bytes(&offered).map_err(|_| ClientError::BadReply("the key this server offered is not valid".into()))?;
        Self::finish_open(t, epoch, &v, key)
    }

    pub(super) fn finish_open(t: T, epoch: u64, v: &Value, pinned: VerifyingKey) -> Result<Self> {
        let exporter = t.exporter().ok_or_else(|| ClientError::Network("no TLS exporter".into()))?;
        let proof = Signature::from_bytes(v.get(1).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| ClientError::BadReply("proof".into()))?);
        verify_proof(&pinned, &exporter, &proof).map_err(|_| ClientError::WrongServer("the binding proof does not verify"))?;
        let nonce = v.get(3).and_then(Value::as_bytes).and_then(|b| b.try_into().ok()).ok_or_else(|| ClientError::BadReply("nonce".into()))?;
        Ok(Self { installation: installation_id(&pinned), t, pinned, verified_epoch: Some(epoch), nonce, realm_cache: None })
    }

    /// The key this connection was bound to.
    pub fn key(&self) -> VerifyingKey {
        self.pinned
    }

    pub(super) fn call(&mut self, method: &str, path: &str, bearer: Option<&str>, body: &[u8]) -> Result<Response> {
        let epoch = self.t.connect()?;
        if self.verified_epoch != Some(epoch) {
            // A new connection has a new binding and a new nonce: the caller must log in again on it.
            return Err(ClientError::Network("the connection was re-made; sign in again".into()));
        }
        self.t.call(method, path, bearer, body)
    }

    /// Like `call`, for a file too big for memory: see `Transport::transfer`.
    pub(super) fn transfer(&mut self, method: &str, path: &str, bearer: Option<&str>, upload: Option<(u64, &mut dyn std::io::Read)>, sink: Option<(&mut dyn std::io::Write, u64)>) -> Result<Response> {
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
}

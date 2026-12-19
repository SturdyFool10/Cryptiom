//! What the state keeps about invites, webhooks, admissions and shards, and how device keys are looked up.

use super::*;

/// Resolves an author's device key. The caller has already verified the device certificate chain
/// against the author's Account Key Log; this crate only checks that the event matches the key.
pub trait DeviceKeys {
    fn device_key(&self, account: &AccountRef, device: &DeviceId) -> Option<VerifyingKey>;

    /// Whether an event by a device this resolver does not know is taken as it stands instead of refused. A server replaying the log it stored (which it checked as each
    /// event came in, or which an Administrator moved to it from another server) says yes, as it may not know the keys of every member's devices until they sign in; a
    /// client, and a server checking a new event, say no. The hash chain still holds the events in order whatever this says.
    fn trusts_unknown(&self) -> bool {
        false
    }
}

/// A simple in-memory resolver, used by tests and by clients that cache verified keys.
#[derive(Default)]
pub struct MapKeys(pub HashMap<(AccountRef, DeviceId), VerifyingKey>);

impl MapKeys {
    pub fn insert(&mut self, account: AccountRef, key: VerifyingKey) {
        self.0.insert((account, key.device_id()), key);
    }
}

impl DeviceKeys for MapKeys {
    fn device_key(&self, account: &AccountRef, device: &DeviceId) -> Option<VerifyingKey> {
        self.0.get(&(*account, *device)).copied()
    }
}

#[derive(Clone, Debug)]
pub struct InviteRecord {
    pub invite: Invite,
    pub revoked: bool,
    /// Admissions through this invite; every client counts them, so a server cannot exceed `max_uses` unnoticed.
    pub uses: u64,
}

/// An incoming webhook as the log has left it. Revoking keeps the record, so the history stays explainable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookRecord {
    pub webhook: Webhook,
    pub created_by: AccountRef,
    pub revoked: bool,
}

/// Public record of who joined, how, and when (RFC 0001 section 9.4: admissions are visible).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionRecord {
    pub account: AccountRef,
    pub invite: Option<InviteId>,
    pub admitted_by: AccountRef,
    pub seq: u64,
    pub at: UtcMicros,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardRecord {
    pub shard_epoch: u64,
    pub tree_hash: [u8; 32],
    pub ces_commit: Option<[u8; 32]>,
    pub root_key: Option<[u8; 32]>,
    pub committed_by: AccountRef,
}

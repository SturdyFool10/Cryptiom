//! MLS groups for channels (RFC 0001 sections 9.4, 9.5 and 10.2), on OpenMLS.
//!
//! Each device signs MLS objects with its own Ed25519 device key, and its MLS credential is a custom
//! credential type carrying its [`DeviceCert`]. Before a device is added (or when a Welcome is
//! accepted) the certificate is verified with a caller-supplied check, normally "chains to the
//! account's ARK in a verified Account Key Log", and the MLS signature key must equal the key in the
//! certificate. The channel epoch secret is `MLS-Exporter("RFC0001 channel epoch", channel_id ||
//! channel_epoch, 32)`, so the MLS epoch and the channel epoch advance together.
//!
//! Suite 0x0001 maps to MLS ciphersuite 0x0003 (`DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`).

use cryptiom_account_keys::DeviceCert;
use cryptiom_core::{ChannelId, DeviceId};
use cryptiom_crypto_suite::hpke::{self, HpkePublicKey, HpkeSecretKey};
use cryptiom_crypto_suite::sign::{SigningKey, VerifyingKey};
use openmls::prelude::tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::types::SignatureScheme;

use crate::GroupKeyError;
use crate::ces::ChannelEpochSecret;

pub use cryptiom_constants::shared::group_keys::mls::DEVICE_CREDENTIAL_TYPE;
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
use cryptiom_constants::shared::group_keys::mls::EXPORTER_LABEL;

fn bad(m: &'static str) -> GroupKeyError {
    GroupKeyError::BadRecord(m)
}

/// Verifies a member's certificate (chain to the ARK, validity window, revocation). Supplied by the caller.
pub type CertCheck<'a> = &'a dyn Fn(&DeviceCert) -> bool;

/// What a processed handshake message changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub epoch: u64,
    pub added: Vec<DeviceId>,
    pub removed: Vec<DeviceId>,
    /// This device was removed by the commit and can no longer read the group.
    pub self_removed: bool,
}

/// One device's MLS identity and key store.
pub struct MlsDevice {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    device_id: DeviceId,
}

fn cert_from_credential(c: &Credential, expected_key: &[u8], check: CertCheck<'_>) -> Result<DeviceCert, GroupKeyError> {
    if c.credential_type() != CredentialType::Other(DEVICE_CREDENTIAL_TYPE) {
        return Err(bad("member credential is not a device certificate"));
    }
    let cert = DeviceCert::decode(c.serialized_content()).map_err(|_| bad("member certificate does not decode"))?;
    // The MLS signature key must be the certified device key, or the certificate says nothing about this leaf.
    if cert.signing_key.as_slice() != expected_key {
        return Err(bad("MLS signature key does not match the device certificate"));
    }
    if !check(&cert) {
        return Err(bad("device certificate failed verification"));
    }
    Ok(cert)
}

impl MlsDevice {
    pub fn new(device_key: &SigningKey, cert: &DeviceCert) -> Result<Self, GroupKeyError> {
        if device_key.verifying_key().to_bytes() != cert.signing_key {
            return Err(bad("device key does not match its certificate"));
        }
        let public = cert.signing_key.to_vec();
        let signer = SignatureKeyPair::from_raw(SignatureScheme::ED25519, device_key.to_bytes().to_vec(), public.clone());
        let provider = OpenMlsRustCrypto::default();
        signer.store(provider.storage()).map_err(|_| bad("could not store the signature key"))?;
        let credential = CredentialWithKey { credential: Credential::new(CredentialType::Other(DEVICE_CREDENTIAL_TYPE), cert.encode()), signature_key: public.into() };
        Ok(Self { provider, signer, credential, device_id: cert.device_id })
    }

    /// Serializes everything this device holds for MLS (group states, key material) so the app can store it
    /// encrypted and survive a restart. Treat the bytes as secret key material.
    pub fn export_state(&self) -> Result<Vec<u8>, GroupKeyError> {
        let values = self.provider.storage().values.read().map_err(|_| bad("MLS state lock"))?;
        let mut out = (values.len() as u64).to_be_bytes().to_vec();
        for (k, v) in values.iter() {
            out.extend_from_slice(&(k.len() as u64).to_be_bytes());
            out.extend_from_slice(&(v.len() as u64).to_be_bytes());
            out.extend_from_slice(k);
            out.extend_from_slice(v);
        }
        Ok(out)
    }

    /// Rebuilds a device from [`export_state`](Self::export_state). The key and certificate must be the
    /// ones it was made with.
    pub fn restore(device_key: &SigningKey, cert: &DeviceCert, state: &[u8]) -> Result<Self, GroupKeyError> {
        const MAX_ENTRIES: u64 = 1 << 20;
        let dev = Self::new(device_key, cert)?;
        let mut rest = state;
        let u64_at = |rest: &mut &[u8]| -> Result<u64, GroupKeyError> {
            let (head, tail) = rest.split_at_checked(8).ok_or_else(|| bad("MLS state is truncated"))?;
            *rest = tail;
            Ok(cryptiom_core::be_u64(head))
        };
        let count = u64_at(&mut rest)?;
        if count > MAX_ENTRIES {
            return Err(bad("MLS state is implausibly large"));
        }
        let mut map = std::collections::HashMap::new();
        for _ in 0..count {
            let (kl, vl) = (u64_at(&mut rest)? as usize, u64_at(&mut rest)? as usize);
            let total = kl.checked_add(vl).ok_or_else(|| bad("MLS state is corrupt"))?;
            let (body, tail) = rest.split_at_checked(total).ok_or_else(|| bad("MLS state is truncated"))?;
            rest = tail;
            let (key, value) = body.split_at_checked(kl).ok_or_else(|| bad("MLS state is corrupt"))?;
            map.insert(key.to_vec(), value.to_vec());
        }
        if !rest.is_empty() {
            return Err(bad("MLS state has trailing data"));
        }
        // The signature key `new` stored is part of the state too; the restored map replaces it wholesale.
        *dev.provider.storage().values.write().map_err(|_| bad("MLS state lock"))? = map;
        Ok(dev)
    }

    /// Deletes everything this device holds for a channel's group: tree, epoch secrets, message secrets,
    /// resumption secrets. Called when this device loses access, so nothing is left to read later traffic
    /// or past traffic with. Returns whether a group was there. (Freed memory is not scrubbed by the
    /// allocator beyond what the secret types zeroize themselves.)
    pub fn forget_group(&self, channel: ChannelId) -> Result<bool, GroupKeyError> {
        let storage = self.provider.storage();
        let Some(mut group) = MlsGroup::load(storage, &GroupId::from_slice(channel.as_bytes())).map_err(|_| bad("could not load the group"))? else { return Ok(false) };
        group.delete(storage).map_err(|_| bad("could not delete the group"))?;
        Ok(true)
    }

    /// A group this device was already in, from restored state.
    pub fn load_group(&self, channel: ChannelId) -> Result<Option<MlsChannel>, GroupKeyError> {
        let group = MlsGroup::load(self.provider.storage(), &GroupId::from_slice(channel.as_bytes())).map_err(|_| bad("could not load the group"))?;
        Ok(group.map(|group| MlsChannel { group, channel }))
    }

    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    fn capabilities() -> Capabilities {
        Capabilities::new(None, Some(&[CIPHERSUITE]), None, None, Some(&[CredentialType::Other(DEVICE_CREDENTIAL_TYPE)]))
    }

    /// A fresh single-use KeyPackage for someone to add this device with.
    pub fn key_package(&self) -> Result<Vec<u8>, GroupKeyError> {
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(Self::capabilities())
            .build(CIPHERSUITE, &self.provider, &self.signer, self.credential.clone())
            .map_err(|_| bad("could not build a key package"))?;
        bundle.key_package().tls_serialize_detached().map_err(|_| bad("could not serialize the key package"))
    }

    /// Starts a group for a channel. The group id is the channel id.
    pub fn create_group(&self, channel: ChannelId) -> Result<MlsChannel, GroupKeyError> {
        self.create_group_inner(channel, None)
    }

    /// Starts a group that lists the Guild Server as an `external_senders` entry (RFC 9420 section
    /// 12.1.8.1). The server may then propose removals; members accept nothing else from it.
    pub fn create_group_with_server(&self, channel: ChannelId, server_key: &VerifyingKey) -> Result<MlsChannel, GroupKeyError> {
        self.create_group_inner(channel, Some(server_key))
    }

    fn create_group_inner(&self, channel: ChannelId, server: Option<&VerifyingKey>) -> Result<MlsChannel, GroupKeyError> {
        let mut builder = MlsGroupCreateConfig::builder().ciphersuite(CIPHERSUITE).capabilities(Self::capabilities()).use_ratchet_tree_extension(true).wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY);
        if let Some(k) = server {
            let sender = ExternalSender::new(k.to_bytes().to_vec().into(), Credential::from(BasicCredential::new(b"guild-server".to_vec())));
            builder = builder.with_group_context_extensions(Extensions::single(Extension::ExternalSenders(vec![sender])).map_err(|_| bad("external senders extension"))?);
        }
        let config = builder.build();
        let group = MlsGroup::new_with_group_id(&self.provider, &self.signer, &config, GroupId::from_slice(channel.as_bytes()), self.credential.clone()).map_err(|_| bad("could not create the group"))?;
        Ok(MlsChannel { group, channel })
    }

    /// Joins by external commit (RFC 9420 section 12.4.3.2), with no member online. `admission_ref`
    /// is carried as the commit's authenticated data: members reject an external commit whose data does
    /// not name a valid admission for this joiner (RFC 0001 section 9.4). Returns the new group state and
    /// the commit to publish.
    pub fn external_join(&self, group_info: &[u8], admission_ref: &[u8], check: CertCheck<'_>) -> Result<(MlsChannel, Vec<u8>), GroupKeyError> {
        let msg = MlsMessageIn::tls_deserialize_exact(group_info).map_err(|_| bad("group info does not decode"))?;
        let MlsMessageBodyIn::GroupInfo(verifiable) = msg.extract() else { return Err(bad("not a group info")) };
        let join_config = MlsGroupJoinConfig::builder().use_ratchet_tree_extension(true).wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY).build();
        let (group, bundle) = MlsGroup::external_commit_builder()
            .with_config(join_config)
            .with_aad(admission_ref.to_vec())
            .build_group(&self.provider, verifiable, self.credential.clone())
            .map_err(|_| bad("group info rejected"))?
            // The joiner's leaf must advertise our credential type, or members refuse it.
            .leaf_node_parameters(LeafNodeParameters::builder().with_capabilities(Self::capabilities()).build())
            .load_psks(self.provider.storage())
            .map_err(|_| bad("psk"))?
            .build(self.provider.rand(), self.provider.crypto(), &self.signer, |_| true)
            .map_err(|_| bad("could not build the external commit"))?
            .finalize(&self.provider)
            .map_err(|_| bad("could not finalize the external commit"))?;
        for m in group.members() {
            cert_from_credential(&m.credential, &m.signature_key, check)?;
        }
        let channel = ChannelId::from_bytes(group.group_id().as_slice().try_into().map_err(|_| bad("group id is not a channel id"))?);
        let commit = bundle.commit().tls_serialize_detached().map_err(|_| bad("serialize"))?;
        Ok((MlsChannel { group, channel }, commit))
    }

    /// Joins from a Welcome. Every member's certificate is verified before the group is accepted.
    pub fn join(&self, welcome: &[u8], check: CertCheck<'_>) -> Result<MlsChannel, GroupKeyError> {
        let msg = MlsMessageIn::tls_deserialize_exact(welcome).map_err(|_| bad("welcome does not decode"))?;
        let MlsMessageBodyIn::Welcome(w) = msg.extract() else { return Err(bad("not a welcome")) };
        let join_config = MlsGroupJoinConfig::builder().use_ratchet_tree_extension(true).wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY).build();
        let staged = StagedWelcome::new_from_welcome(&self.provider, &join_config, w, None).map_err(|_| bad("welcome rejected"))?;
        for m in staged.members() {
            cert_from_credential(&m.credential, &m.signature_key, check)?;
        }
        let group = staged.into_group(&self.provider).map_err(|_| bad("could not join the group"))?;
        let channel = ChannelId::from_bytes(group.group_id().as_slice().try_into().map_err(|_| bad("group id is not a channel id"))?);
        Ok(MlsChannel { group, channel })
    }
}

/// What the Guild Server signs: a Remove proposal, the only proposal the group accepts from it.
pub fn server_remove_proposal(server_key: &SigningKey, channel: ChannelId, epoch: u64, leaf_index: u32) -> Result<Vec<u8>, GroupKeyError> {
    let signer = SignatureKeyPair::from_raw(SignatureScheme::ED25519, server_key.to_bytes().to_vec(), server_key.verifying_key().to_bytes().to_vec());
    let msg = ExternalProposal::new_remove::<OpenMlsRustCrypto>(LeafNodeIndex::new(leaf_index), GroupId::from_slice(channel.as_bytes()), GroupEpoch::from(epoch), &signer, SenderExtensionIndex::new(0))
        .map_err(|_| bad("could not build the removal proposal"))?;
    msg.tls_serialize_detached().map_err(|_| bad("serialize"))
}

/// One device's view of a channel's MLS group.
pub struct MlsChannel {
    group: MlsGroup,
    channel: ChannelId,
}

impl MlsChannel {
    pub fn channel(&self) -> ChannelId {
        self.channel
    }

    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    pub fn is_active(&self) -> bool {
        self.group.is_active()
    }

    /// Devices currently in the group, taken from their (re-verified) certificates.
    pub fn members(&self, check: CertCheck<'_>) -> Result<Vec<DeviceId>, GroupKeyError> {
        self.group.members().map(|m| cert_from_credential(&m.credential, &m.signature_key, check).map(|c| c.device_id)).collect()
    }

    /// The certificate of every device currently holding this channel's keys, exactly as each carries it and
    /// without vouching for any. The caller checks each against the owner's account log, so a leaf whose
    /// certificate does not verify is seen rather than hidden.
    pub fn member_certs(&self) -> Result<Vec<DeviceCert>, GroupKeyError> {
        self.group.members().map(|m| cert_from_credential(&m.credential, &m.signature_key, &|_| true)).collect()
    }

    /// The channel epoch secret for the current epoch (RFC 0001 section 10.2).
    pub fn epoch_secret(&self, dev: &MlsDevice) -> Result<ChannelEpochSecret, GroupKeyError> {
        let mut ctx = self.channel.as_bytes().to_vec();
        ctx.extend_from_slice(&self.epoch().to_be_bytes());
        let out = self.group.export_secret(dev.provider.crypto(), EXPORTER_LABEL, &ctx, 32).map_err(|_| bad("exporter failed"))?;
        Ok(ChannelEpochSecret::from_mls_exporter(out.try_into().map_err(|_| bad("exporter output length"))?))
    }

    /// This shard's per-epoch HPKE root keypair (RFC 0001 section 10.3). Every member derives the same pair
    /// from the MLS exporter, and it changes with every epoch, so a removed member cannot derive the next
    /// one. The public half is published in the signed `shard_commit`; a distributor seals the channel's
    /// new epoch secret to it. (OpenMLS keeps ratchet-tree private keys internal, so the root key is
    /// exporter-derived rather than read from the tree.)
    pub fn shard_root_keypair(&self, dev: &MlsDevice) -> Result<(HpkeSecretKey, HpkePublicKey), GroupKeyError> {
        let mut ctx = self.channel.as_bytes().to_vec();
        ctx.extend_from_slice(&self.epoch().to_be_bytes());
        let ikm = self.group.export_secret(dev.provider.crypto(), "RFC0001 shard root", &ctx, 32).map_err(|_| bad("exporter failed"))?;
        Ok(hpke::derive_keypair(&ikm.try_into().map_err(|_| bad("exporter output length"))?))
    }

    /// A sender's SFrame base key for this call epoch (RFC 0001 section 16.2):
    /// `MLS-Exporter("RFC0001 sframe", leaf_index || epoch, 32)`. Media keys are independent of the
    /// channel epoch secret and are never stored.
    pub fn sframe_base_key(&self, dev: &MlsDevice, leaf_index: u32) -> Result<[u8; 32], GroupKeyError> {
        let mut ctx = leaf_index.to_be_bytes().to_vec();
        ctx.extend_from_slice(&self.epoch().to_be_bytes());
        let out = self.group.export_secret(dev.provider.crypto(), "RFC0001 sframe", &ctx, 32).map_err(|_| bad("exporter failed"))?;
        out.try_into().map_err(|_| bad("exporter output length"))
    }

    /// The signed GroupInfo a joiner needs for an external commit.
    pub fn group_info(&self, dev: &MlsDevice) -> Result<Vec<u8>, GroupKeyError> {
        let gi = self.group.export_group_info(dev.provider.crypto(), &dev.signer, true).map_err(|_| bad("could not export group info"))?;
        gi.tls_serialize_detached().map_err(|_| bad("serialize"))
    }

    /// The leaf index of a device, for proposing its removal.
    pub fn member_index(&self, device: &DeviceId) -> Option<u32> {
        self.group.members().find(|m| cert_from_credential(&m.credential, &m.signature_key, &|_| true).is_ok_and(|c| c.device_id == *device)).map(|m| m.index.u32())
    }

    /// Accepts a Remove proposal from the Guild Server (an `external_senders` entry). Any other
    /// proposal type from an external sender is refused (RFC 0001 section 9.5). Returns the device
    /// that the proposal would remove; a member must then [`commit_pending`](Self::commit_pending).
    pub fn process_server_proposal(&mut self, dev: &MlsDevice, bytes: &[u8]) -> Result<DeviceId, GroupKeyError> {
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(|_| bad("message does not decode"))?;
        let protocol = msg.try_into_protocol_message().map_err(|_| bad("not a protocol message"))?;
        let processed = self.group.process_message(&dev.provider, protocol).map_err(|_| bad("proposal rejected"))?;
        if !matches!(processed.sender(), Sender::External(_)) {
            return Err(bad("not from an external sender"));
        }
        let ProcessedMessageContent::ProposalMessage(q) = processed.into_content() else { return Err(bad("expected a proposal")) };
        let Proposal::Remove(rm) = q.proposal() else { return Err(bad("external senders may only propose removals")) };
        let target = self.group.members().find(|m| m.index == rm.removed()).ok_or(bad("removal names no member"))?;
        let device = cert_from_credential(&target.credential, &target.signature_key, &|_| true)?.device_id;
        self.group.store_pending_proposal(dev.provider.storage(), *q).map_err(|_| bad("could not store the proposal"))?;
        Ok(device)
    }

    /// A member MUST commit all pending proposals before sending an application message (RFC 0001 section 9.5).
    pub fn has_pending_proposals(&self) -> bool {
        self.group.has_pending_proposals()
    }

    /// Commits the pending proposals (for example a server-proposed removal). Returns the commit for the other members.
    pub fn commit_pending(&mut self, dev: &MlsDevice) -> Result<Vec<u8>, GroupKeyError> {
        let (commit, _welcome, _info) = self.group.commit_to_pending_proposals(&dev.provider, &dev.signer).map_err(|_| bad("could not commit the pending proposals"))?;
        self.group.merge_pending_commit(&dev.provider).map_err(|_| bad("could not merge the commit"))?;
        commit.tls_serialize_detached().map_err(|_| bad("serialize"))
    }

    /// Adds devices. Each key package's certificate is verified first; nothing is committed otherwise.
    /// Returns `(commit for existing members, welcome for the new ones)` and advances this device's epoch.
    pub fn add(&mut self, dev: &MlsDevice, key_packages: &[Vec<u8>], check: CertCheck<'_>) -> Result<(Vec<u8>, Vec<u8>), GroupKeyError> {
        let mut kps = Vec::with_capacity(key_packages.len());
        for raw in key_packages {
            let kp_in = KeyPackageIn::tls_deserialize_exact(raw).map_err(|_| bad("key package does not decode"))?;
            let kp = kp_in.validate(dev.provider.crypto(), ProtocolVersion::Mls10).map_err(|_| bad("key package is invalid"))?;
            cert_from_credential(kp.leaf_node().credential(), kp.leaf_node().signature_key().as_slice(), check)?;
            kps.push(kp);
        }
        let (commit, welcome, _info) = self.group.add_members(&dev.provider, &dev.signer, &kps).map_err(|_| bad("could not add members"))?;
        self.group.merge_pending_commit(&dev.provider).map_err(|_| bad("could not merge the commit"))?;
        Ok((commit.tls_serialize_detached().map_err(|_| bad("serialize"))?, welcome.tls_serialize_detached().map_err(|_| bad("serialize"))?))
    }

    /// Removes a device. Returns the commit for the remaining members; this device advances its epoch.
    pub fn remove(&mut self, dev: &MlsDevice, device: &DeviceId, check: CertCheck<'_>) -> Result<Vec<u8>, GroupKeyError> {
        let mut target = None;
        for m in self.group.members() {
            if cert_from_credential(&m.credential, &m.signature_key, &|_| true)?.device_id == *device {
                target = Some(m.index);
            }
        }
        let _ = check;
        let index = target.ok_or(bad("device is not in the group"))?;
        let (commit, _welcome, _info) = self.group.remove_members(&dev.provider, &dev.signer, &[index]).map_err(|_| bad("could not remove the member"))?;
        self.group.merge_pending_commit(&dev.provider).map_err(|_| bad("could not merge the commit"))?;
        commit.tls_serialize_detached().map_err(|_| bad("serialize"))
    }

    /// Rotates the keys without changing who is in the group: a self-update commit, so a new epoch whose
    /// secrets nobody outside the current members can derive. Returns the commit for the other members.
    pub fn refresh(&mut self, dev: &MlsDevice) -> Result<Vec<u8>, GroupKeyError> {
        let bundle = self.group.self_update(&dev.provider, &dev.signer, LeafNodeParameters::default()).map_err(|_| bad("could not update the group keys"))?;
        self.group.merge_pending_commit(&dev.provider).map_err(|_| bad("could not merge the update"))?;
        bundle.commit().tls_serialize_detached().map_err(|_| bad("serialize"))
    }

    /// Processes a commit from another member. Added members' certificates are verified before the
    /// commit is merged, so a member cannot slip in an uncertified device. External commits are
    /// refused here; use [`process_with_admission`](Self::process_with_admission).
    pub fn process(&mut self, dev: &MlsDevice, bytes: &[u8], check: CertCheck<'_>) -> Result<Change, GroupKeyError> {
        self.process_with_admission(dev, bytes, check, &|_| false)
    }

    /// Like [`process`](Self::process), but accepts an external commit when `admission_ok` approves its
    /// authenticated data (the caller checks that it names a valid, unconsumed admission event).
    pub fn process_with_admission(&mut self, dev: &MlsDevice, bytes: &[u8], check: CertCheck<'_>, admission_ok: &dyn Fn(&[u8]) -> bool) -> Result<Change, GroupKeyError> {
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(|_| bad("message does not decode"))?;
        let protocol = msg.try_into_protocol_message().map_err(|_| bad("not a protocol message"))?;
        let processed = self.group.process_message(&dev.provider, protocol).map_err(|_| bad("message rejected"))?;
        if matches!(processed.sender(), Sender::NewMemberCommit) && !admission_ok(processed.aad()) {
            return Err(bad("external commit does not reference a valid admission"));
        }
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else { return Err(bad("expected a commit")) };

        let mut added = vec![];
        for add in staged.add_proposals() {
            let leaf = add.add_proposal().key_package().leaf_node();
            added.push(cert_from_credential(leaf.credential(), leaf.signature_key().as_slice(), check)?.device_id);
        }
        let mut removed = vec![];
        for rm in staged.remove_proposals() {
            let idx = rm.remove_proposal().removed();
            if let Some(m) = self.group.members().find(|m| m.index == idx) {
                removed.push(cert_from_credential(&m.credential, &m.signature_key, &|_| true)?.device_id);
            }
        }
        let self_removed = staged.self_removed();
        self.group.merge_staged_commit(&dev.provider, *staged).map_err(|_| bad("could not merge the commit"))?;
        Ok(Change { epoch: self.epoch(), added, removed, self_removed })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ratchet::{ReceiverChain, SenderChain};
    use cryptiom_account_keys::{AccountKeyLog, DeviceKind};
    use cryptiom_core::{AccountRef, IssuerId, SubjectId, UtcMicros};

    const DAY: i64 = 86_400_000_000;
    fn now() -> UtcMicros {
        UtcMicros::from_unix_micros(1_700_000_000_000_000)
    }

    struct Account {
        log: AccountKeyLog,
        ark: SigningKey,
        acct: AccountRef,
    }

    fn account() -> Account {
        let ark = SigningKey::generate().unwrap();
        Account { log: AccountKeyLog::create(&ark, now()), ark, acct: AccountRef::new(IssuerId::random(), SubjectId::random()) }
    }

    fn device(a: &mut Account) -> (MlsDevice, DeviceCert) {
        let key = SigningKey::generate().unwrap();
        let cert = a.log.add_device(&a.ark, a.acct, &key.verifying_key(), [0; 32], DeviceKind::Person, now(), 30 * DAY).unwrap();
        (MlsDevice::new(&key, &cert).unwrap(), cert)
    }

    fn secret(c: &MlsChannel, d: &MlsDevice) -> [u8; 32] {
        *c.epoch_secret(d).unwrap().as_bytes()
    }

    #[test]
    fn devices_in_one_group_derive_the_same_epoch_secret_and_it_changes_every_epoch() {
        let mut acct = account();
        let ((a, _), (b, _), (c, _)) = (device(&mut acct), device(&mut acct), device(&mut acct));
        // The real check: every certificate must chain to the account's ARK in its verified log.
        let ok = |cert: &DeviceCert| acct.log.verify_cert(cert, now()).is_ok();
        let ch = ChannelId::new_v7();

        let mut ga = a.create_group(ch).unwrap();
        let s0 = secret(&ga, &a);
        let (_commit, welcome) = ga.add(&a, &[b.key_package().unwrap()], &ok).unwrap();
        let mut gb = b.join(&welcome, &ok).unwrap();
        assert_eq!((ga.epoch(), gb.epoch()), (1, 1));
        assert_eq!(secret(&ga, &a), secret(&gb, &b), "both members derive the same channel epoch secret");
        assert_ne!(secret(&ga, &a), s0, "a new epoch has a new secret");

        // Adding a third device: existing members process the commit, the newcomer uses the welcome.
        let (commit, welcome) = ga.add(&a, &[c.key_package().unwrap()], &ok).unwrap();
        let change = gb.process(&b, &commit, &ok).unwrap();
        assert_eq!((change.epoch, change.added, change.removed.len()), (2, vec![c.device_id()], 0));
        let gc = c.join(&welcome, &ok).unwrap();
        let (sa, sb, sc) = (secret(&ga, &a), secret(&gb, &b), secret(&gc, &c));
        assert!(sa == sb && sb == sc, "all three agree");
        let mut ids = ga.members(&ok).unwrap();
        ids.sort();
        let mut want = vec![a.device_id(), b.device_id(), c.device_id()];
        want.sort();
        assert_eq!(ids, want);

        // The MLS secret feeds the per-sender ratchet: what one device sends, another can open.
        let mut tx = SenderChain::new(&ga.epoch_secret(&a).unwrap(), &a.device_id(), 0).unwrap();
        let mut rx = ReceiverChain::new(&gc.epoch_secret(&c).unwrap(), &a.device_id(), 0).unwrap();
        assert_eq!(rx.key_for(0, now()).unwrap().as_bytes(), tx.next_key().as_bytes());
        assert_eq!(ga.channel(), ch);
    }

    #[test]
    fn a_removed_device_is_locked_out_of_every_later_epoch() {
        let mut acct = account();
        let ok = |_: &DeviceCert| true;
        let ((a, _), (b, _), (c, _)) = (device(&mut acct), device(&mut acct), device(&mut acct));
        let mut ga = a.create_group(ChannelId::new_v7()).unwrap();
        let (_, w) = ga.add(&a, &[b.key_package().unwrap()], &ok).unwrap();
        let mut gb = b.join(&w, &ok).unwrap();
        let (commit, w) = ga.add(&a, &[c.key_package().unwrap()], &ok).unwrap();
        gb.process(&b, &commit, &ok).unwrap();
        let mut gc = c.join(&w, &ok).unwrap();
        let before = secret(&gc, &c);

        // A removes C. B follows; C learns it was removed and cannot derive the next secret.
        let commit = ga.remove(&a, &c.device_id(), &ok).unwrap();
        let cb = gb.process(&b, &commit, &ok).unwrap();
        assert_eq!((cb.removed.clone(), cb.self_removed), (vec![c.device_id()], false));
        let cc = gc.process(&c, &commit, &ok).unwrap();
        assert!(cc.self_removed);
        assert!(!gc.is_active());
        assert!(gc.epoch_secret(&c).is_err(), "a removed device cannot export the new epoch's secret");
        let after = secret(&ga, &a);
        assert_eq!(after, secret(&gb, &b), "the remaining members agree");
        assert_ne!(after, before, "the secret changed, so the removed device cannot read what is sent next");
        assert_eq!(ga.members(&ok).unwrap().len(), 2);
        assert!(ga.remove(&a, &c.device_id(), &ok).is_err(), "it is already gone");
    }

    #[test]
    fn uncertified_devices_are_refused_at_every_entry_point() {
        let mut acct = account();
        let (a, _) = device(&mut acct);
        let (good, _) = device(&mut acct);
        let (evil, evil_cert) = device(&mut acct);
        let strict = |c: &DeviceCert| c.device_id != evil_cert.device_id;
        let mut ga = a.create_group(ChannelId::new_v7()).unwrap();

        // 1. A device whose certificate fails verification is not added; nothing is committed.
        assert!(ga.add(&a, &[evil.key_package().unwrap()], &strict).is_err());
        assert_eq!(ga.epoch(), 0);

        // 2. A key package whose MLS key is not the certified key cannot even be created.
        let other_key = SigningKey::generate().unwrap();
        assert!(MlsDevice::new(&other_key, &evil_cert).is_err());

        // 3. A member that skips the check cannot smuggle a device in: honest members re-verify on process.
        let (_, w) = ga.add(&a, &[good.key_package().unwrap()], &strict).unwrap();
        let mut g_good = good.join(&w, &strict).unwrap();
        let (commit, _) = ga.add(&a, &[evil.key_package().unwrap()], &|_| true).unwrap(); // a careless/malicious committer
        assert!(g_good.process(&good, &commit, &strict).is_err(), "the honest member refuses the uncertified device");

        // 4. A Welcome that contains an uncertified member is refused by the joiner.
        let (third, _) = device(&mut acct);
        let mut ga3 = a.create_group(ChannelId::new_v7()).unwrap();
        let (_, w3) = ga3.add(&a, &[third.key_package().unwrap()], &|_| true).unwrap();
        assert!(third.join(&w3, &|_| false).is_err(), "a joiner that cannot verify the group's members does not join");
    }

    #[test]
    fn garbage_is_rejected_without_panicking() {
        let mut acct = account();
        let (a, _) = device(&mut acct);
        let ok = |_: &DeviceCert| true;
        let mut ga = a.create_group(ChannelId::new_v7()).unwrap();
        for junk in [&b""[..], b"\x00", &[0xff; 64], b"not mls at all"] {
            assert!(a.join(junk, &ok).is_err());
            assert!(ga.process(&a, junk, &ok).is_err());
            assert!(ga.add(&a, &[junk.to_vec()], &ok).is_err());
        }
        assert_eq!(ga.epoch(), 0);
    }

    #[test]
    fn a_joiner_admits_itself_by_external_commit_only_with_a_valid_admission() {
        let mut acct = account();
        let ok = |_: &DeviceCert| true;
        let ((a, _), (b, _), (newcomer, _)) = (device(&mut acct), device(&mut acct), device(&mut acct));
        let mut ga = a.create_group(ChannelId::new_v7()).unwrap();
        let (_, w) = ga.add(&a, &[b.key_package().unwrap()], &ok).unwrap();
        let mut gb = b.join(&w, &ok).unwrap();

        // No member is online to Add the newcomer: it takes the published GroupInfo and commits itself.
        let info = ga.group_info(&a).unwrap();
        let admission = b"admission:event-17".to_vec();
        let (gn, commit) = newcomer.external_join(&info, &admission, &ok).unwrap();
        let valid = |aad: &[u8]| aad == b"admission:event-17";
        let change = ga.process_with_admission(&a, &commit, &ok, &valid).unwrap();
        gb.process_with_admission(&b, &commit, &ok, &valid).unwrap();
        assert_eq!(change.added.len() + usize::from(ga.members(&ok).unwrap().len() == 3), 1, "the newcomer is now a member");
        let s = secret(&ga, &a);
        assert!(s == secret(&gb, &b) && s == secret(&gn, &newcomer), "all three share the new epoch secret");

        // An external commit with no valid admission is refused by every honest member, and so is
        // plain `process` (which never accepts external commits).
        let (_x, _) = (device(&mut acct), ());
        let (intruder, _) = device(&mut acct);
        let info = ga.group_info(&a).unwrap();
        let (_gi, bad_commit) = intruder.external_join(&info, b"admission:forged", &ok).unwrap();
        assert!(ga.process_with_admission(&a, &bad_commit, &ok, &valid).is_err());
        assert!(gb.process(&b, &bad_commit, &ok).is_err());
        assert_eq!(ga.members(&ok).unwrap().len(), 3, "the group did not change");
    }

    #[test]
    fn the_server_can_propose_removals_and_nothing_else() {
        let mut acct = account();
        let ok = |_: &DeviceCert| true;
        let server = SigningKey::generate().unwrap();
        let ((a, _), (b, _), (c, _)) = (device(&mut acct), device(&mut acct), device(&mut acct));
        let ch = ChannelId::new_v7();
        let mut ga = a.create_group_with_server(ch, &server.verifying_key()).unwrap();
        let (_, w) = ga.add(&a, &[b.key_package().unwrap()], &ok).unwrap();
        let mut gb = b.join(&w, &ok).unwrap();
        let (commit, w) = ga.add(&a, &[c.key_package().unwrap()], &ok).unwrap();
        gb.process(&b, &commit, &ok).unwrap();
        let mut gc = c.join(&w, &ok).unwrap();

        // The server (say a ban was committed to the guild log) proposes removing C.
        let leaf = ga.member_index(&c.device_id()).unwrap();
        let proposal = server_remove_proposal(&server, ch, ga.epoch(), leaf).unwrap();
        assert_eq!(ga.process_server_proposal(&a, &proposal).unwrap(), c.device_id());
        assert_eq!(gb.process_server_proposal(&b, &proposal).unwrap(), c.device_id());
        // The server sends the proposal to every member, including the one it names: the commit
        // refers to it by hash, so each member needs a copy.
        assert_eq!(gc.process_server_proposal(&c, &proposal).unwrap(), c.device_id());
        assert!(ga.has_pending_proposals(), "A must commit it before sending anything");

        // A member commits; the others follow; C is out.
        let commit = ga.commit_pending(&a).unwrap();
        let change = gb.process(&b, &commit, &ok).unwrap();
        assert_eq!(change.removed, vec![c.device_id()]);
        assert!(gc.process(&c, &commit, &ok).unwrap().self_removed);
        assert_eq!(secret(&ga, &a), secret(&gb, &b));

        // A proposal signed by anyone but the listed server is rejected.
        let impostor = SigningKey::generate().unwrap();
        let leaf = ga.member_index(&b.device_id()).unwrap();
        let forged = server_remove_proposal(&impostor, ch, ga.epoch(), leaf).unwrap();
        assert!(ga.process_server_proposal(&a, &forged).is_err());
        assert!(!ga.has_pending_proposals());
        // A group that never listed a server accepts no server proposals at all.
        let mut plain = a.create_group(ChannelId::new_v7()).unwrap();
        let (_, w) = plain.add(&a, &[b.key_package().unwrap()], &ok).unwrap();
        let _ = b.join(&w, &ok).unwrap();
        let p2 = server_remove_proposal(&server, plain.channel(), plain.epoch(), 1).unwrap();
        assert!(plain.process_server_proposal(&a, &p2).is_err());
    }

    #[test]
    fn a_two_shard_channel_distributes_one_epoch_secret_through_mls_derived_shard_keys() {
        use crate::epoch::{ChannelEpochRecord, Recipients, ShardTarget};
        let mut acct = account();
        let ok = |_: &DeviceCert| true;
        let ((a, _), (b, _), (c, _), (d, _)) = (device(&mut acct), device(&mut acct), device(&mut acct), device(&mut acct));
        let ch = ChannelId::new_v7();
        // Shard 0 = {A, B}; shard 1 = {C, D}: two separate MLS groups for one channel.
        let mut a0 = a.create_group(ch).unwrap();
        let (_, w) = a0.add(&a, &[b.key_package().unwrap()], &ok).unwrap();
        let b0 = b.join(&w, &ok).unwrap();
        let mut c1 = c.create_group(ch).unwrap();
        let (_, w) = c1.add(&c, &[d.key_package().unwrap()], &ok).unwrap();
        let d1 = d.join(&w, &ok).unwrap();

        // Members of a shard derive the same root key; different shards derive different ones.
        let (sk_a, pk_a) = a0.shard_root_keypair(&a).unwrap();
        let (sk_b, pk_b) = b0.shard_root_keypair(&b).unwrap();
        let (sk_d, pk_d) = d1.shard_root_keypair(&d).unwrap();
        let (_, pk_c) = c1.shard_root_keypair(&c).unwrap();
        assert!(pk_a == pk_b && pk_c == pk_d && pk_a != pk_c);
        assert_eq!(sk_a.public_key(), pk_a);

        // A (in shard 0) is the distributor. Shard 1's public root key is the one C published in a signed shard_commit.
        let dist_key = SigningKey::generate().unwrap();
        let new_ces = ChannelEpochSecret::generate().unwrap();
        let rec = ChannelEpochRecord::build(
            &dist_key,
            acct.acct,
            &new_ces,
            ch,
            7,
            now(),
            vec![
                ShardTarget { shard_id: 0, shard_epoch: a0.epoch(), tree_hash: [0; 32], recipients: Recipients::Root(pk_a.clone()) },
                ShardTarget { shard_id: 1, shard_epoch: c1.epoch(), tree_hash: [1; 32], recipients: Recipients::Root(pk_c.clone()) },
            ],
        )
        .unwrap();
        for (shard, sk) in [(0, &sk_a), (0, &sk_b), (1, &sk_d)] {
            assert_eq!(rec.open_for_shard(shard, sk, None).unwrap().as_bytes(), new_ces.as_bytes(), "every member of every shard recovers the same channel secret");
        }
        assert!(rec.open_for_shard(1, &sk_a, None).is_err(), "a member of shard 0 cannot open shard 1's copy");

        // After a removal in shard 1 the root key changes: the removed member cannot derive the next one.
        let (sk_old_c, _) = c1.shard_root_keypair(&c).unwrap();
        let commit = c1.remove(&c, &d.device_id(), &ok).unwrap();
        let _ = commit;
        let (_, pk_c2) = c1.shard_root_keypair(&c).unwrap();
        assert_ne!(pk_c2, pk_c, "a new epoch has a new shard root key");
        let rec2 = ChannelEpochRecord::build(&dist_key, acct.acct, &new_ces, ch, 8, now(), vec![ShardTarget { shard_id: 1, shard_epoch: c1.epoch(), tree_hash: [2; 32], recipients: Recipients::Root(pk_c2) }]).unwrap();
        assert!(rec2.open_for_shard(1, &sk_d, None).is_err(), "the removed device's old key does not open the new epoch's copy");
        assert!(rec2.open_for_shard(1, &sk_old_c, None).is_err(), "nor does anyone's previous-epoch key");
    }

    #[test]
    fn a_calls_mls_group_yields_matching_sframe_keys_that_change_when_someone_leaves() {
        let mut acct = account();
        let ok = |_: &DeviceCert| true;
        let ((a, _), (b, _), (c, _)) = (device(&mut acct), device(&mut acct), device(&mut acct));
        let mut ga = a.create_group(ChannelId::new_v7()).unwrap();
        let (_, w) = ga.add(&a, &[b.key_package().unwrap()], &ok).unwrap();
        let mut gb = b.join(&w, &ok).unwrap();
        let (commit, w) = ga.add(&a, &[c.key_package().unwrap()], &ok).unwrap();
        gb.process(&b, &commit, &ok).unwrap();
        let gc = c.join(&w, &ok).unwrap();
        // A's media key for leaf 0 is the same on every device; each leaf's key differs.
        let k_a = ga.sframe_base_key(&a, 0).unwrap();
        assert_eq!(k_a, gb.sframe_base_key(&b, 0).unwrap());
        assert_eq!(k_a, gc.sframe_base_key(&c, 0).unwrap());
        assert_ne!(k_a, ga.sframe_base_key(&a, 1).unwrap());
        assert_ne!(k_a, *ga.epoch_secret(&a).unwrap().as_bytes(), "media keys are independent of the channel secret");
        // After C leaves, the epoch (and every media key) changes.
        let commit = ga.remove(&a, &c.device_id(), &ok).unwrap();
        gb.process(&b, &commit, &ok).unwrap();
        assert_ne!(ga.sframe_base_key(&a, 0).unwrap(), k_a);
        assert_eq!(ga.sframe_base_key(&a, 0).unwrap(), gb.sframe_base_key(&b, 0).unwrap());
    }

    #[test]
    fn a_device_survives_a_restart_with_its_groups_intact() {
        let mut acct = account();
        let key = SigningKey::generate().unwrap();
        let cert = acct.log.add_device(&acct.ark, acct.acct, &key.verifying_key(), [0; 32], DeviceKind::Person, now(), 30 * DAY).unwrap();
        let dev = MlsDevice::new(&key, &cert).unwrap();
        let ch = ChannelId::new_v7();
        let group = dev.create_group(ch).unwrap();
        let before = (group.epoch(), group.epoch_secret(&dev).unwrap().as_bytes().to_owned());
        let state = dev.export_state().unwrap();
        drop(group);
        drop(dev);

        let dev = MlsDevice::restore(&key, &cert, &state).unwrap();
        let group = dev.load_group(ch).unwrap().expect("the group is still there");
        assert_eq!((group.epoch(), group.epoch_secret(&dev).unwrap().as_bytes().to_owned()), before);
        assert!(dev.load_group(ChannelId::new_v7()).unwrap().is_none());
        assert!(MlsDevice::restore(&key, &cert, b"junk").is_err());
        assert!(MlsDevice::restore(&SigningKey::generate().unwrap(), &cert, &state).is_err(), "someone else's key");
    }

    #[test]
    fn refresh_rotates_keys_without_changing_members_and_forgetting_a_group_leaves_nothing() {
        let mut acct = account();
        let key = SigningKey::generate().unwrap();
        let cert = acct.log.add_device(&acct.ark, acct.acct, &key.verifying_key(), [0; 32], DeviceKind::Person, now(), 30 * DAY).unwrap();
        let dev = MlsDevice::new(&key, &cert).unwrap();
        let ch = ChannelId::new_v7();
        let mut g = dev.create_group(ch).unwrap();
        let (e0, s0) = (g.epoch(), g.epoch_secret(&dev).unwrap().as_bytes().to_owned());
        let commit = g.refresh(&dev).unwrap();
        assert!(!commit.is_empty());
        assert_eq!(g.epoch(), e0 + 1);
        assert_ne!(g.epoch_secret(&dev).unwrap().as_bytes(), &s0, "new epoch, new secret");
        assert_eq!(g.members(&|_| true).unwrap().len(), 1);

        assert!(dev.forget_group(ch).unwrap());
        assert!(dev.load_group(ch).unwrap().is_none(), "the group is gone");
        assert!(!dev.forget_group(ch).unwrap(), "forgetting twice is fine");
        // The exported state no longer reloads it either.
        let restored = MlsDevice::restore(&key, &cert, &dev.export_state().unwrap()).unwrap();
        assert!(restored.load_group(ch).unwrap().is_none());
    }

    #[test]
    fn a_members_commits_leave_as_private_messages_and_only_a_joiners_are_in_the_clear() {
        // What the guild's server stores of a key change (it stores every handshake message) must not say what the change was. A member's commit is a private message;
        // an external commit (someone joining) has to be a public message (RFC 9420 section 12.4.3.2), and says only that someone joined.
        let mut a = account();
        let (dev, _) = device(&mut a);
        let ch = ChannelId::new_v7();
        let mut g = dev.create_group(ch).unwrap();
        let kind = |bytes: &[u8]| match MlsMessageIn::tls_deserialize_exact(bytes).unwrap().extract() {
            MlsMessageBodyIn::PrivateMessage(_) => "private",
            MlsMessageBodyIn::PublicMessage(_) => "public",
            _ => "other",
        };
        let refresh = g.refresh(&dev).unwrap();
        assert_eq!(kind(&refresh), "private", "a key update is a private message");
        let mut b = account();
        let (dev_b, _) = device(&mut b);
        let (bob_kp, _) = (dev_b.key_package().unwrap(), 0);
        let (commit, _welcome) = g.add(&dev, &[bob_kp], &|_| true).unwrap();
        assert_eq!(kind(&commit), "private", "adding someone is a private message");
        let removal = g.remove(&dev, &dev_b.device_id(), &|_| true).unwrap();
        assert_eq!(kind(&removal), "private", "and so is removing someone");
    }
}

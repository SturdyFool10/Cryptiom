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

use account_keys::DeviceCert;
use shared_core::{ChannelId, DeviceId};
use crypto_suite::hpke::{self, HpkePublicKey, HpkeSecretKey};
use crypto_suite::sign::{SigningKey, VerifyingKey};
use openmls::prelude::tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::types::SignatureScheme;

use crate::GroupKeyError;
use crate::ces::ChannelEpochSecret;

pub use constants::shared::group_keys::mls::DEVICE_CREDENTIAL_TYPE;
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;
use constants::shared::group_keys::mls::EXPORTER_LABEL;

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
            Ok(shared_core::be_u64(head))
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
mod tests;

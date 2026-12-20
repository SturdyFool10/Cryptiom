//! A channel as this device holds it: its key group, its keys and its snapshot.

use super::*;

pub(super) struct EpochKeys {
    pub(super) ces: ChannelEpochSecret,
    /// How each sender's messages of this epoch are opened, whichever order they are read in (see [`HistoryChain`]).
    pub(super) chains: HashMap<(DeviceId, u64), HistoryChain>,
}

/// What this device holds to read and write one channel: its MLS group and a key schedule per epoch.
pub struct ChannelSession {
    pub guild: GuildId,
    pub channel: ChannelId,
    pub(super) group: MlsChannel,
    pub(super) epochs: BTreeMap<u64, EpochKeys>,
    pub(super) current: u64,
    /// Distinguishes sender chains started on the same epoch (after a restart): a chain's keys must never
    /// be derived twice, or two messages would share a key.
    pub(super) generation: u64,
    pub(super) sender: SenderChain,
    pub(super) sender_seq: u64,
    /// Position in the server's handshake log this device has applied up to.
    pub(super) mls_pos: u64,
    /// Highest channel_seq already returned by `read`.
    pub(super) last_seq: u64,
    /// Messages of this channel before this position (`channel_seq` below it) have not been loaded yet; 0 when there is nothing older to load. A channel is first
    /// read from its newest messages backwards, a chunk at a time, so this is where the next chunk ends.
    pub older_before: u64,
    /// When this device came back to a channel far behind, it read the newest chunk and left a gap between what it had and that: the gap is the messages with `channel_seq`
    /// above this and below `older_before`, and loading older chunks fills it (and stops here instead of going on to the start). 0: no gap.
    pub(super) hole_floor: u64,
    /// How many of the channel's expired messages this device has taken off its history (the server numbers them; see `Client::forget_expired`).
    pub expired_seen: u64,
    /// This channel has been read at least once (so a channel with a position is read forward from it, and only a new one starts from its newest messages).
    pub(super) began: bool,
    /// A commit took this device out of the channel's group. The channel is unreadable from now on until it
    /// is re-joined (still a guild member) or purged (no longer one).
    pub(super) removed: Option<std::time::Instant>,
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
    /// See `ChannelSession::older_before`. A channel saved before history was read in chunks was read from its start: 0.
    pub older_before: u64,
    /// See `ChannelSession::hole_floor`.
    pub hole_floor: u64,
    /// See `ChannelSession::expired_seen`.
    pub expired_seen: u64,
}

impl ChannelSnapshot {
    pub fn encode(&self) -> Vec<u8> {
        let epochs = self.epochs.iter().map(|(e, k)| Obj::new().put(0, *e).put(1, *k).build()).collect();
        cbor::to_bytes(&Obj::new().put(0, self.guild.as_bytes()).put(1, self.channel.as_bytes()).put(2, Value::Array(epochs)).put(3, self.current).put(4, self.generation).put(5, self.sender_seq).put(6, self.mls_pos).put(7, self.last_seq).put(8, self.older_before).put(9, self.hole_floor).put(10, self.expired_seen).build())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let bad = |e: cryptiom_wire::WireError| ClientError::Local(format!("saved channel state is damaged: {e}"));
        let v = cbor::decode(bytes, cbor::Limits::new(4 * 1024 * 1024)).map_err(|e| ClientError::Local(e.to_string()))?;
        let r = Reader::new(&v, &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]).map_err(bad)?;
        let epochs = r.array(2).map_err(bad)?.iter().map(|e| {
            let er = Reader::new(e, &[0, 1])?;
            Ok((er.u64(0)?, er.bytes_n::<32>(1)?))
        }).collect::<std::result::Result<Vec<_>, cryptiom_wire::WireError>>().map_err(bad)?;
        Ok(Self { guild: GuildId::from_bytes(r.bytes_n(0).map_err(bad)?), channel: ChannelId::from_bytes(r.bytes_n(1).map_err(bad)?), epochs, current: r.u64(3).map_err(bad)?, generation: r.u64(4).map_err(bad)?, sender_seq: r.u64(5).map_err(bad)?, mls_pos: r.u64(6).map_err(bad)?, last_seq: r.u64(7).map_err(bad)?, older_before: r.get(8).and_then(Value::as_u64).unwrap_or(0), hole_floor: r.get(9).and_then(Value::as_u64).unwrap_or(0), expired_seen: r.get(10).and_then(Value::as_u64).unwrap_or(0) })
    }
}

/// What an external commit cites: the joiner's account and the sequence number of its admission event.
pub(super) fn admission_ref(account: &AccountRef, seq: u64) -> Vec<u8> {
    [account.issuer.as_bytes().as_slice(), account.subject.as_bytes().as_slice(), &seq.to_be_bytes()].concat()
}

/// Whether an external commit's cited admission really exists in the guild's log.
pub(super) fn admission_ok(state: &GuildState, aad: &[u8]) -> bool {
    let Ok(raw) = <[u8; 40]>::try_from(aad) else { return false };
    let Some((who, seq)) = raw.split_first_chunk::<32>() else { return false };
    let (account, seq) = (AccountRef::from_bytes(who), cryptiom_core::be_u64(seq));
    state.admissions().iter().any(|a| a.account == account && a.seq == seq) || (seq == 0 && *state.owner() == account)
}

impl ChannelSession {
    pub(super) fn new(guild: GuildId, channel: ChannelId, group: MlsChannel, dev: &MlsDevice, me: &DeviceIdentity) -> Result<Self> {
        let epoch = group.epoch();
        let ces = group.epoch_secret(dev).map_err(local)?;
        let sender = SenderChain::new(&ces, &me.device_id(), 0).map_err(local)?;
        let mut epochs = BTreeMap::new();
        epochs.insert(epoch, EpochKeys { ces, chains: HashMap::new() });
        Ok(Self { guild, channel, group, epochs, current: epoch, generation: 0, sender, sender_seq: 0, mls_pos: 0, last_seq: 0, older_before: 0, hole_floor: 0, expired_seen: 0, began: false, removed: None, exclude: Vec::new(), mentions: Default::default(), thread: None })
    }

    /// The group moved to a new epoch: derive its secret and start a fresh sender chain.
    /// The guild's server restarted its numbering (see `EventBody::GuildMoved::renumbered`): reading begins again from the start of its messages and handshakes.
    pub fn restart_numbering(&mut self) {
        self.mls_pos = 0;
        self.last_seq = 0;
        self.older_before = 0;
        self.hole_floor = 0;
        self.expired_seen = 0;
    }

    pub(super) fn new_epoch(&mut self, dev: &MlsDevice, me: &DeviceIdentity) -> Result<()> {
        let epoch = self.group.epoch();
        let ces = self.group.epoch_secret(dev).map_err(local)?;
        self.generation += 1;
        self.sender = SenderChain::new(&ces, &me.device_id(), self.generation).map_err(local)?;
        self.epochs.insert(epoch, EpochKeys { ces, chains: HashMap::new() });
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
        self.older_before = old.older_before;
        self.hole_floor = old.hole_floor;
        self.expired_seen = old.expired_seen;
        self.began = old.began;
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
        ChannelSnapshot { guild: self.guild, channel: self.channel, epochs: self.epochs.iter().map(|(e, k)| (*e, *k.ces.as_bytes())).collect(), current: self.current, generation: self.generation, sender_seq: self.sender_seq, mls_pos: self.mls_pos, last_seq: self.last_seq, older_before: self.older_before, hole_floor: self.hole_floor, expired_seen: self.expired_seen }
    }

    /// Resumes a channel after a restart. The MLS state must have been restored into `dev`. Sender keys
    /// restart on a new generation, so no key is ever used twice.
    pub fn restore(snap: ChannelSnapshot, dev: &MlsDevice, me: &DeviceIdentity) -> Result<Self> {
        let group = dev.load_group(snap.channel).map_err(local)?.ok_or_else(|| local("this device no longer holds the channel's group"))?;
        let epochs: BTreeMap<u64, EpochKeys> = snap.epochs.iter().map(|(e, k)| (*e, EpochKeys { ces: ChannelEpochSecret::from_bytes(*k), chains: HashMap::new() })).collect();
        let generation = snap.generation + 1;
        let current = epochs.get(&snap.current).ok_or_else(|| local("saved channel state has no current epoch"))?;
        let sender = SenderChain::new(&current.ces, &me.device_id(), generation).map_err(local)?;
        Ok(Self { guild: snap.guild, channel: snap.channel, group, epochs, current: snap.current, generation, sender, sender_seq: snap.sender_seq, mls_pos: snap.mls_pos, last_seq: snap.last_seq, older_before: snap.older_before, hole_floor: snap.hole_floor, expired_seen: snap.expired_seen, began: snap.last_seq > 0, removed: None, exclude: Vec::new(), mentions: Default::default(), thread: None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_older_messages_end_and_where_a_gap_starts_survive_being_saved_and_an_old_save_reads_as_complete() {
        let snap = ChannelSnapshot { guild: GuildId::from_bytes([1; 16]), channel: ChannelId::from_bytes([2; 16]), epochs: vec![(1, [3; 32])], current: 1, generation: 1, sender_seq: 4, mls_pos: 5, last_seq: 99, older_before: 70, hole_floor: 40, expired_seen: 12 };
        assert_eq!(ChannelSnapshot::decode(&snap.encode()).unwrap(), snap);
        // A save from before history was read in chunks has neither: everything was read from the start.
        let old = ChannelSnapshot { older_before: 0, hole_floor: 0, expired_seen: 0, ..snap.clone() };
        let v = cbor::decode(&old.encode(), cbor::Limits::new(1 << 20)).unwrap();
        let Value::Map(pairs) = v else { panic!("a map") };
        let without: Vec<_> = pairs.into_iter().filter(|(k, _)| !matches!(k, Value::Uint(8 | 9 | 10))).collect();
        let decoded = ChannelSnapshot::decode(&cbor::to_bytes(&Value::Map(without))).unwrap();
        assert_eq!((decoded.older_before, decoded.hole_floor), (0, 0));
    }
}

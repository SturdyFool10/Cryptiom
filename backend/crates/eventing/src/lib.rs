//! Event bus contracts.
//!
//! RFC 0001 section 19.2 and 19.4. Delivery is driven from the storage outbox, so the bus itself may
//! lose events (a crashed process re-reads the outbox); what it must do is tell other nodes quickly
//! that a guild's authorization state moved, so they invalidate caches within the bound in 19.4.

use cryptiom_core::{AccountRef, ChannelId, GuildId, MessageId};

/// Nodes treat a channel as closed to a member until they confirm cache invalidation, so a missed
/// event fails closed. This is the bound within which an event must be delivered.
pub const AUTH_INVALIDATION_BOUND_SECS: u64 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A message was durably accepted. Delivery workers fan it out to subscribed gateways.
    MessageAccepted { guild: GuildId, channel: ChannelId, channel_seq: u64, message_id: MessageId, guild_seq: u64 },
    /// The Guild State Log advanced (membership, roles, bans, channels). Receivers drop cached
    /// permissions for the guild and re-evaluate who may read each channel.
    GuildStateChanged { guild: GuildId, guild_seq: u64 },
    /// Someone joined, left, or changed state in a voice or stage channel. Subscribers to the voice
    /// channel, or to its attached text channel, receive it.
    VoiceStateChanged { guild: GuildId, channel: ChannelId, account: AccountRef, present: bool, speaker: bool, muted: bool, deafened: bool, hand_raised: bool, server_muted: bool, server_deafened: bool, priority: bool, live: bool },
    /// A new channel epoch record was accepted. Members fetch it to learn the new epoch secret.
    ChannelEpochAdvanced { guild: GuildId, channel: ChannelId, epoch: u64 },
}

pub trait EventPublisher: Send + Sync {
    fn publish(&self, event: Event);
}

/// A publisher that drops everything. Single-node deployments that poll the outbox can use it.
pub struct NullPublisher;

impl EventPublisher for NullPublisher {
    fn publish(&self, _event: Event) {}
}

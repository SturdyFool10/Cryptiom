//! Fan-out of accepted messages, with idempotency, retry, and dead-lettering.
//!
//! RFC 0001 sections 11.4 step 10, 19.2 and 19.4. Delivery is driven from the storage outbox, so a
//! crash between "accepted" and "delivered" loses nothing: the row is still there. Processing is
//! at-least-once, so a [`Dispatcher`] must deduplicate on `message_id`.
//!
//! Correctness never depends on process-local state: for every item the worker asks the
//! [`Audience`] who may read the channel *now*. A ban or removal committed after the message was
//! accepted therefore still stops delivery, and an audience that cannot answer fails the attempt
//! (the item is retried) instead of delivering to a guess.

use cryptiom_core::{AccountRef, ChannelId, GuildId, ProtocolError};
use cryptiom_storage::{Outbox, OutboxItem};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DeliveryError {
    #[error("audience unavailable: {0}")]
    Audience(String),
    #[error("dispatch failed: {0}")]
    Dispatch(String),
    #[error(transparent)]
    Store(#[from] cryptiom_storage::StoreError),
}

/// Who may read a channel right now, from the current Guild State Log.
pub trait Audience: Send + Sync {
    fn viewers(&self, guild: &GuildId, channel: &ChannelId) -> Result<Vec<AccountRef>, ProtocolError>;
    /// The guild's current head sequence (its membership version).
    fn guild_seq(&self, guild: &GuildId) -> Result<u64, ProtocolError>;
}

/// Pushes a message notification to the connected sessions of `recipients`.
pub trait Dispatcher: Send + Sync {
    fn deliver(&self, item: &OutboxItem, recipients: &[AccountRef]) -> Result<(), DeliveryError>;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RunReport {
    pub delivered: usize,
    pub retried: usize,
    pub dead_lettered: usize,
    /// Items whose audience was recomputed because the guild moved on after acceptance.
    pub recomputed: usize,
}

pub struct DeliveryWorker<'a> {
    pub outbox: &'a dyn Outbox,
    pub audience: &'a dyn Audience,
    pub dispatcher: &'a dyn Dispatcher,
    pub lease_secs: u32,
}

impl DeliveryWorker<'_> {
    /// Processes one batch. Safe to run from many workers at once: items are leased.
    pub fn run_once(&self, now_micros: i64, batch: usize) -> Result<RunReport, DeliveryError> {
        let mut report = RunReport::default();
        for item in self.outbox.claim(batch, now_micros, self.lease_secs)? {
            match self.process(&item, &mut report) {
                Ok(()) => {
                    self.outbox.complete(item.id)?;
                    report.delivered += 1;
                }
                Err(_) => {
                    if self.outbox.fail(item.id, now_micros)? {
                        report.dead_lettered += 1;
                    } else {
                        report.retried += 1;
                    }
                }
            }
        }
        Ok(report)
    }

    fn process(&self, item: &OutboxItem, report: &mut RunReport) -> Result<(), DeliveryError> {
        let current = self.audience.guild_seq(&item.guild).map_err(|e| DeliveryError::Audience(e.to_string()))?;
        if current > item.guild_seq {
            report.recomputed += 1;
        }
        // Always evaluated against the current state, which is what makes it fail closed.
        let recipients = self.audience.viewers(&item.guild, &item.channel).map_err(|e| DeliveryError::Audience(e.to_string()))?;
        self.dispatcher.deliver(item, &recipients)
    }
}

//! The realm's mailbox of pings.
//!
//! A person's device keeps one connection, to its own realm, and the realm holds what guild servers want to tell it: a ping that something
//! in a guild is for them (see `cryptiom-pings`). The realm is the one place every one of the person's servers can reach and the person's
//! device can always reach.
//!
//! **A guild server can only ping a person about a guild that person gave it a token for.** The person asks their realm for a token for
//! a guild (`ping_token`) and hands it to that guild's server. The token is a keyed hash of the account and the guild under a key only the
//! realm has (derived from its signing key), so the realm stores nothing per guild: when a ping arrives it recomputes the token and
//! refuses any that does not match. A server that was never given one, or that tries another guild's or another person's, is refused.
//!
//! Pings are kept in memory, a few hundred per person, for a week. They are hints: if one is lost the person finds out the next time they
//! open the guild.

use cryptiom_core::MutexExt;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use cryptiom_core::{AccountRef, ErrorCode, GuildId, ProtocolError, SubjectId, UtcMicros};
use cryptiom_crypto_suite::kdf;
use cryptiom_pings::{Parcel, Ping, Queued};
use cryptiom_rate_limit::Limit;
use cryptiom_sessions::Token;
use cryptiom_storage::IdentityStore;

use crate::IdentityService;

/// The most pings kept for one person; the oldest go first.
pub const KEEP_PER_ACCOUNT: usize = 500;
/// How long a ping is kept.
pub const KEEP_MICROS: i64 = 7 * 24 * 3600 * 1_000_000;
/// The most pings one guild can put in a person's mailbox in a minute.
const PER_GUILD_PER_MINUTE: u32 = 120;
/// A person counts as online this long after their device last called in (it calls in at least every 30 seconds while it is running).
pub const ONLINE_FOR_MICROS: i64 = 60 * 1_000_000;

#[derive(Default)]
struct Box_ {
    next: u64,
    items: VecDeque<Queued>,
}

/// Everyone's mailboxes, and who has called in lately (and has not asked to look offline).
#[derive(Default)]
pub struct Mailboxes {
    boxes: Mutex<HashMap<AccountRef, Box_>>,
    online: Mutex<HashMap<AccountRef, (UtcMicros, bool)>>,
}

impl Mailboxes {
    fn push(&self, account: AccountRef, ping: Ping, now: UtcMicros) {
        let mut all = self.boxes.lock_or_recover();
        let b = all.entry(account).or_default();
        b.items.retain(|q| now.since(q.ping.at) <= KEEP_MICROS);
        b.next += 1;
        let seq = b.next;
        b.items.push_back(Queued { seq, ping });
        while b.items.len() > KEEP_PER_ACCOUNT {
            b.items.pop_front();
        }
    }

    /// The person's device has called in; `visible` is false if they asked to look offline.
    fn touch(&self, account: AccountRef, visible: bool, now: UtcMicros) {
        let mut online = self.online.lock_or_recover();
        if online.len() > 4096 {
            online.retain(|_, (at, _)| now.since(*at) <= ONLINE_FOR_MICROS);
        }
        online.insert(account, (now, visible));
    }

    fn is_online(&self, account: &AccountRef, now: UtcMicros) -> bool {
        self.online.lock_or_recover().get(account).is_some_and(|(at, visible)| *visible && now.since(*at) <= ONLINE_FOR_MICROS)
    }

    fn after(&self, account: &AccountRef, after: u64, limit: usize) -> Vec<Queued> {
        self.boxes
            .lock_or_recover()
            .get(account)
            .map(|b| {
                // A device that is ahead of the queue has outlived it (this realm restarted and numbers from 1 again): start over.
                let after = if after > b.next { 0 } else { after };
                b.items.iter().filter(|q| q.seq > after).take(limit).cloned().collect()
            })
            .unwrap_or_default()
    }
}

fn perr(code: ErrorCode, msg: &str) -> ProtocolError {
    ProtocolError { message: Some(msg.to_owned()), ..ProtocolError::new(code) }
}

impl<S: IdentityStore> IdentityService<S> {
    /// The key tokens are made with: private to this realm, the same after a restart.
    fn ping_key(&self) -> [u8; 32] {
        kdf::hmac_sha256(&self.cfg.realm_key.to_bytes(), b"cryptiom ping token key")
    }

    fn ping_token_for(&self, subject: &SubjectId, guild: &GuildId) -> [u8; 32] {
        let mut msg = Vec::with_capacity(4 + 16 + 16 + 16);
        msg.extend_from_slice(b"ping");
        msg.extend_from_slice(self.issuer.as_bytes());
        msg.extend_from_slice(subject.as_bytes());
        msg.extend_from_slice(guild.as_bytes());
        kdf::hmac_sha256(&self.ping_key(), &msg)
    }

    /// The token that lets the server of `guild` ping the caller. The caller gives it to that server when they subscribe.
    pub fn ping_token(&self, access: &Token, guild: &GuildId) -> Result<[u8; 32], ProtocolError> {
        let info = self.session(access)?;
        // A person in thousands of guilds asks for a token for each when they start.
        self.rate(21, *info.account.subject.as_bytes(), Limit::new(20_000, 3600, 20_000))?;
        Ok(self.ping_token_for(&info.account.subject, guild))
    }

    /// Takes a delivery from a guild server. Each parcel needs the token for its guild and account, and a guild cannot put more than a few
    /// pings a second in one person's mailbox; the rest are dropped. Returns the people whose mailbox gained something, so the transport
    /// can wake anyone waiting on it, and how many parcels were refused. Nothing here identifies the server: the token is the proof.
    pub fn ping_deliver(&self, parcels: Vec<Parcel>) -> (Vec<AccountRef>, usize) {
        let now = self.now();
        let (mut woken, mut refused) = (Vec::new(), 0usize);
        for p in parcels {
            let account = AccountRef::new(self.issuer, p.subject);
            let right = self.ping_token_for(&p.subject, &p.ping.guild);
            if !kdf::ct_eq(&right, &p.token) {
                refused += 1;
                continue;
            }
            // `@online` is for the people who are online: this realm is the one place that knows.
            if p.ping.reason == cryptiom_pings::Reason::Online && !self.pings.is_online(&account, now) {
                continue;
            }
            let mut key = [0u8; 16];
            key.copy_from_slice(&cryptiom_crypto_suite::hash::sha256(&[p.subject.as_bytes().as_slice(), p.ping.guild.as_bytes().as_slice()].concat())[..16]);
            if self.rate(22, key, Limit::new(PER_GUILD_PER_MINUTE, 60, PER_GUILD_PER_MINUTE)).is_err() {
                refused += 1;
                continue;
            }
            self.pings.push(account, Ping { at: now, ..p.ping }, now);
            if !woken.contains(&account) {
                woken.push(account);
            }
        }
        (woken, refused)
    }

    /// The caller's device calls in to collect pings: it counts as online from now (unless `visible` is false, for someone who asked to look
    /// offline). Returns who it is, so the transport can wait on their mailbox.
    pub fn pings_begin(&self, access: &Token, visible: bool) -> Result<AccountRef, ProtocolError> {
        let info = self.session(access)?;
        self.pings.touch(info.account, visible, self.now());
        Ok(info.account)
    }

    /// The caller's pings after `after` (0 for all), oldest first.
    pub fn pings_after(&self, access: &Token, after: u64, limit: usize) -> Result<Vec<Queued>, ProtocolError> {
        let info = self.session(access)?;
        Ok(self.pings.after(&info.account, after, limit.clamp(1, 200)))
    }

    /// Tells whatever is waiting on this account's mailbox that something arrived (the same wake-up the direct messages use).
    pub fn wake(&self, account: &AccountRef) {
        if let Some(l) = self.dm_listener.get() {
            l(account);
        }
    }

    pub fn unknown_guild_error() -> ProtocolError {
        perr(ErrorCode::NotFound, "unknown guild")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_core::{ChannelId, IssuerId, MessageId};
    use cryptiom_pings::Reason;

    fn ping(guild: u8, sender: u8) -> Ping {
        Ping {
            guild: GuildId::from_bytes([guild; 16]),
            channel: ChannelId::from_bytes([2; 16]),
            message: MessageId::from_bytes([3; 16]),
            channel_seq: 1,
            sender: AccountRef::new(IssuerId::from_bytes([4; 16]), SubjectId::from_bytes([sender; 16])),
            reason: Reason::Mention,
            at: UtcMicros::from_unix_micros(0),
        }
    }

    fn account(n: u8) -> AccountRef {
        AccountRef::new(IssuerId::from_bytes([1; 16]), SubjectId::from_bytes([n; 16]))
    }

    #[test]
    fn a_mailbox_numbers_what_it_keeps_and_forgets_the_oldest_past_its_limit() {
        let boxes = Mailboxes::default();
        let (a, now) = (account(1), UtcMicros::from_unix_micros(1_000));
        for i in 0..KEEP_PER_ACCOUNT as u64 + 10 {
            boxes.push(a, Ping { channel_seq: i, at: now, ..ping(1, 9) }, now);
        }
        let all = boxes.after(&a, 0, usize::MAX);
        assert_eq!(all.len(), KEEP_PER_ACCOUNT);
        assert_eq!((all[0].seq, all.last().map(|q| q.seq)), (11, Some(KEEP_PER_ACCOUNT as u64 + 10)), "the first ten were pushed out");
        assert_eq!(boxes.after(&a, KEEP_PER_ACCOUNT as u64 + 9, 10).len(), 1, "after a cursor");
        assert!(boxes.after(&account(2), 0, 10).is_empty(), "each person has their own");
        assert_eq!(boxes.after(&a, 1_000_000, 10).len(), 10, "a cursor from before the realm restarted starts over");
    }

    #[test]
    fn someone_counts_as_online_for_a_minute_after_calling_in_unless_they_look_offline() {
        let boxes = Mailboxes::default();
        let (a, b) = (account(1), account(2));
        let t = UtcMicros::from_unix_micros(10_000_000_000);
        assert!(!boxes.is_online(&a, t), "never called in");
        boxes.touch(a, true, t);
        boxes.touch(b, false, t);
        let soon = UtcMicros::from_unix_micros(t.as_unix_micros() + ONLINE_FOR_MICROS);
        assert!(boxes.is_online(&a, soon));
        assert!(!boxes.is_online(&b, soon), "asked to look offline");
        assert!(!boxes.is_online(&a, UtcMicros::from_unix_micros(t.as_unix_micros() + ONLINE_FOR_MICROS + 1)), "stopped calling in");
    }

    #[test]
    fn pings_older_than_a_week_are_dropped_when_the_next_one_arrives() {
        let boxes = Mailboxes::default();
        let a = account(1);
        boxes.push(a, Ping { at: UtcMicros::from_unix_micros(0), ..ping(1, 9) }, UtcMicros::from_unix_micros(0));
        let later = UtcMicros::from_unix_micros(KEEP_MICROS + 1);
        boxes.push(a, Ping { at: later, ..ping(1, 9) }, later);
        assert_eq!(boxes.after(&a, 0, 10).len(), 1);
    }
}

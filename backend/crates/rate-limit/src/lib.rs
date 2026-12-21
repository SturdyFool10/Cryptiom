//! GCRA token buckets, slow mode, escalation, and the RFC's default limits.
//!
//! RFC 0001 section 12. Every write operation is rate limited on the server. Limits apply to
//! envelopes, not content, so encrypted traffic can be counted and throttled without being read.
//! Account-scoped limits cover all of an account's devices: adding devices never adds capacity.
//!
//! The limiter is a plain in-memory state machine with injected time. Single-process profiles
//! persist it through the SQLite adapter; multi-node profiles must back it with a shared store
//! (PostgreSQL or a Redis-protocol store), because process-local counters are not sufficient there.

use std::collections::HashMap;
use std::hash::Hash;

use shared_core::{AccountRef, ChannelId, DeviceId, GuildId};

use constants::backend::rate_limit::MICROS;

/// `count` operations per `per_secs`, with bursts of up to `burst`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limit {
    pub count: u32,
    pub per_secs: u32,
    pub burst: u32,
}

impl Limit {
    pub const fn new(count: u32, per_secs: u32, burst: u32) -> Self {
        Self { count, per_secs, burst }
    }

    /// Emission interval T: the time one operation "costs", in microseconds.
    fn interval(&self) -> i64 {
        self.per_secs as i64 * MICROS / self.count.max(1) as i64
    }

    /// Burst tolerance tau = (burst - 1) * T.
    fn tolerance(&self) -> i64 {
        (self.burst.max(1) as i64 - 1) * self.interval()
    }

    /// Operations per second as a comparable rate.
    fn rate(&self) -> f64 {
        self.count as f64 / self.per_secs.max(1) as f64
    }

    /// Is `self` more permissive than `other`?
    pub fn looser_than(&self, other: &Limit) -> bool {
        self.rate() > other.rate() || self.burst > other.burst
    }

    /// Admins may tighten any limit and loosen one only up to the installation's ceiling.
    pub fn clamp_to(self, ceiling: Limit) -> Limit {
        if !self.looser_than(&ceiling) {
            return self;
        }
        Limit { count: ceiling.count, per_secs: ceiling.per_secs, burst: self.burst.min(ceiling.burst) }
    }
}

/// Generic cell rate algorithm: one theoretical arrival time per key.
/// Returns the new TAT, or how long to wait.
fn gcra(tat: i64, now: i64, limit: &Limit) -> Result<i64, i64> {
    let t = limit.interval();
    let tat = tat.max(now);
    let allow_at = tat - limit.tolerance();
    if now < allow_at { Err(allow_at - now) } else { Ok(tat + t) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denied {
    pub retry_after_ms: u64,
    /// Index into the checks that denied the request (the strictest applies).
    pub scope_index: usize,
    /// True when denied by an escalation cooldown rather than a bucket.
    pub cooldown: bool,
}

use constants::backend::rate_limit::VIOLATION_WINDOW;
use constants::backend::rate_limit::VIOLATIONS_TO_ESCALATE;
use constants::backend::rate_limit::COOLDOWN_START;
use constants::backend::rate_limit::COOLDOWN_MAX;

#[derive(Default)]
struct Offender {
    violations: Vec<i64>,
    cooldown_until: i64,
    last_cooldown: i64,
}

pub struct RateLimiter<K: Hash + Eq + Clone> {
    tats: HashMap<K, i64>,
    offenders: HashMap<K, Offender>,
}

impl<K: Hash + Eq + Clone> Default for RateLimiter<K> {
    fn default() -> Self {
        Self { tats: HashMap::new(), offenders: HashMap::new() }
    }
}

impl<K: Hash + Eq + Clone> RateLimiter<K> {
    /// Checks every `(key, limit)` pair. The request goes through only if all allow it, and only then
    /// is any bucket charged, so a denial by one scope never consumes another's budget. The effective
    /// limit is the strictest one that applies. `offender` is the key whose cooldown a denial feeds
    /// (normally the account).
    pub fn check_all(&mut self, now_micros: i64, offender: &K, checks: &[(K, Limit)]) -> Result<(), Denied> {
        if let Some(o) = self.offenders.get(offender).filter(|o| now_micros < o.cooldown_until) {
            return Err(Denied { retry_after_ms: ((o.cooldown_until - now_micros) / 1000) as u64, scope_index: 0, cooldown: true });
        }
        let mut updates = Vec::with_capacity(checks.len());
        let mut worst: Option<(i64, usize)> = None;
        for (i, (key, limit)) in checks.iter().enumerate() {
            match gcra(self.tats.get(key).copied().unwrap_or(i64::MIN), now_micros, limit) {
                Ok(tat) => updates.push((key.clone(), tat)),
                Err(wait) => {
                    if worst.is_none_or(|(w, _)| wait > w) {
                        worst = Some((wait, i));
                    }
                }
            }
        }
        if let Some((wait, idx)) = worst {
            self.record_violation(offender, now_micros);
            return Err(Denied { retry_after_ms: (wait / 1000).max(1) as u64, scope_index: idx, cooldown: false });
        }
        updates.into_iter().for_each(|(k, tat)| {
            self.tats.insert(k, tat);
        });
        Ok(())
    }

    fn record_violation(&mut self, key: &K, now: i64) {
        let o = self.offenders.entry(key.clone()).or_default();
        o.violations.retain(|&t| now - t <= VIOLATION_WINDOW);
        o.violations.push(now);
        if o.violations.len() >= VIOLATIONS_TO_ESCALATE {
            o.last_cooldown = if o.last_cooldown == 0 { COOLDOWN_START } else { (o.last_cooldown * 2).min(COOLDOWN_MAX) };
            o.cooldown_until = now + o.last_cooldown;
            o.violations.clear();
        }
    }

    /// Drops state for buckets that have fully refilled, to bound memory.
    pub fn prune(&mut self, now_micros: i64) {
        self.tats.retain(|_, tat| *tat > now_micros);
        self.offenders.retain(|_, o| o.cooldown_until > now_micros || !o.violations.is_empty());
    }
}

// ---- the RFC's table ----------------------------------------------------------------------

/// Which entity a limit is keyed on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scope {
    Account(AccountRef),
    AccountChannel(AccountRef, ChannelId),
    AccountGuild(AccountRef, GuildId),
    Device(DeviceId),
    Channel(ChannelId),
    Guild(GuildId),
    Installation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Operation {
    EncryptedMessage,
    SignOnlyMessage,
    Edit,
    Reaction,
    GuildEvent,
    InviteCreate,
    JoinRequest,
    GatewayIdentify,
    DmRequest,
    Report,
    RecoveryAttempt,
    AttachmentUpload,
    VoiceJoin,
    WebhookPost,
}

/// Which scopes an operation is limited on, with the default and the installation ceiling for each.
pub struct Rule {
    pub scope: ScopeKind,
    pub default: Limit,
    pub ceiling: Limit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeKind {
    Account,
    AccountChannel,
    AccountGuild,
    Device,
    Channel,
    Guild,
}

const fn rule(scope: ScopeKind, d: Limit, c: Limit) -> Rule {
    Rule { scope, default: d, ceiling: c }
}

/// RFC 0001 section 12.2.
pub fn rules(op: Operation) -> Vec<Rule> {
    use ScopeKind::*;
    match op {
        Operation::EncryptedMessage => vec![
            rule(AccountChannel, Limit::new(5, 5, 10), Limit::new(20, 5, 20)),
            rule(Account, Limit::new(30, 10, 30), Limit::new(100, 10, 100)),
        ],
        Operation::SignOnlyMessage => vec![
            rule(Account, Limit::new(1, 60, 1), Limit::new(1, 10, 1)),
            rule(Device, Limit::new(1, 60, 1), Limit::new(1, 10, 1)),
            rule(Channel, Limit::new(5, 600, 5), Limit::new(30, 600, 30)),
            rule(Guild, Limit::new(20, 600, 20), Limit::new(100, 600, 100)),
        ],
        Operation::Edit => vec![rule(Account, Limit::new(5, 10, 5), Limit::new(20, 10, 20))],
        Operation::Reaction => vec![rule(Account, Limit::new(10, 5, 10), Limit::new(30, 5, 30))],
        Operation::GuildEvent => vec![rule(AccountGuild, Limit::new(30, 60, 30), Limit::new(120, 60, 120))],
        Operation::InviteCreate => vec![rule(AccountGuild, Limit::new(10, 3600, 10), Limit::new(50, 3600, 50))],
        Operation::JoinRequest => vec![rule(Account, Limit::new(10, 3600, 10), Limit::new(30, 3600, 30))],
        Operation::GatewayIdentify => vec![rule(Account, Limit::new(5, 60, 5), Limit::new(20, 60, 20))],
        Operation::DmRequest => vec![rule(Account, Limit::new(10, 3600, 10), Limit::new(50, 3600, 50))],
        Operation::Report => vec![rule(Account, Limit::new(10, 3600, 10), Limit::new(10, 3600, 10))],
        Operation::VoiceJoin => vec![rule(Account, Limit::new(10, 10, 10), Limit::new(30, 10, 30))],
        Operation::AttachmentUpload => vec![rule(Account, Limit::new(20, 60, 20), Limit::new(120, 60, 120))],
        // A webhook has no account, so it is limited by the channel and the guild it posts into.
        Operation::WebhookPost => vec![rule(Channel, Limit::new(30, 60, 30), Limit::new(120, 60, 120)), rule(Guild, Limit::new(100, 60, 100), Limit::new(600, 60, 600))],
        Operation::RecoveryAttempt => vec![rule(Account, Limit::new(5, 3600, 5), Limit::new(5, 3600, 5))],
    }
}

/// Channel slow mode (section 12.2): one message per account per `secs`, from 5 seconds to 6 hours.
pub fn slow_mode(secs: u32) -> Option<Limit> {
    (5..=6 * 3600).contains(&secs).then(|| Limit::new(1, secs, 1))
}

/// Everything needed to rate-limit one request, with guild overrides clamped to the ceiling.
pub struct Request {
    pub op: Operation,
    pub account: AccountRef,
    pub device: DeviceId,
    pub channel: Option<ChannelId>,
    pub guild: Option<GuildId>,
    /// Guild or channel admins may tighten limits, or loosen them up to the ceiling.
    pub override_limit: Option<Limit>,
    /// Channel slow mode, which applies to all messages in addition to the operation's limits.
    pub slow_mode_secs: Option<u32>,
}

/// Builds the `(scope, limit)` list for a request and runs it through the limiter.
pub fn check(limiter: &mut RateLimiter<(Operation, Scope)>, now_micros: i64, req: &Request) -> Result<(), Denied> {
    let mut checks: Vec<((Operation, Scope), Limit)> = vec![];
    for r in rules(req.op) {
        let scope = match (r.scope, req.channel, req.guild) {
            (ScopeKind::Account, ..) => Scope::Account(req.account),
            (ScopeKind::AccountChannel, Some(c), _) => Scope::AccountChannel(req.account, c),
            (ScopeKind::AccountGuild, _, Some(g)) => Scope::AccountGuild(req.account, g),
            (ScopeKind::Device, ..) => Scope::Device(req.device),
            (ScopeKind::Channel, Some(c), _) => Scope::Channel(c),
            (ScopeKind::Guild, _, Some(g)) => Scope::Guild(g),
            _ => continue,
        };
        let limit = req.override_limit.map_or(r.default, |o| o.clamp_to(r.ceiling));
        checks.push(((req.op, scope), limit));
    }
    if let (Some(secs), Some(c)) = (req.slow_mode_secs.and_then(slow_mode), req.channel) {
        checks.push(((req.op, Scope::AccountChannel(req.account, c)), secs));
    }
    limiter.check_all(now_micros, &(req.op, Scope::Account(req.account)), &checks)
}

#[cfg(test)]
mod tests;

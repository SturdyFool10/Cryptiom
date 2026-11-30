//! Hearing about what is for you in guilds you are not looking at.
//!
//! A person can be in thousands of guilds, on many servers, and a device cannot hold a connection to each, nor ask each one every second
//! whether anything happened. So the device does three things instead (RFC 0001 amendment, see `docs/backend-architecture.md` item 78):
//!
//! 1. It **subscribes**, once per guild, telling that guild's server how much it wants to hear ([`Level`]) and giving it a token its own
//!    realm made for that guild, which is the server's permission to ping this account.
//! 2. It keeps **one connection, to its own realm**, which holds what every server has told it. A [`PingListener`] waits on it.
//! 3. It looks at **only the guilds it is showing**, plus one other now and then; everything else waits for a ping.
//!
//! A ping is a hint from a server and is trusted no further than that. Before anything is shown, pings from someone you ignore or have
//! blocked are dropped; pings for a guild you are not in are dropped; and what a ping names is only fetched, and checked, when you
//! open the guild.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cryptiom_pings::{Level, Queued, Reason};

use super::*;

/// How many recent pings are kept for the inbox.
pub const MAX_NOTES: usize = 200;
/// Subscriptions are renewed this often (the server forgets one after two days).
const RENEW_EVERY: Duration = Duration::from_secs(24 * 3600);
/// A guild that is not on screen is looked at this often, one at a time, as a safety net behind the pings (it notices being removed from
/// a guild, for one).
const SWEEP_EVERY: Duration = Duration::from_secs(20);
/// How long to wait on the realm for a ping before asking again.
pub const WAIT_SECS: u64 = 25;

/// What a ping says, in the form the interface wants: ids as hex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PingNote {
    pub seq: u64,
    pub guild: String,
    pub channel: String,
    pub message: String,
    /// Hex of the sender's account id.
    pub sender: String,
    pub reason: Reason,
    /// Unix microseconds, as the realm took it.
    pub at: i64,
}

/// How many unread pings there are in one guild, and in which of its channels.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuildPings {
    pub total: u32,
    pub channels: HashMap<String, u32>,
}

/// What the client keeps about pings.
pub(crate) struct PingState {
    /// The newest ping seen from the realm; the listener asks for what is after it.
    cursor: u64,
    notes: Vec<PingNote>,
    unread: HashMap<String, GuildPings>,
    /// The session token for the listener's connection, kept fresh by the client.
    access: Arc<Mutex<String>>,
    /// Whether this account shows as online (false when it asked to look offline).
    visible: Arc<AtomicBool>,
    /// When each guild was last subscribed, so each is renewed in turn and not all at once.
    subscribed: HashMap<GuildId, Instant>,
    /// The guilds on screen. `None` means all of them (the library's default, which a small client can keep).
    watch: Option<Vec<GuildId>>,
    /// Where the slow sweep of the guilds that are not on screen has got to, and when it last looked at one.
    sweep_cursor: usize,
    last_sweep: Option<Instant>,
    /// What the listener thread has heard, when one is running; and when it last failed to start, and when its token was last kept fresh.
    feed: Option<Receiver<Vec<Queued>>>,
    feed_failed: Option<Instant>,
    access_kept: Option<Instant>,
    /// The account a reply being sent is to ping (the author of the message it answers), if it is to ping them.
    pub(crate) reply_target: Option<AccountRef>,
    /// Messages a ping said were for this account (so a message that named it by `@online` can be shown as naming it).
    pinged: HashSet<String>,
}

impl Default for PingState {
    fn default() -> Self {
        Self { cursor: 0, notes: Vec::new(), unread: HashMap::new(), access: Arc::default(), visible: Arc::new(AtomicBool::new(true)), subscribed: HashMap::new(), watch: None, sweep_cursor: 0, last_sweep: None, feed: None, feed_failed: None, access_kept: None, reply_target: None, pinged: HashSet::new() }
    }
}

/// The waiting half: its own connection to the realm, to be used on a thread of its own so that waiting never holds anything else up.
pub struct PingListener {
    ident: IdentityServer<PinnedTls>,
    access: Arc<Mutex<String>>,
    visible: Arc<AtomicBool>,
    cursor: u64,
}

impl PingListener {
    /// Waits up to [`WAIT_SECS`] for pings and returns them (none, if the time runs out). An error means the connection or the session
    /// failed; wait a little and call again.
    pub fn wait(&mut self) -> Result<Vec<Queued>> {
        self.wait_for(WAIT_SECS)
    }

    /// Like [`wait`](Self::wait), holding for at most `secs` seconds (0 asks once and returns).
    pub fn wait_for(&mut self, secs: u64) -> Result<Vec<Queued>> {
        let access = self.access.lock().map(|a| a.clone()).unwrap_or_default();
        if access.is_empty() {
            return Err(local("not signed in yet"));
        }
        let got = self.ident.pings(&access, self.cursor, secs.min(30), self.visible.load(Ordering::Relaxed))?;
        if let Some(last) = got.last() {
            self.cursor = last.seq;
        }
        Ok(got)
    }
}

/// What one round of housekeeping for pings found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PingTick {
    /// New pings that were kept (not from someone you ignore or block).
    pub notes: Vec<PingNote>,
    /// The realm answered a call since the last tick, which it also does the moment a direct message arrives: look at them now.
    pub dm_wake: bool,
    /// Whether the connection to the realm is up. If not, the caller must keep looking for direct messages itself.
    pub listening: bool,
}

impl Client {
    /// How much a guild may ping this account.
    pub fn ping_level(&self, guild: &GuildId) -> Level {
        // What the person chose for this guild; otherwise what the guild says members start with; otherwise only what names them.
        self.profile
            .ping_levels
            .get(&hex(guild.as_bytes()))
            .copied()
            .or_else(|| self.guilds.iter().find(|g| g.id == *guild).and_then(|g| g.admin.profile.default_notify))
            .and_then(|c| Level::from_code(u64::from(c)))
            .unwrap_or(Level::Mentions)
    }

    /// Changes how much a guild may ping this account, and tells the guild's server.
    pub fn set_ping_level(&mut self, guild: &GuildId, level: Level) -> Result<()> {
        self.profile.ping_levels.insert(hex(guild.as_bytes()), level.code() as u8);
        self.save()?;
        self.subscribe_pings(guild)
    }

    /// One round of the work that keeps this account hearing from guilds it is not looking at: keeps the listener's session fresh, starts
    /// the listener (a thread with a connection of its own to the realm) if it is not running, subscribes a few more guilds, and collects what
    /// has arrived. Cheap; call it every second or so.
    pub fn pings_tick(&mut self) -> PingTick {
        if self.pings.access_kept.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) && self.keep_ping_access().is_ok() {
            self.pings.access_kept = Some(Instant::now());
        }
        if self.pings.feed.is_none() && self.pings.feed_failed.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
            match self.ping_listener() {
                Ok(mut listener) => {
                    let (tx, rx) = channel();
                    let started = std::thread::Builder::new().name("pings".into()).spawn(move || {
                        loop {
                            match listener.wait() {
                                Ok(queued) => {
                                    if tx.send(queued).is_err() {
                                        return;
                                    }
                                }
                                Err(e) => {
                                    tracing::debug!(error = %e, "the connection to the realm for pings failed; trying again shortly");
                                    std::thread::sleep(Duration::from_secs(5));
                                    // An empty batch also tells whether anyone is still listening.
                                    if tx.send(Vec::new()).is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                    });
                    match started {
                        Ok(_) => self.pings.feed = Some(rx),
                        Err(_) => self.pings.feed_failed = Some(Instant::now()),
                    }
                }
                Err(e) => {
                    tracing::debug!(error = %e, "could not start listening for pings yet");
                    self.pings.feed_failed = Some(Instant::now());
                }
            }
        }
        self.subscribe_pings_step(5);
        let (mut queued, mut woke) = (Vec::new(), false);
        let mut gone = false;
        if let Some(rx) = &self.pings.feed {
            loop {
                match rx.try_recv() {
                    Ok(batch) => {
                        woke = true;
                        queued.extend(batch);
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        gone = true;
                        break;
                    }
                }
            }
        }
        if gone {
            self.pings.feed = None;
        }
        let had = !queued.is_empty();
        let notes = self.take_pings(queued);
        if had {
            let _ = self.save();
        }
        PingTick { notes, dm_wake: woke, listening: self.pings.feed.is_some() }
    }

    /// A listener for this account's pings, with a connection of its own. Give it to a thread.
    pub fn ping_listener(&mut self) -> Result<PingListener> {
        self.keep_ping_access()?;
        let ident = IdentityServer::open(transport(&self.home)?, pinned(&self.home)?)?;
        Ok(PingListener { ident, access: self.pings.access.clone(), visible: self.pings.visible.clone(), cursor: self.profile.ping_cursor })
    }

    /// Makes sure the listener's session token is current. Call about once a minute.
    pub fn keep_ping_access(&mut self) -> Result<()> {
        let access = self.fresh_access()?;
        if let Ok(mut shared) = self.pings.access.lock() {
            *shared = access;
        }
        Ok(())
    }

    /// Asks one guild's server to ping this account at the chosen level.
    pub fn subscribe_pings(&mut self, guild: &GuildId) -> Result<()> {
        let gi = self.index(guild)?;
        let level = self.ping_level(guild);
        let access = self.fresh_access()?;
        let token = self.ident.ping_token(&access, guild)?;
        self.with_retry(gi, |c| c.with_conn(gi, |conn, session, _| conn.ping_subscribe(session, guild, token, level)))?;
        self.pings.subscribed.insert(*guild, Instant::now());
        Ok(())
    }

    /// Subscribes up to `budget` guilds that have not been (or are due for renewal), so a person in thousands of guilds is not asked to make
    /// thousands of calls at once. Call it every so often until it returns 0. A guild that cannot be reached now is tried again later.
    pub fn subscribe_pings_step(&mut self, budget: usize) -> usize {
        let due: Vec<GuildId> = self.guilds.iter().map(|g| g.id).filter(|id| self.pings.subscribed.get(id).is_none_or(|at| at.elapsed() >= RENEW_EVERY)).take(budget).collect();
        let done = due.len();
        for guild in due {
            if let Err(e) = self.subscribe_pings(&guild) {
                tracing::debug!(error = %e, "could not subscribe to pings from a guild yet");
                // Not retried at once: the next attempt is a minute later, whatever else is waiting.
                self.pings.subscribed.insert(guild, Instant::now().checked_sub(RENEW_EVERY - Duration::from_secs(60)).unwrap_or_else(Instant::now));
            }
        }
        done
    }

    /// Takes what the realm sent: pings from people you ignore or have blocked are dropped, so are your own and those for guilds you are
    /// not in; the rest are counted as unread and kept for the inbox. Returns the ones kept.
    pub fn take_pings(&mut self, queued: Vec<Queued>) -> Vec<PingNote> {
        let me = self.my_sender_id();
        let mut kept = Vec::new();
        for q in queued {
            self.pings.cursor = self.pings.cursor.max(q.seq);
            let sender = hex(&[q.ping.sender.issuer.as_bytes().as_slice(), q.ping.sender.subject.as_bytes().as_slice()].concat());
            if sender == me || self.is_hidden(&sender) || !self.guilds.iter().any(|g| g.id == q.ping.guild) {
                continue;
            }
            let note = PingNote { seq: q.seq, guild: hex(q.ping.guild.as_bytes()), channel: hex(q.ping.channel.as_bytes()), message: hex(q.ping.message.as_bytes()), sender, reason: q.ping.reason, at: q.ping.at.as_unix_micros() };
            if self.pings.notes.iter().any(|n| n.message == note.message) {
                continue;
            }
            let unread = self.pings.unread.entry(note.guild.clone()).or_default();
            unread.total += 1;
            *unread.channels.entry(note.channel.clone()).or_default() += 1;
            if note.reason == Reason::Online {
                self.pings.pinged.insert(note.message.clone());
            }
            self.pings.notes.push(note.clone());
            kept.push(note);
        }
        if self.pings.notes.len() > MAX_NOTES {
            let drop = self.pings.notes.len() - MAX_NOTES;
            self.pings.notes.drain(..drop);
        }
        self.profile.ping_cursor = self.pings.cursor;
        kept
    }

    /// The recent pings, oldest first.
    pub fn ping_notes(&self) -> &[PingNote] {
        &self.pings.notes
    }

    /// Unread pings by guild (hex id).
    pub fn ping_unread(&self) -> &HashMap<String, GuildPings> {
        &self.pings.unread
    }

    /// Whether a ping said this message (hex id) was for this account.
    pub fn was_pinged(&self, message: &str) -> bool {
        self.pings.pinged.contains(message)
    }

    /// The person has seen a channel (or, with `channel` as `None`, a whole guild): its unread pings are cleared.
    pub fn clear_pings(&mut self, guild: &str, channel: Option<&str>) {
        match channel {
            None => {
                self.pings.unread.remove(guild);
            }
            Some(ch) => {
                if let Some(g) = self.pings.unread.get_mut(guild) {
                    let gone = g.channels.remove(ch).unwrap_or(0);
                    g.total = g.total.saturating_sub(gone);
                    if g.total == 0 {
                        self.pings.unread.remove(guild);
                    }
                }
            }
        }
    }

    /// Which guilds are on screen (and so are looked at all the time). `None` means all of them.
    pub fn set_watch(&mut self, watch: Option<Vec<GuildId>>) {
        self.pings.watch = watch;
    }

    /// The guilds (as positions) that are on screen: all of them unless the app said which.
    pub(crate) fn watched_indices(&self) -> Vec<usize> {
        match &self.pings.watch {
            None => (0..self.guilds.len()).collect(),
            Some(w) => self.guilds.iter().enumerate().filter(|(_, g)| w.contains(&g.id)).map(|(i, _)| i).collect(),
        }
    }

    /// The guilds to look at on this round: the ones on screen, and now and then one more, in turn.
    pub(crate) fn poll_indices(&mut self) -> Vec<usize> {
        let mut out = self.watched_indices();
        if self.pings.watch.is_some() && !self.guilds.is_empty() && out.len() < self.guilds.len() && self.pings.last_sweep.is_none_or(|t| t.elapsed() >= SWEEP_EVERY) {
            let n = self.guilds.len();
            if let Some(i) = (0..n).map(|k| (self.pings.sweep_cursor + k) % n).find(|i| !out.contains(i)) {
                out.push(i);
                self.pings.sweep_cursor = i + 1;
                self.pings.last_sweep = Some(Instant::now());
            }
        }
        out
    }

    /// Whether this account shows as online to its realm; false after choosing Invisible.
    pub(crate) fn note_visibility(&self) {
        self.pings.visible.store(self.status != Presence::Invisible, Ordering::Relaxed);
    }
}

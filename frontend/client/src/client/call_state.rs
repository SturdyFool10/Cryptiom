//! A call in progress: its handle, keys and state, and the heartbeat that tells the server this device is still in it.

use super::*;

/// What keeps telling the server that this device is still in its call: a thread with a connection of its own, so that nothing the rest of the client is busy with
/// (a long request, a poll that stalls, a lock someone holds) can make a live call look dead. It ends when the call does.
pub(super) struct Heartbeat {
    pub(super) stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The guild session token the thread beats with; the client keeps it current whenever it signs in again.
    pub(super) token: std::sync::Arc<std::sync::Mutex<String>>,
}

impl Heartbeat {
    pub(super) fn start(server: Enrollment, guild: GuildId, token: String) -> Self {
        let (stop, token) = (std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)), std::sync::Arc::new(std::sync::Mutex::new(token)));
        let (stop2, token2) = (stop.clone(), token.clone());
        let beat = Duration::from_secs(cryptiom_constants::backend::guild_service::voice::HEARTBEAT_SECS);
        let started = std::thread::Builder::new().name("call-heartbeat".into()).spawn(move || {
            let mut conn: Option<GuildServer<PinnedTls>> = None;
            'beating: loop {
                // In short sleeps, so that the end of the call is noticed at once.
                let until = Instant::now() + beat;
                while Instant::now() < until {
                    if stop2.load(std::sync::atomic::Ordering::Relaxed) {
                        break 'beating;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                if conn.is_none() {
                    conn = pinned(&server).ok().and_then(|key| GuildServer::open(transport(&server).ok()?, key).ok());
                }
                let session = GuildSession { token: token2.lock_or_recover().clone() };
                // A refusal is not an error here: a device the server dropped is told by the roster, and the call ends.
                if let Some(c) = conn.as_mut()
                    && c.voice_heartbeat(&session, &guild).is_err_and(|e| e.needs_reconnect())
                {
                    conn = None;
                }
            }
        });
        if let Err(e) = started {
            tracing::warn!(error = %e, "the call's heartbeat could not start");
        }
        Self { stop, token }
    }
}

impl Drop for Heartbeat {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

pub(super) struct ActiveCall {
    pub(super) heartbeat: Heartbeat,
    pub(super) guild: GuildId,
    pub(super) channel: ChannelId,
    pub(super) handle: CallHandle,
    pub(super) until: UtcMicros,
    pub(super) muted: bool,
    pub(super) deafened: bool,
    /// What a moderator has done to this device's call state (the server's word, last seen).
    pub(super) server_muted: bool,
    pub(super) server_deafened: bool,
    /// Whether this device says it is broadcasting (the red LIVE mark others see).
    pub(super) live: bool,
    /// This device's camera is on (the server has been told).
    pub(super) camera: bool,
    /// Whether this device asked to be heard over others (priority speaker), as last said to the server.
    pub(super) priority: bool,
    pub(super) slot: u32,
    pub(super) ring: crate::keyring::Keyring,
}

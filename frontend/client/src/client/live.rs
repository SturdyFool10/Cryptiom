//! The guilds and channels this client has joined and holds keys for, as it holds them.

use super::*;

pub(super) struct LiveChannel {
    pub(super) id: ChannelId,
    pub(super) name: String,
    pub(super) voice: bool,
    /// Who is in the call right now (not saved).
    pub(super) roster: Vec<Participant>,
    pub(super) session: ChannelSession,
    pub(super) history: Vec<StoredMessage>,
    /// Changes to messages that have not been loaded yet (see [`StoredMod`]), oldest first.
    pub(super) deferred: Vec<StoredMod>,
    /// Who holds this channel's keys, as last checked (not saved: it is recomputed on every poll).
    pub(super) keyed: Option<KeyedView>,
}

/// A guild as it is listed for another computer of the account: its server's link, its id, its name, and the keys its names are sealed under.
pub(crate) type GuildListItem = (String, [u8; 16], String, Vec<(u32, [u8; 32])>);

/// Whether a guild's server answers, as far as this device can tell, and what it has told the person about it.
#[derive(Clone, Debug, Default)]
pub(crate) struct Reach {
    /// The last time the server answered (Unix microseconds; 0 until it has).
    pub(super) last_ok: i64,
    /// Since when it has not (an answer that failed for the network's reasons), or 0.
    pub(super) failing_since: i64,
    /// The server answered that it has no such guild (it was deleted there, or it moved and nothing forwards).
    pub(super) gone: bool,
    /// How far the person has been told: 1 not answering, 2 not answering for days, 3 gone, 4 moved.
    pub(super) told: u8,
}

pub(crate) struct LiveGuild {
    pub(super) reach: Reach,
    pub(super) admin: GuildAdmin,
    /// Declared statuses of the members who are online, by account hex.
    pub(super) presence: std::collections::BTreeMap<String, Presence>,
    pub(super) invite_links: std::collections::BTreeMap<String, String>,
    /// The keys this guild's names are sealed under.
    pub(super) names: NameRing,
    pub(super) webhook_urls: std::collections::BTreeMap<String, String>,
    /// The log as last seen, to notice a server that lost part of it.
    pub(super) known_log: Vec<cryptiom_guild_state::GuildEvent>,
    /// Where the guild's server says it moved to (and the event that said so), when it is somewhere else than here: the next look follows it.
    pub(super) moved: Option<cryptiom_guild_state::MovedTo>,
    /// A standing problem with this server's history, in words for the person.
    pub(super) warning: Option<String>,
    pub(crate) id: GuildId,
    pub(crate) server: Enrollment,
    pub(crate) name: String,
    pub(super) conn: Option<(GuildServer<PinnedTls>, GuildSession)>,
    pub(super) channels: Vec<LiveChannel>,
}

impl LiveGuild {
    pub(crate) fn name_keys(&self) -> Vec<(u32, [u8; 32])> {
        self.names.keys()
    }

    pub(crate) fn server_link(&self) -> String {
        self.server.to_link()
    }
}

/// Rotates the keys of every channel of a guild, taking `target`'s devices out of each key group.
pub(super) fn rotate_all(
    c: &mut Client,
    conn: &mut GuildServer<PinnedTls>,
    session: &GuildSession,
    gi: usize,
    guild: &GuildId,
    target: &AccountRef,
) -> Result<()> {
    for ci in 0..live_mut!(c, gi).channels.len() {
        // Each rotation adds a guild event, so the head must be fresh every time.
        let state = conn.state(session, guild, &mut c.ident, &mut c.peers)?;
        conn.remove_from_channel(
            session,
            &c.me,
            &c.dev,
            &c.peers,
            &state,
            &mut live_channel_mut!(c, gi, ci).session,
            target,
        )?;
    }
    Ok(())
}

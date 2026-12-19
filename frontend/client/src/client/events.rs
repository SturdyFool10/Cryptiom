//! Events a guild plans, their reminders and who is interested.

use super::*;

impl Client {
    /// Plans an event (`id` empty) or changes one. Times are Unix microseconds; `ends_at` 0 means no set end. The place is not put in the
    /// guild's record: it is sent, encrypted, to `channel` (whose members are the ones who may learn it).
    #[allow(clippy::too_many_arguments)] // everything an event has
    pub fn save_event(&mut self, guild: &GuildId, id: Option<&str>, title: &str, description: &str, starts_at: i64, ends_at: i64, place: &str, channel: Option<&ChannelId>) -> Result<()> {
        let id: [u8; 16] = match id.filter(|i| !i.is_empty()) {
            Some(i) => unhex(i)?,
            None => cryptiom_crypto_suite::random::array().map_err(local)?,
        };
        let place = place.trim();
        if !place.is_empty() && channel.is_none() {
            return Err(local("choose the channel whose members are told where it is"));
        }
        let event = cryptiom_guild_state::ScheduledEvent { id, title: title.trim().to_owned(), description: description.trim().to_owned(), starts_at: UtcMicros::from_unix_micros(starts_at), ends_at: UtcMicros::from_unix_micros(ends_at), channel: channel.copied() };
        self.guild_event(guild, EventBody::EventUpsert { event })?;
        if let (false, Some(ch)) = (place.is_empty(), channel) {
            let body = Obj::new().put(0, "event_place").put(1, id.as_slice()).put(2, place.chars().take(200).collect::<String>()).build();
            self.send_out(guild, ch, |_| Outgoing::System { body: &body }, "")?;
        }
        Ok(())
    }

    /// Reminders that are due now for events you said you are interested in: one a quarter of an hour before, and one when it starts. Each is
    /// given once per run. Returns the words to show.
    pub fn event_reminders(&mut self) -> Vec<String> {
        const AHEAD: i64 = 15 * 60 * 1_000_000;
        const WINDOW: i64 = 10 * 60 * 1_000_000;
        let now = UtcMicros::now().as_unix_micros();
        let mut due = Vec::new();
        for g in &self.guilds {
            for e in g.admin.events.iter().filter(|e| e.i_am_interested) {
                let stage = if now >= e.starts_at && now < e.starts_at + WINDOW { 1 } else if now >= e.starts_at - AHEAD && now < e.starts_at { 0 } else { continue };
                if self.reminded.contains(&(e.id.clone(), stage)) {
                    continue;
                }
                let place = e.place.as_deref().map(|p| format!(" at {p}")).unwrap_or_default();
                let words = if stage == 1 { format!("{} in {} is starting now{place}.", e.title, g.name) } else { format!("{} in {} starts in {} minutes{place}.", e.title, g.name, ((e.starts_at - now) / 60_000_000).max(1)) };
                due.push((e.id.clone(), stage, words));
            }
        }
        due.into_iter().map(|(id, stage, words)| {
            self.reminded.insert((id, stage));
            words
        }).collect()
    }

    pub fn delete_event(&mut self, guild: &GuildId, id: &str) -> Result<()> {
        self.guild_event(guild, EventBody::EventDelete { event_id: unhex(id)? })
    }

    /// Says whether you are interested in an event.
    pub fn event_interest(&mut self, guild: &GuildId, id: &str, interested: bool) -> Result<()> {
        self.guild_event(guild, EventBody::EventInterest { event_id: unhex(id)?, interested })
    }
}

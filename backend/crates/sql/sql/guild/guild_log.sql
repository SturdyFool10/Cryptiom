SELECT bytes FROM guild_events WHERE guild_id = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3

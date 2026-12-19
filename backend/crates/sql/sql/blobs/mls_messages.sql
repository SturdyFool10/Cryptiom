SELECT seq, bytes FROM mls_messages WHERE guild_id = ?1 AND channel_id = ?2 AND seq > ?3 ORDER BY seq LIMIT ?4

SELECT n, message_id FROM message_expired WHERE guild_id = ?1 AND channel_id = ?2 AND n > ?3 ORDER BY n LIMIT ?4

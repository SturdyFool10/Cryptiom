SELECT COALESCE(MAX(n), 0) + 1 FROM message_expired WHERE guild_id = ?1 AND channel_id = ?2

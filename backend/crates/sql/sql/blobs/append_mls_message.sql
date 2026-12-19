SELECT COALESCE(MAX(seq), 0) + 1 FROM mls_messages WHERE guild_id = ?1 AND channel_id = ?2

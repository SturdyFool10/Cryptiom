SELECT COALESCE(MAX(seq), 0) + 1 FROM webhook_posts WHERE guild_id = ?1 AND channel_id = ?2

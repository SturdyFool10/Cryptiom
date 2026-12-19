SELECT seq, webhook_id, text, created_at FROM webhook_posts WHERE guild_id = ?1 AND channel_id = ?2 AND seq > ?3 ORDER BY seq LIMIT ?4

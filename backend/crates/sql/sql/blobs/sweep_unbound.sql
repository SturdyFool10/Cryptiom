DELETE FROM blobs WHERE message_id IS NULL AND created_at < ?1 RETURNING guild_id, id

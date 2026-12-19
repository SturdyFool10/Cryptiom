DELETE FROM blobs WHERE guild_id = ?1 AND message_id = ?2 RETURNING guild_id, id

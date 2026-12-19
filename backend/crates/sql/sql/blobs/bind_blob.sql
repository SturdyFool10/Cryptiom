UPDATE blobs SET message_id = ?3 WHERE guild_id = ?1 AND id = ?2 AND message_id IS NULL

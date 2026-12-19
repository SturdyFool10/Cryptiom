SELECT id, channel_id, uploader_issuer, uploader_subject, len, message_id, created_at FROM blobs WHERE guild_id = ?1 AND id > ?2 ORDER BY id LIMIT ?3

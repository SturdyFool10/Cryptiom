UPDATE messages SET envelope = NULL WHERE guild_id = ?1 AND message_id = ?2 AND envelope IS NOT NULL

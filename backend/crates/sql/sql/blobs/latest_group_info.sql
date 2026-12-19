SELECT epoch, bytes FROM mls_group_info WHERE guild_id = ?1 AND channel_id = ?2 ORDER BY epoch DESC LIMIT 1

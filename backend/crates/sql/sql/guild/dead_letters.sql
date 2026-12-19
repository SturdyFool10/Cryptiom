SELECT id, guild_id, channel_id, channel_seq, message_id, guild_seq, attempts FROM outbox WHERE state = 2 ORDER BY id

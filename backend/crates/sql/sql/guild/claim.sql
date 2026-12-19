SELECT id, guild_id, channel_id, channel_seq, message_id, guild_seq, attempts FROM outbox
                     WHERE state = 0 AND next_attempt_at <= ?1 AND lease_until <= ?1 ORDER BY id LIMIT ?2

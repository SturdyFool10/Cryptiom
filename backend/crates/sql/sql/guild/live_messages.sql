SELECT m.channel_seq, m.message_id, m.receipt, m.pinned, c.started_at, c.factor
                 FROM messages m LEFT JOIN message_clock c ON c.guild_id = m.guild_id AND c.message_id = m.message_id
                 WHERE m.guild_id = ?1 AND m.channel_id = ?2 AND m.channel_seq > ?3 AND m.envelope IS NOT NULL ORDER BY m.channel_seq LIMIT ?4

SELECT channel_seq, message_id, sender_issuer, sender_subject, envelope, envelope_hash, receipt, pinned
                 FROM messages WHERE guild_id = ?1 AND channel_id = ?2 AND (?3 = 0 OR channel_seq < ?3) ORDER BY channel_seq DESC LIMIT ?4

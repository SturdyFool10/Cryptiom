INSERT INTO channel_state (guild_id, channel_id, last_seq, chain_hash) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (guild_id, channel_id) DO UPDATE SET last_seq = excluded.last_seq, chain_hash = excluded.chain_hash

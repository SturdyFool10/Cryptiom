SELECT id, reporter_issuer, reporter_subject, enc, ciphertext, created_at FROM reports WHERE guild_id = ?1 AND destination = ?2 ORDER BY created_at, id LIMIT ?3

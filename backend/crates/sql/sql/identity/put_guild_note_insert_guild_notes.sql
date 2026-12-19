INSERT INTO guild_notes (issuer, subject, guild, link, at) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (issuer, subject, guild, link) DO UPDATE SET at = excluded.at

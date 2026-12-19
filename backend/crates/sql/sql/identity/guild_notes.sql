SELECT guild, link, at FROM guild_notes WHERE issuer = ?1 AND subject = ?2 ORDER BY at DESC, link

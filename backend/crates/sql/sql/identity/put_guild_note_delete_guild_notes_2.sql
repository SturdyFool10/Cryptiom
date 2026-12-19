DELETE FROM guild_notes WHERE issuer = ?1 AND subject = ?2 AND guild NOT IN (SELECT guild FROM guild_notes WHERE issuer = ?1 AND subject = ?2 GROUP BY guild ORDER BY MAX(at) DESC, guild LIMIT ?3)

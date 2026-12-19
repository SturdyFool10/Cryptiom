SELECT version, length(bytes) FROM vault WHERE issuer = ?1 AND subject = ?2 AND entry_id = ?3

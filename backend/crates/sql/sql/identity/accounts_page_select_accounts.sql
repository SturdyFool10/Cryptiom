SELECT subject, handle, status, created_at FROM accounts WHERE issuer = ?1 AND (?2 = -1 OR status = ?2) AND instr(lower(handle), lower(?3)) > 0 ORDER BY created_at DESC, subject LIMIT ?4 OFFSET ?5

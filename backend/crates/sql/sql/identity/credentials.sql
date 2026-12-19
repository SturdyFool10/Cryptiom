SELECT id, kind, data, user_verification, created_at FROM credentials WHERE issuer = ?1 AND subject = ?2 ORDER BY created_at, id

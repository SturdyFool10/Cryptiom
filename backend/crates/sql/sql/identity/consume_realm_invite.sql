UPDATE realm_invites SET uses_left = CASE WHEN uses_left >= 4294967295 THEN uses_left ELSE uses_left - 1 END WHERE issuer = ?1 AND code_hash = ?2 AND uses_left > 0 AND expires_at > ?3

UPDATE recovery_codes SET used = 1 WHERE issuer = ?1 AND subject = ?2 AND lookup = ?3 AND used = 0

SELECT auth_hash, wrapped_rk, used FROM recovery_codes WHERE issuer = ?1 AND subject = ?2 AND lookup = ?3

UPDATE dm_outbound SET attempts = attempts + 1, next_attempt = ?2 WHERE id = ?1

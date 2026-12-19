UPDATE dm_outbound SET state = 1, attempts = attempts + 1 WHERE id = ?1

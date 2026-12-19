SELECT id, dest, envelope, attempts FROM dm_outbound WHERE state = 0 AND next_attempt <= ?1 ORDER BY id LIMIT ?2

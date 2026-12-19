DELETE FROM dm_inbox WHERE issuer = ?1 AND subject = ?2 AND request = 0 AND seq <= ?3

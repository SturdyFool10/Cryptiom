SELECT COUNT(DISTINCT sender_issuer || sender_subject) FROM dm_inbox WHERE issuer = ?1 AND subject = ?2 AND request = 1

SELECT COUNT(*) FROM dm_inbox WHERE issuer = ?1 AND subject = ?2 AND request = 1 AND sender_issuer = ?3 AND sender_subject = ?4

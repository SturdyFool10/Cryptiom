SELECT COUNT(*) FROM dm_inbox WHERE issuer = ?1 AND subject = ?2 AND sender_issuer = ?3 AND sender_subject = ?4 AND client_msg_id = ?5

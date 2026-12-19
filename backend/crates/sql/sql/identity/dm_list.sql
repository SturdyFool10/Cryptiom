SELECT seq, sender_issuer, sender_subject, client_msg_id, received_at, envelope FROM dm_inbox WHERE issuer = ?1 AND subject = ?2 AND request = ?3 AND seq > ?4 ORDER BY seq LIMIT ?5

SELECT peer_issuer, peer_subject FROM dm_relation WHERE issuer = ?1 AND subject = ?2 AND relation = ?3 ORDER BY peer_issuer, peer_subject

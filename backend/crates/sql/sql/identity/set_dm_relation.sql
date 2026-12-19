INSERT INTO dm_relation (issuer, subject, peer_issuer, peer_subject, relation) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (issuer, subject, peer_issuer, peer_subject) DO UPDATE SET relation = ?5

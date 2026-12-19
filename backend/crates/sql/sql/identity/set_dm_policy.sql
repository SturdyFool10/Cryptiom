INSERT INTO dm_policy (issuer, subject, policy) VALUES (?1, ?2, ?3) ON CONFLICT (issuer, subject) DO UPDATE SET policy = ?3

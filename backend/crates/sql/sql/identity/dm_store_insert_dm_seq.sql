INSERT INTO dm_seq (issuer, subject, next) VALUES (?1, ?2, 2) ON CONFLICT (issuer, subject) DO UPDATE SET next = next + 1 RETURNING next - 1

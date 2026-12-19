INSERT INTO avatars (issuer, subject, picture) VALUES (?1, ?2, ?3) ON CONFLICT (issuer, subject) DO UPDATE SET picture = excluded.picture

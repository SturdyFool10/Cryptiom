INSERT INTO recovery_kit (issuer, subject, sealed_asb) VALUES (?1, ?2, ?3) ON CONFLICT (issuer, subject) DO UPDATE SET sealed_asb = excluded.sealed_asb

INSERT INTO vault (issuer, subject, entry_id, bytes, version) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (issuer, subject, entry_id) DO UPDATE SET bytes = excluded.bytes, version = excluded.version

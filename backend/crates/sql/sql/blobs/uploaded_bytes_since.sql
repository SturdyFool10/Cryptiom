SELECT COALESCE(SUM(len), 0) FROM blobs WHERE uploader_issuer = ?1 AND uploader_subject = ?2 AND created_at >= ?3

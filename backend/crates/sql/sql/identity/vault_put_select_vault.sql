SELECT COALESCE(SUM(length(bytes)), 0) FROM vault WHERE issuer = ?1 AND subject = ?2

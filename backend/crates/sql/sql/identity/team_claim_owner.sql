INSERT OR IGNORE INTO team_owner (issuer, subject) SELECT ?1, ?2 WHERE (SELECT COUNT(*) FROM accounts) <= 1

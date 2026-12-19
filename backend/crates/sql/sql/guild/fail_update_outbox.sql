UPDATE outbox SET attempts = ?2, state = ?3, next_attempt_at = ?4, lease_until = 0 WHERE id = ?1

DELETE FROM users
WHERE status = 'pending'
  AND created_at < NOW() - ($1::bigint * INTERVAL '1 second');

INSERT INTO users (username)
VALUES ($1)
ON CONFLICT (username) DO UPDATE SET updated_at = users.updated_at
RETURNING id, username, status, created_at, updated_at, is_active, (xmax::text::bigint <> 0) AS conflicted;

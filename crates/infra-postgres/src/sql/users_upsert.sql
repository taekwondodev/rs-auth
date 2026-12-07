INSERT INTO users (username)
VALUES ($1)
ON CONFLICT (username) DO NOTHING
RETURNING id, username, status, created_at, updated_at, is_active;

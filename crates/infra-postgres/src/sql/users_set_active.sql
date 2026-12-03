UPDATE users
SET is_active = $2
WHERE id = $1
RETURNING id, username, status, created_at, updated_at, is_active;

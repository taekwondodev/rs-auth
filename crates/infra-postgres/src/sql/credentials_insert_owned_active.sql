INSERT INTO credentials (id, user_id, passkey, name)
SELECT $1, u.id, $3, $4
FROM users u
WHERE u.id = $2 AND u.status = 'active' AND u.is_active = TRUE;
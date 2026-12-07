SELECT id, is_active FROM users WHERE id = $1 FOR UPDATE;

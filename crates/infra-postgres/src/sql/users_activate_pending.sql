UPDATE users SET status = 'active' WHERE id = $1 AND status = 'pending' AND is_active = TRUE;

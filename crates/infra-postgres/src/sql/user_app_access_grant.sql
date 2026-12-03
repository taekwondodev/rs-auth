INSERT INTO user_app_access (user_id, client_id)
VALUES ($1, $2)
ON CONFLICT (user_id, client_id) DO NOTHING;

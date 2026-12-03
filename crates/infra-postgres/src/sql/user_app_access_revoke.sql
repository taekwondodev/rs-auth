DELETE FROM user_app_access
WHERE user_id = $1 AND client_id = $2;

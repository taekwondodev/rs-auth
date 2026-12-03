SELECT EXISTS(
    SELECT 1 FROM user_app_access
    WHERE user_id = $1 AND client_id = $2
) AS granted;

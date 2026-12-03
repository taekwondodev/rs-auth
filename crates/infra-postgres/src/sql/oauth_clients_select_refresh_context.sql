SELECT
    c.client_id,
    c.name,
    c.redirect_uris,
    c.post_logout_redirect_uris,
    c.access_mode,
    c.client_type,
    c.signing_alg,
    c.client_secret_hash,
    c.created_at,
    c.updated_at,
    u.id AS user_id,
    u.username AS user_username,
    u.status AS user_status,
    u.created_at AS user_created_at,
    u.updated_at AS user_updated_at,
    u.is_active AS user_is_active,
    (a.user_id IS NOT NULL) AS has_app_access
FROM oauth_clients c
LEFT JOIN users u ON u.id = $2
LEFT JOIN user_app_access a ON a.user_id = $2 AND a.client_id = c.client_id
WHERE c.client_id = $1;

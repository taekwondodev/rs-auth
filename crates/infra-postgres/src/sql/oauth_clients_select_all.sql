SELECT
    client_id,
    name,
    redirect_uris,
    post_logout_redirect_uris,
    access_mode,
    client_type,
    signing_alg,
    client_secret_hash,
    created_at,
    updated_at
FROM oauth_clients
ORDER BY created_at ASC, client_id ASC;

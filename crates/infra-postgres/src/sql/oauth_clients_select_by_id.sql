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
WHERE client_id = $1;

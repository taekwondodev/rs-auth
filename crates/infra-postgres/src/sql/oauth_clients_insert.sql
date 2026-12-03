INSERT INTO oauth_clients (
    client_id,
    name,
    redirect_uris,
    post_logout_redirect_uris,
    access_mode,
    client_type,
    signing_alg,
    client_secret_hash
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING
    client_id,
    name,
    redirect_uris,
    post_logout_redirect_uris,
    access_mode,
    client_type,
    signing_alg,
    client_secret_hash,
    created_at,
    updated_at;

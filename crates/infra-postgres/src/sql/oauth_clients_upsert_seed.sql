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
ON CONFLICT (client_id) DO UPDATE SET
    name = EXCLUDED.name,
    redirect_uris = EXCLUDED.redirect_uris,
    post_logout_redirect_uris = EXCLUDED.post_logout_redirect_uris,
    access_mode = EXCLUDED.access_mode,
    client_type = EXCLUDED.client_type,
    signing_alg = EXCLUDED.signing_alg,
    client_secret_hash = CASE
        WHEN EXCLUDED.client_type = 'public' THEN NULL
        ELSE COALESCE(EXCLUDED.client_secret_hash, oauth_clients.client_secret_hash)
    END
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

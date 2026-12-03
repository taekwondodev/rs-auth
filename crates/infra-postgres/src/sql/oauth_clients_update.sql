UPDATE oauth_clients
SET
    name = COALESCE($2, name),
    redirect_uris = COALESCE($3, redirect_uris),
    post_logout_redirect_uris = COALESCE($4, post_logout_redirect_uris),
    access_mode = COALESCE($5, access_mode),
    signing_alg = COALESCE($6, signing_alg)
WHERE client_id = $1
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

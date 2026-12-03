INSERT INTO admin_api_keys (name, key_hash, scopes)
VALUES ($1, $2, $3)
ON CONFLICT (key_hash) DO UPDATE SET
    name = EXCLUDED.name,
    scopes = EXCLUDED.scopes
RETURNING id, name, key_hash, scopes, revoked_at, created_at;

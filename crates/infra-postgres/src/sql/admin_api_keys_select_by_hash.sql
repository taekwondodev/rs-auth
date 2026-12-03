SELECT id, name, key_hash, scopes, revoked_at, created_at
FROM admin_api_keys
WHERE key_hash = $1;

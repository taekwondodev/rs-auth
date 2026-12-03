-- OAuth 2.1 client registry, per-app access grants, and private Admin API keys.

CREATE TABLE oauth_clients (
    client_id                 TEXT        PRIMARY KEY CHECK (LENGTH(client_id) >= 1 AND LENGTH(client_id) <= 128),
    name                      TEXT        NOT NULL CHECK (LENGTH(TRIM(name)) >= 1),
    redirect_uris             TEXT[]      NOT NULL DEFAULT '{}',
    post_logout_redirect_uris TEXT[]      NOT NULL DEFAULT '{}',
    access_mode               TEXT        NOT NULL DEFAULT 'open' CHECK (access_mode IN ('open', 'restricted')),
    client_type               TEXT        NOT NULL DEFAULT 'public' CHECK (client_type IN ('public', 'confidential')),
    signing_alg               TEXT        NOT NULL DEFAULT 'EdDSA' CHECK (signing_alg IN ('EdDSA')),
    client_secret_hash        BYTEA,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (
        (client_type = 'public' AND client_secret_hash IS NULL)
        OR (client_type = 'confidential' AND client_secret_hash IS NOT NULL)
    )
);

CREATE TRIGGER trigger_oauth_clients_updated_at
BEFORE UPDATE ON oauth_clients
FOR EACH ROW
EXECUTE FUNCTION update_updated_at();

CREATE TABLE user_app_access (
    user_id    UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id  TEXT        NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, client_id)
);

CREATE INDEX idx_user_app_access_client_id ON user_app_access(client_id);

CREATE TABLE admin_api_keys (
    id         UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    name       TEXT        NOT NULL CHECK (LENGTH(TRIM(name)) >= 1),
    key_hash   BYTEA       NOT NULL UNIQUE,
    scopes     TEXT[]      NOT NULL DEFAULT '{}',
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

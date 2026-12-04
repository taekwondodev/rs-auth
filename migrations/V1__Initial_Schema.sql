-- PostgreSQL 18 initial schema for rs-auth.
-- Optimized for hot paths (OAuth refresh, passkey login, credential listing):
--   * Native PG 18 uuidv7() primary keys to avoid B-tree index fragmentation
--   * Zero redundant indexes (UNIQUE/PK indexes already cover single-key lookups)
--   * fillfactor = 80 on credentials and recovery_state for HOT counter/attempt updates
--   * Composite (user_id, created_at) index on credentials to serve login joins and sorted listings
--   * Fixed-width columns ordered before variable-length columns to minimize tuple padding

CREATE OR REPLACE FUNCTION update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION update_last_used()
RETURNS TRIGGER AS $$
BEGIN
    NEW.last_used_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TABLE users (
    id         UUID        PRIMARY KEY DEFAULT uuidv7(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    is_active  BOOLEAN     NOT NULL DEFAULT TRUE,
    username   TEXT        NOT NULL UNIQUE CHECK (LENGTH(username) >= 3),
    status     TEXT        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active'))
);

CREATE TRIGGER trigger_user_updated_at
BEFORE UPDATE ON users
FOR EACH ROW
EXECUTE FUNCTION update_updated_at();

CREATE TABLE credentials (
    user_id      UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ,
    id           BYTEA       PRIMARY KEY,
    passkey      JSONB       NOT NULL,
    name         TEXT
) WITH (fillfactor = 80);

CREATE INDEX idx_credentials_user_id_created_at ON credentials (user_id, created_at);

CREATE TRIGGER trigger_last_used
BEFORE UPDATE ON credentials
FOR EACH ROW
EXECUTE FUNCTION update_last_used();

CREATE TABLE recovery_codes (
    user_id    UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    position   INT         NOT NULL,
    used       BOOLEAN     NOT NULL DEFAULT FALSE,
    salt       BYTEA       NOT NULL,
    hash       BYTEA       NOT NULL,
    PRIMARY KEY (user_id, position)
);

CREATE TABLE recovery_state (
    user_id         UUID        PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    locked_until    TIMESTAMPTZ,
    last_rotated_at TIMESTAMPTZ,
    attempts        INT         NOT NULL DEFAULT 0
) WITH (fillfactor = 80);

CREATE TABLE oauth_clients (
    created_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    client_id                 TEXT        PRIMARY KEY CHECK (LENGTH(client_id) >= 1 AND LENGTH(client_id) <= 128),
    name                      TEXT        NOT NULL CHECK (LENGTH(TRIM(name)) >= 1),
    access_mode               TEXT        NOT NULL DEFAULT 'open' CHECK (access_mode IN ('open', 'restricted')),
    client_type               TEXT        NOT NULL DEFAULT 'public' CHECK (client_type IN ('public', 'confidential')),
    signing_alg               TEXT        NOT NULL DEFAULT 'EdDSA' CHECK (signing_alg IN ('EdDSA', 'ML-DSA-44', 'ML-DSA-65')),
    redirect_uris             TEXT[]      NOT NULL DEFAULT '{}',
    post_logout_redirect_uris TEXT[]      NOT NULL DEFAULT '{}',
    client_secret_hash        BYTEA,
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
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    client_id  TEXT        NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, client_id)
);

CREATE INDEX idx_user_app_access_client_id ON user_app_access (client_id);

CREATE TABLE admin_api_keys (
    id         UUID        PRIMARY KEY DEFAULT uuidv7(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    key_hash   BYTEA       NOT NULL UNIQUE,
    name       TEXT        NOT NULL CHECK (LENGTH(TRIM(name)) >= 1),
    scopes     TEXT[]      NOT NULL DEFAULT '{}'
);

<p align="center">
  <img src="docs/assets/logo.svg" width="180" alt="A pair of fogged glasses being wiped clean">
</p>

<h1 align="center">rs-auth</h1>

<p align="center">
  Self-hosted passkey SSO provider in Rust.<br>
  OAuth 2.1 + PKCE, OpenID Connect discovery, and JWKS-verifiable access tokens signed with EdDSA or post-quantum ML-DSA.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/rust-1.100%2B-orange?logo=rust" alt="Rust 1.100+">
  <img src="https://img.shields.io/badge/edition-2024-blue" alt="Rust edition 2024">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="MIT license"></a>
</p>

---

`rs-auth` is a standalone, stateless, horizontally scalable identity provider. It runs on a central auth host (`auth.<domain>`) that owns the WebAuthn Relying Party, so one passkey account signs users into web apps on different root domains, mobile apps, and CLIs. Downstream backends verify short-lived access tokens locally through JWKS and implement zero auth endpoints.

## How apps integrate

1. **Register the app** through the private Admin API (`POST /v1/admin/clients`) or declaratively at startup with `OAUTH_SEED_CLIENTS`.
2. **Sign users in** with the OAuth 2.1 authorization-code flow and mandatory `S256` PKCE. `/oauth/authorize` redirects to the embedded Hosted UI, where the user authenticates with a passkey.
3. **Exchange the code** at `/oauth/token` for `access_token`, `id_token`, and a rotating `refresh_token`.
4. **Verify tokens** in your backend against `/.well-known/jwks.json`, checking `iss`, `aud` (your `client_id`), and `exp`.

Client libraries shipped in this repository:

- [`sdk/ts`](sdk/ts/README.md): zero-dependency TypeScript browser SDK for the PKCE flow and WebAuthn ceremonies.
- [`crates/rs-auth-verifier`](crates/rs-auth-verifier/README.md): stateless Rust JWKS verifier (`EdDSA`, `ML-DSA-44`, `ML-DSA-65`) with an optional Axum extractor.

## Features

### Identity and SSO
- **OAuth 2.1 + PKCE**: `S256` is mandatory, `redirect_uri` is matched exactly against the registered client, and authorization codes are single-use with a 60s TTL. Replaying a code revokes any session family it minted.
- **OpenID Connect discovery**: `/.well-known/openid-configuration` and `/.well-known/jwks.json`, with `iss` derived from `AUTH_PUBLIC_URL`. RP-initiated logout at `/oauth/logout` and refresh-token revocation at `/oauth/revoke`.
- **Auth-only identity claims**: Access tokens carry `iss`, `sub`, `aud` (`client_id`), `username`, `iat`, and `exp` (RFC 9068). Application roles stay in the downstream backends.
- **Per-app access control**: Clients are `open` or `restricted`. For restricted clients, users need an explicit grant before a code or token is issued for that audience.
- **Dual refresh transport**: Browser sessions on the central host use host-only `HttpOnly; Secure; SameSite=Lax` cookies, while OAuth clients receive JSON refresh tokens. Refresh grants are bound to `(user, client_id)` with rotation and family reuse detection.
- **Embedded Hosted UI**: Server-rendered login, registration, recovery, and credential management pages (`/login`, `/register`, `/recovery`, `/account/credentials`) compiled into the binary, served under a strict CSP, and branded with `UI_SERVICE_NAME`, `UI_LOGO_URL`, and `UI_PRIMARY_COLOR`.
- **Admin API**: REST endpoints under `/v1/admin/*` on the private `INTERNAL_PORT`, authenticated with hashed API keys. They manage clients, per-app user grants, account disable and enable, and forced session revocation.

### Passkeys and recovery
- **WebAuthn passkeys**: Passwordless authentication. A user holds **multiple credentials** managed via `/v1/auth/credentials/*` (add, list, and remove behind a Bearer access token, with identity taken from the token rather than the request body). `excludeCredentials` prevents enrolling the same authenticator twice, and removing the last remaining credential is refused (409) to avoid permanent lockout.
- **Account recovery codes**: A batch of **10 high-entropy, single-use recovery codes** can be generated or rotated from `/v1/auth/recovery/generate` and `/v1/auth/recovery/rotate` (authenticated, 24h rotation cooldown). Codes are shown exactly once and stored only as **per-code salted hashes**. Recovery (`/v1/auth/recovery/begin|finish`) presents username plus a code and re-enrolls a fresh passkey; completion atomically invalidates the whole batch and revokes existing sessions. An **anti-brute-force lockout** (5 failures, growing cooldown) applies to the recovery path only.

### Token cryptography
- **Crypto-agile key ring**: HKDF derives `EdDSA` (Ed25519), post-quantum `ML-DSA-44` / `ML-DSA-65` (FIPS 204 / RFC 9964), and `HS256` refresh keys per secret generation. Keys are indexed by `(kid, alg)` with deterministic RFC 7638 / RFC 9964 §6 JWK thumbprints and published as `kty: "OKP"` and `kty: "AKP"` JWKs.
- **Zero-downtime rotation**: `JWT_SECRET_KEY` signs; optional `JWT_PREVIOUS_SECRET_KEYS` stay verifiable in JWKS until retired.
- **Per-client signing algorithm**: `oauth_clients.signing_alg` selects `EdDSA` (default, for broad OIDC compatibility), `ML-DSA-44`, or `ML-DSA-65`.

### Hardening
- **Input validation**: Max length, charset allowlist (`[a-zA-Z0-9_-]`), and `deny_unknown_fields` on all request DTOs. Unknown JSON keys are rejected with 400.
- **Body size limit**: 16 KB cap on public requests.
- **Cookie CSRF guard**: Cookie-authenticated POSTs are checked against `Origin` / `Sec-Fetch-Site`, and CORS is restricted to `AUTH_PUBLIC_URL`.
- **Information hiding**: Internal error details are logged server-side only; HTTP responses return fixed generic strings.
- **PII-free logs**: Usernames are never logged; only the subject UUID (`user_id`) is retained.

### Operations
- **Stateless replicas**: PostgreSQL holds durable state (users, credentials, recovery codes, OAuth clients, app access grants, Admin API keys). Redis holds ephemeral TTL state (refresh sessions and families, authorization codes, 60s WebAuthn ceremony challenges) and cleans itself up without background jobs.
- **Migrations as a CLI subcommand**: `rs-auth migrate` is safe to run concurrently across replicas.
- **Resilience**: Circuit breakers and exponential backoff around PostgreSQL and Redis.
- **Observability**: JSON structured tracing, Prometheus metrics, security audit events, and a `/healthz` endpoint on the private listener.
- **OpenAPI**: Swagger UI is available in dev builds with `--features openapi` and excluded from default builds.

## Architecture

Cargo workspace with hexagonal (ports and adapters) boundaries and one crate per architectural role. The compiler enforces the dependency direction:

```
crates/domain-shared    shared-kernel identifiers only (e.g. UserId), no business logic
crates/domain-auth      auth bounded context: entities, ports (UserStore, OAuthClientStore, AdminKeyStore, TokenSigner, SessionStore), AuthService, DomainError
crates/infra-postgres   durable AuthRepository implementation (Postgres)
crates/infra-jwt        sync TokenSigner (JwtCrypto) and async Redis SessionStore (RedisSessionStore)
crates/http             axum adapter: generic AppState<R, T, S>, handlers, wire DTOs, Hosted UI, Admin API
crates/rs-auth-verifier standalone stateless JWKS verifier for downstream backends
rs-auth (bin)           composition root, the only crate that picks concrete types
```

Ports are generic bounds monomorphized at the composition root, so the request path has no vtable indirection. Health checks are the single deliberate `dyn Trait` exception. The design encodes invariants in types (newtypes, validated constructors) so invalid states are unrepresentable. See [`AGENTS.md`](AGENTS.md#architecture-boundaries) for the boundaries and [`docs/adr`](docs/adr) for the recorded decisions.

## Quick Start

### Prerequisites

- **Docker & Docker Compose**
- **Rust 1.100+** (edition 2024, for development)

### 1. Configure Environment

```bash
cp .env.example .env
```

**⚠️ SECURITY WARNING**: `.env.example` contains placeholder passwords (`changeme_superuser_password`, `changeme_app_password`, and `changeme_redis_password`) that **MUST** be changed before deploying. Also set `AUTH_PUBLIC_URL`, `WEBAUTHN_RP_ID`, `JWT_AUDIENCE`, and generate a strong `JWT_SECRET_KEY` (minimum 32 bytes). To bootstrap the Admin API, set `ADMIN_BOOTSTRAP_API_KEY`.

### 2. Start Infrastructure & Run Migrations

```bash
docker compose up -d
```

`docker compose up -d` runs `/bin/server migrate` automatically before starting the server. To apply migrations manually against PostgreSQL:

```bash
rs-auth migrate
# Or adopt a pre-existing database initialized up to V5:
rs-auth migrate --baseline 5
```

### 3. Rotate Database Passwords

```bash
# 1. Connect to the PostgreSQL container as superuser
docker exec -it server_postgres psql -U postgres -d server_db

# 2. Change the password for the application role
ALTER ROLE server_app WITH PASSWORD 'your_secure_app_password';

# 3. Exit psql
\q

# 4. Update your .env file with the new password
# Edit .env and change:
POSTGRES_PASSWORD=your_secure_app_password

# 5. Restart the server container to apply the new password
docker compose restart server
```

### 4. Reverse-Proxy Header Limits for Post-Quantum ML-DSA JWTs

When OAuth clients use `signing_alg: "ML-DSA-44"` or `"ML-DSA-65"` (FIPS 204 / RFC 9964), signed JWTs are substantially larger than classical `EdDSA` tokens (~3.5 KB for `ML-DSA-44` and ~5 KB for `ML-DSA-65` in base64url compact serialization). When carried in `Authorization: Bearer <token>` headers to downstream APIs (or in `GET /oauth/logout?id_token_hint=...` query strings), they can exceed conservative default reverse-proxy header limits (commonly 4 KB or 8 KB total).

Configure every reverse proxy, ingress controller, and API gateway in front of `rs-auth` and downstream resource servers to allow **at least 8–16 KB** per HTTP request header (16 KB recommended to leave headroom alongside cookies and other headers):

- **nginx**: `large_client_header_buffers 4 16k;` (and `client_header_buffer_size 8k;` or `16k;`)
- **Envoy / Istio**: `max_request_headers_kb: 16` (or higher; default is 60 KiB)
- **Caddy**: `max_header_bytes 16KB` (default is 1 MiB)
- **AWS ALB / API Gateway / Cloudflare**: verify single-header and total-header limits are >= 16 KB (ALB allows 16 KB per header / 64 KB total; NGINX Ingress uses `large-client-header-buffers: "4 16k"`)


## Monitoring

### Prometheus Metrics

Available at `/metrics`:
- HTTP request duration histograms
- Database pool statistics
- Redis connection health
- Circuit breaker state

### Security Audit Logs

All security events are emitted as structured JSON fields with `security: true` for easy filtering:

| Event | Level | Fields |
|---|---|---|
| Auth success | INFO | `user_id`, `event` |
| Auth failure | WARN | `user_id`, `event`, `reason` |
| Token rejected | WARN | `reason` |
| Token reused | ERROR | `user_id`, `family_id` |
| Unauthorized access | WARN | - |
| Credential added | INFO | `user_id` |
| Credential removed | INFO | `user_id` |
| Recovery code generated | INFO | `user_id` |
| Recovery code used | ERROR | `user_id` |
| Recovery failed | WARN | `user_id`, `reason` |

Filter in Loki:
```
{job="rs-auth"} | json | security="true"
```

Logs are persisted via Docker `json-file` driver (100 MB × 5 files per container).

### Health Checks

Available at `/healthz`:
```json
{
  "timestamp": "2024-01-01T12:00:00Z",
  "checks": {
    "database": {
      "status": "healthy",
      "message": "Database connection successful",
      "response_time_ms": 5
    },
    "redis": {
      "status": "healthy",
      "message": "Redis connection successful",
      "response_time_ms": 2
    }
  }
}
```

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

See [`AGENTS.md`](AGENTS.md) for workspace rules and ADR pointers. SonarCloud analysis runs on pushes to `main` and on pull requests (`.github/workflows/sonar.yml`).

## License

[MIT](LICENSE)

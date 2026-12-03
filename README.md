<p align="center">
  <img src="docs/assets/logo.svg" width="200" alt="A pair of fogged glasses being wiped clean">
</p>

# Rust Backend Template

A production-ready Rust backend template featuring Type-Driven Design, hexagonal architecture, and comprehensive observability. Built with Axum, PostgreSQL, and Redis. Ships as a WebAuthn passkey + JWT authentication service.

## Template Philosophy

This template embodies **Type-Driven Design (TyDD)** principles:
- Encode business logic into the type system
- Make invalid states unrepresentable
- Leverage Rust's ownership model for zero-cost abstractions
- Prefer compile-time guarantees over runtime checks

## Features

### Core Architecture
- **Hexagonal / Ports & Adapters**: Cargo workspace, one crate per architectural role — business logic never depends on a specific database, cache, or web framework
- **Bounded-Context Ready**: Each feature is its own set of crates (`domain-<name>` + adapters), sharing only a minimal identifier kernel — adding a second feature never means reaching into the first one's internals
- **Type-Driven Design**: NewTypes, strong typing, and compile-time safety
- **Generic Ports, Zero-Cost Dispatch**: Repository/service traits are generic bounds, monomorphized at the composition root — no vtable indirection on the request path. The one deliberate exception is health checks: an open-ended, heterogeneous set of dependencies genuinely needs dynamic dispatch, so that's the single `dyn Trait` in the workspace
- **Async First**: Built on Tokio runtime with Axum web framework

### Resilience & Reliability
- **Circuit Breaker Pattern**: Automatic failure detection and recovery for external dependencies
- **Exponential Backoff**: Intelligent retry mechanism for transient failures
- **Health Checks**: Comprehensive endpoint for monitoring service and dependency health

### Database & Caching
- **PostgreSQL**: Type-safe queries with deadpool connection pooling
- **Redis**: Single owner of ephemeral TTL state — refresh sessions with family reuse detection, single-use OAuth 2.1 authorization codes, and single-use 60s WebAuthn ceremony challenges (`GETDEL`), self-cleaning via TTL with no background jobs
- **Query Builders**: Optional dynamic SQL builders for complex operations
- **Connection Pooling**: Efficient resource management with deadpool

### Observability (Day 0)
- **Structured Tracing**: `tracing` + `tracing-subscriber` with JSON output (NDJSON) for log aggregators
- **Prometheus Metrics**: Built-in metrics collection with custom histograms
- **Request Tracing**: Automatic HTTP request/response logging with method, path, status, and latency
- **Security Audit Logging**: Structured security events for auth success/failure, token rejection, and privilege escalation attempts
- **Error Context**: Rich error propagation with full context preservation

### Developer Experience
- **Swagger UI**: Interactive API documentation with OpenAPI 3.0 (dev-only, `--features openapi`; excluded from default/prod builds)
- **Type-Safe Configuration**: Environment-based config with validation
- **Hot Reload Ready**: Fast iteration with cargo-watch
- **Comprehensive Tests**: Service layer and domain type testing strategy

### Security
- **WebAuthn Passkeys**: Passwordless authentication. A user holds **multiple credentials** managed via `/v1/auth/credentials/*` (add, list, and remove behind a Bearer access token, with identity taken from the token rather than the request body). `excludeCredentials` prevents enrolling the same authenticator twice, and removing the last remaining credential is refused (409) to avoid permanent lockout.
- **Account Recovery Codes**: A user who loses every authenticator is not locked out. A batch of **10 high-entropy, single-use recovery codes** (Google/Microsoft/GitHub pattern) can be generated or rotated from `/v1/auth/recovery/generate` and `/v1/auth/recovery/rotate` (authenticated, 24h rotation cooldown). Codes are shown exactly once and stored only as **per-code salted hashes**. Recovery (`/v1/auth/recovery/begin|finish`) presents username + a code (the one flow without a passkey or token) and re-enrolls a fresh passkey via a `recovery`-purpose ceremony; completion atomically invalidates the whole batch. An **anti-brute-force lockout** (5 failures, growing cooldown) lives in Postgres and is recovery-path only, so normal passkey login is unaffected.
- **Central Auth Host & Host-Only Cookies**: Configured via `AUTH_PUBLIC_URL` and `WEBAUTHN_RP_ID`. Central SSO browser cookies are host-only (`HttpOnly; Secure; SameSite=Lax; Path=/`, no wildcard `Domain`) and CORS is restricted to `AUTH_PUBLIC_URL`.
- **Input Validation**: Max length, charset allowlist (`[a-zA-Z0-9_-]`), and `deny_unknown_fields` on all request DTOs — unknown JSON keys rejected with 400
- **Body Size Limit**: 16 KB cap on all requests — prevents memory exhaustion from oversized payloads
- **Information Hiding**: Internal error details (DB errors, JWT internals, stack context) are logged server-side only — HTTP responses return fixed generic strings
- **PII-Free Logs**: Usernames and other personal identifiers are never written to logs — only the subject UUID (`user_id`) is retained for non-repudiation
- **Secret Management & OIDC Discovery**: HKDF derives `EdDSA` (Ed25519), post-quantum `ML-DSA-44` / `ML-DSA-65` (FIPS 204 / RFC 9964), and `HS256` refresh keys per secret generation (`JWT_SECRET_KEY` plus optional `JWT_PREVIOUS_SECRET_KEYS` for zero-downtime rotation), indexed by `(kid, alg)` with deterministic RFC 7638 / RFC 9964 §6 JWK thumbprints, published at `/.well-known/jwks.json` (`kty: "OKP"` and `kty: "AKP"`) alongside `/.well-known/openid-configuration` (with `iss` derived from `AUTH_PUBLIC_URL`). Signing algorithm is selectable per OAuth client via `oauth_clients.signing_alg` (`EdDSA`, `ML-DSA-44`, `ML-DSA-65`).
- **RFC 9068 Compliance**: Access tokens carry `iss` and `aud` claims, validated on every request to prevent cross-service relay attacks
- **Token Family Reuse Detection**: Replaying a rotated refresh token immediately revokes the entire session chain
- **Security Audit Trail**: Tamper-evident structured log of all authentication and authorization events

## Architecture

Cargo workspace, one crate per architectural role. Dependency direction is enforced by the compiler, not by convention:

```
crates/domain-shared    shared-kernel identifiers only (e.g. UserId) — no business logic
crates/domain-auth      auth bounded context: entities, focused ports (UserStore/OAuthClientStore/AdminKeyStore, TokenSigner, SessionStore), AuthService, DomainError
crates/infra-postgres   durable AuthRepository implementation (Postgres)
crates/infra-jwt        pure sync TokenSigner (JwtCrypto) + async Redis SessionStore (RedisSessionStore)
crates/http             axum adapter: generic AppState<R, T, S>, handlers, wire DTOs, pre-serialized discovery
crates/rs-auth-verifier standalone stateless JWKS verifier crate (EdDSA + ML-DSA-44/65)
rs-server (bin)         composition root — the only crate that picks concrete types
```

`domain-*` crates depend on nothing infra- or HTTP-flavored — no `axum`, `tokio-postgres`, `redis`,
or `jsonwebtoken` in sight. `infra-*`/`http` each depend on their one domain crate and nothing else
in the workspace (health-checking comes from the `rs-repository-utils` library dependency, not a
local crate). Adding a second feature (payments, notifications, ...) means adding a parallel
`domain-<name>`/`infra-<name>` crate set, not editing `domain-auth` — see
[`AGENTS.md`](AGENTS.md#architecture-boundaries) for the architectural boundaries.

## Quick Start

### Prerequisites

- **Docker & Docker Compose** (for infrastructure)
- **Rust 1.100+** (edition 2024, for development)
- **Git**

### 1. Configure Environment

```bash
cp .env.example .env
# Edit .env with your settings
```

**⚠️ SECURITY WARNING**: The default `.env.example` contains placeholder passwords (`changeme_superuser_password`, `changeme_app_password`, and `changeme_redis_password`) that **MUST** be changed before deploying to any environment. Also set `AUTH_PUBLIC_URL`, `WEBAUTHN_RP_ID`, `JWT_AUDIENCE`, and generate a strong `JWT_SECRET_KEY` (minimum 32 bytes).

### 2. Start Infrastructure & Run Migrations

```bash
docker compose up -d
```

`docker compose up -d` runs `/bin/server migrate` automatically before starting the server. To apply migrations manually against PostgreSQL:

```bash
rs-server migrate
# Or adopt a pre-existing database initialized up to V5:
rs-server migrate --baseline 5
```

### 3. Change Database Passwords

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

Configure every reverse proxy, ingress controller, and API gateway in front of `rs-server` and downstream resource servers to allow **at least 8–16 KB** per HTTP request header (16 KB recommended to leave headroom alongside cookies and other headers):

- **nginx**: `large_client_header_buffers 4 16k;` (and `client_header_buffer_size 8k;` or `16k;`)
- **Envoy / Istio**: `max_request_headers_kb: 16` (or higher; default is 60 KiB)
- **Caddy**: `max_header_bytes 16KB` (default is 1 MiB)
- **AWS ALB / API Gateway / Cloudflare**: verify single-header and total-header limits are >= 16 KB (ALB allows 16 KB per header / 64 KB total; NGINX Ingress uses `large-client-header-buffers: "4 16k"`)

---

## Usage Guide

For workspace rules, verification commands, and ADR pointers, see [`AGENTS.md`](AGENTS.md).

## Testing

```bash
cargo test --workspace
```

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
{job="rs-server"} | json | security="true"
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

### SonarQube (Optional)

To enable SonarQube analysis:

1. Add GitHub Secrets:
   - `SONAR_TOKEN`: Your SonarCloud token

The workflow automatically configures project key and organization from your repository name.

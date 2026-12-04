# Features and architecture

Detailed reference for what `rs-auth` provides and how the workspace is organized. For a short overview and the quick start, see the [README](../README.md).

## Integration flow

1. **Register the app** through the private Admin API (`POST /v1/admin/clients`) or declaratively at startup with `OAUTH_SEED_CLIENTS`.
2. **Sign users in** with the OAuth 2.1 authorization-code flow and mandatory `S256` PKCE. `/oauth/authorize` redirects to the embedded Hosted UI, where the user authenticates with a passkey.
3. **Exchange the code** at `/oauth/token` for `access_token`, `id_token`, and a rotating `refresh_token`.
4. **Verify tokens** in your backend against `/.well-known/jwks.json`, checking `iss`, `aud` (your `client_id`), and `exp`.

Client libraries shipped in this repository:

- [`sdk/ts`](../sdk/ts/README.md): zero-dependency TypeScript browser SDK for the PKCE flow and WebAuthn ceremonies.
- [`crates/rs-auth-verifier`](../crates/rs-auth-verifier/README.md): stateless Rust JWKS verifier (`EdDSA`, `ML-DSA-44`, `ML-DSA-65`) with an optional Axum extractor.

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
crates/domain-auth      auth bounded context: entities, ports (UserStore, OAuthClientStore, AdminKeyStore, TokenSigner, SessionStore, ErasureLedger), AuthService, DomainError
crates/infra-postgres   durable AuthRepository implementation (PostgreSQL 18)
crates/infra-jwt        sync TokenSigner (JwtCrypto) and async Redis 8 SessionStore (RedisSessionStore)
crates/infra-backup     AES-256-GCM encrypted backup/restore and zero-PII GDPR erasure ledger
crates/http             axum adapter: generic AppState<R, T, S, E>, handlers, wire DTOs, Hosted UI, Admin API
crates/resilience       project-agnostic circuit breaker, observed Postgres/Redis wrappers, and health-check aggregation
crates/rs-auth-verifier standalone stateless JWKS verifier for downstream backends
rs-auth (bin)           composition root, the only crate that picks concrete types
```

Ports are generic bounds monomorphized at the composition root, so the request path has no vtable indirection. Health checks are the single deliberate `dyn Trait` exception. Architectural boundaries are enforced in [`tests/architecture_invariants.rs`](../tests/architecture_invariants.rs); see [`docs/adr`](adr) for the recorded decisions.

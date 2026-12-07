# `rs-auth-verifier`

Stateless `EdDSA` and post-quantum `ML-DSA` (`ML-DSA-44` / `ML-DSA-65`, FIPS 204 / RFC 9964) JWT and JWKS verifier crate for downstream Rust backends authenticating against `rs-auth`.

- Zero dependency on `rs-auth` internals (`domain-*`, `infra-*`, `http`).
- Fetches and caches `Ed25519` (`kty: "OKP"`, `EdDSA`) and RFC 9964 `ML-DSA` (`kty: "AKP"`, `ML-DSA-44` / `ML-DSA-65`) public keys from `/.well-known/jwks.json`.
- Strictly verifies header `alg` (`EdDSA`, `ML-DSA-44`, or `ML-DSA-65`), `typ` (`at+jwt` per RFC 9068 by default), `(kid, alg)` key lookup (preventing algorithm confusion), `iss`, `aud`, and `exp`.
- Performs a rate-limited, singleflight JWKS refresh when an unknown `(kid, alg)` appears during zero-downtime key rotation.
- Survives transient `rs-auth` outages via `stale-if-error` JWKS fallback (24h default `max_stale`, configurable or opt-out with `Duration::ZERO`), with `last_fetch_failure()` and an optional `with_on_fetch_error(...)` callback.
- Offloads post-quantum `ML-DSA-44` / `ML-DSA-65` signature verification onto Tokio's blocking pool so async workers stay responsive under load.
- Optional `axum` feature providing a `VerifiedClaims` extractor and `require_auth` middleware using static dispatch.

> **Reverse-proxy header limit note for ML-DSA:** `ML-DSA-44` (~3.5 KB) and `ML-DSA-65` (~5 KB) JWTs sent in `Authorization: Bearer <token>` headers require reverse proxies in front of your backend to allow **>= 8–16 KB** HTTP request headers (e.g., nginx `large_client_header_buffers 4 16k;`).

## Drop-in Axum Backend Setup

Add `rs-auth-verifier` with the `axum` feature to your backend's `Cargo.toml`:

```toml
[dependencies]
rs-auth-verifier = { path = "../rs-auth/crates/rs-auth-verifier", features = ["axum"] }
```

### Option 1: Direct `VerifiedClaims` extractor

```rust
use std::sync::Arc;

use axum::{Json, Router, routing::get};
use rs_auth_verifier::{JwksVerifier, VerifiedClaims, VerifierConfig};

async fn me(claims: VerifiedClaims) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "user_id": claims.sub,
        "username": claims.username,
        "aud": claims.aud,
    }))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = VerifierConfig::new("https://auth.example.com", "my-app-client-id")?;
    let verifier = Arc::new(JwksVerifier::new(config)?);

    let app = Router::new()
        .route("/api/me", get(me))
        .with_state(verifier);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

### Option 2: Custom `AppState` + `require_auth` middleware

```rust
use std::sync::Arc;

use axum::{Extension, Router, middleware, routing::get};
use rs_auth_verifier::{
    JwksVerifier, ReqwestJwksFetcher, SystemClock, VerifiedClaims, VerifierConfig,
    axum_support::{VerifierState, require_auth},
};

#[derive(Clone)]
struct AppState {
    verifier: Arc<JwksVerifier<ReqwestJwksFetcher, SystemClock>>,
    // db: ...,
}

impl VerifierState for AppState {
    type Fetcher = ReqwestJwksFetcher;
    type Clock = SystemClock;

    fn verifier(&self) -> &JwksVerifier<Self::Fetcher, Self::Clock> {
        &self.verifier
    }
}

async fn protected(Extension(claims): Extension<VerifiedClaims>) -> String {
    format!("Hello, {} ({})", claims.username(), claims.user_id())
}

fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/api/protected", get(protected))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_auth::<AppState>,
        ))
        .with_state(state)
}
```

## Standalone (non-Axum) verification

```rust
use rs_auth_verifier::{JwksVerifier, VerifierConfig};

let config = VerifierConfig::new("https://auth.example.com", "my-app-client-id")?;
let verifier = JwksVerifier::new(config)?;
let claims = verifier.verify(bearer_token).await?;
println!("authenticated user {} ({})", claims.username(), claims.user_id());
```

## Outage resilience (`stale-if-error`)

When the normal `cache_ttl` (default 5m) expires while `rs-auth` is unreachable, `JwksVerifier` continues serving previously cached keys for up to `max_stale` (default 24h) while emitting a `tracing::warn!` log, recording `last_fetch_failure()`, and invoking any registered error callback:

```rust
use std::time::Duration;
use rs_auth_verifier::{VerifierConfig, VerifierError};

fn log_jwks_failure(err: &VerifierError) {
    eprintln!("JWKS refresh degraded: {err}");
}

let config = VerifierConfig::new("https://auth.example.com", "my-app-client-id")?
    .with_max_stale(Duration::from_secs(6 * 3600)) // or Duration::ZERO to fail closed
    .with_on_fetch_error(log_jwks_failure);
```

## Deterministic testing

Disable default features if you do not need `reqwest`, and inject a custom `JwksFetcher` and `Clock` via `JwksVerifier::with_fetcher_and_clock(...)`.

## Crate features

| Feature | Default | Description |
|---|---|---|
| `reqwest` | Yes | Enables `ReqwestJwksFetcher` (`rustls`) and `JwksVerifier::new(...)` |
| `axum` | No | Enables `axum_support::VerifierState`, `FromRequestParts` for `VerifiedClaims`, and `require_auth` middleware |

# `rs-auth-verifier`

Stateless `EdDSA` JWT and JWKS verifier crate for downstream Rust backends authenticating against `rs-server`.

- Zero dependency on `rs-server` internals (`domain-*`, `infra-*`, `http`).
- Fetches and caches `Ed25519` (`OKP` / `EdDSA`) public keys from `/.well-known/jwks.json`.
- Strictly verifies header `alg == EdDSA`, `typ` (`at+jwt` per RFC 9068 by default), `(kid, alg)` key lookup, `iss`, `aud`, and `exp`.
- Performs a rate-limited, singleflight JWKS refresh when an unknown `kid` appears during zero-downtime key rotation.
- Optional `axum` feature providing a `VerifiedClaims` extractor and `require_auth` middleware using static dispatch.

## Drop-in Axum Backend Setup

Add `rs-auth-verifier` with the `axum` feature to your backend's `Cargo.toml`:

```toml
[dependencies]
rs-auth-verifier = { path = "../rs-server/crates/rs-auth-verifier", features = ["axum"] }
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

## Deterministic testing

Disable default features if you do not need `reqwest`, and inject a custom `JwksFetcher` and `Clock` via `JwksVerifier::with_fetcher_and_clock(...)`.

## Crate features

| Feature | Default | Description |
|---|---|---|
| `reqwest` | Yes | Enables `ReqwestJwksFetcher` (`rustls`) and `JwksVerifier::new(...)` |
| `axum` | No | Enables `axum_support::VerifierState`, `FromRequestParts` for `VerifiedClaims`, and `require_auth` middleware |

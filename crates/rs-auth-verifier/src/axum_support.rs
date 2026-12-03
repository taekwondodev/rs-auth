//! Optional Axum extractor and middleware support (behind the `axum` feature).
//!
//! Uses static dispatch via [`VerifierState`] rather than trait objects:
//!
//! - Use `Arc<JwksVerifier<...>>` directly as router state, or implement the
//!   3-line [`VerifierState`] trait on your own `AppState`.
//! - Extract [`VerifiedClaims`] directly in handlers, or attach
//!   [`require_auth`] via `axum::middleware::from_fn_with_state` and read
//!   `Extension<VerifiedClaims>`.

use std::sync::Arc;

use axum::Json;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::{Clock, JwksFetcher, JwksVerifier, VerifiedClaims, VerifierError};

/// State adapter allowing [`VerifiedClaims`] extraction and [`require_auth`]
/// middleware to work with either `Arc<JwksVerifier<...>>` directly or any
/// custom application state struct via static dispatch.
pub trait VerifierState {
    type Fetcher: JwksFetcher;
    type Clock: Clock;

    fn verifier(&self) -> &JwksVerifier<Self::Fetcher, Self::Clock>;
}

impl<F, C> VerifierState for JwksVerifier<F, C>
where
    F: JwksFetcher,
    C: Clock,
{
    type Fetcher = F;
    type Clock = C;

    fn verifier(&self) -> &JwksVerifier<F, C> {
        self
    }
}

impl<F, C> VerifierState for Arc<JwksVerifier<F, C>>
where
    F: JwksFetcher,
    C: Clock,
{
    type Fetcher = F;
    type Clock = C;

    fn verifier(&self) -> &JwksVerifier<F, C> {
        self.as_ref()
    }
}

#[derive(Serialize)]
struct AuthErrorBody {
    error: &'static str,
}

/// Sanitized HTTP rejection returned when Bearer verification fails.
///
/// Never exposes internal cryptographic, header, or JWKS transport details to
/// HTTP clients.
#[derive(Debug)]
pub struct AuthRejection {
    status: StatusCode,
    error: &'static str,
    www_authenticate: Option<&'static str>,
}

impl AuthRejection {
    fn unauthorized() -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            error: "unauthorized",
            www_authenticate: Some("Bearer"),
        }
    }

    fn service_unavailable() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            error: "auth_service_unavailable",
            www_authenticate: None,
        }
    }

    pub fn status(&self) -> StatusCode {
        self.status
    }
}

impl From<VerifierError> for AuthRejection {
    fn from(err: VerifierError) -> Self {
        match err {
            VerifierError::JwksFetch(_) | VerifierError::InvalidJwks(_) => {
                Self::service_unavailable()
            }
            _ => Self::unauthorized(),
        }
    }
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(AuthErrorBody { error: self.error })).into_response();
        if let Some(challenge) = self.www_authenticate {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(challenge),
            );
        }
        response
    }
}

impl<S> FromRequestParts<S> for VerifiedClaims
where
    S: VerifierState + Send + Sync,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let verifier = state.verifier();
        if let Some(existing) = parts.extensions.get::<VerifiedClaims>()
            && existing.iss == verifier.config().issuer()
            && existing.aud == verifier.config().audience()
        {
            return Ok(existing.clone());
        }

        let token = extract_bearer_token(&parts.headers).ok_or_else(AuthRejection::unauthorized)?;
        verifier.verify(token).await.map_err(AuthRejection::from)
    }
}

/// Axum middleware that requires a valid `Authorization: Bearer <token>` header
/// and inserts the verified [`VerifiedClaims`] into request extensions.
///
/// Downstream handlers can read either `Extension<VerifiedClaims>` or
/// `VerifiedClaims` directly (which reuses the extension without re-verifying).
pub async fn require_auth<S>(
    State(state): State<S>,
    mut req: Request,
    next: Next,
) -> Result<Response, AuthRejection>
where
    S: VerifierState + Send + Sync,
{
    let token = extract_bearer_token(req.headers()).ok_or_else(AuthRejection::unauthorized)?;
    let claims = state
        .verifier()
        .verify(token)
        .await
        .map_err(AuthRejection::from)?;
    req.extensions_mut().insert(claims);
    Ok(next.run(req).await)
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, rest) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() || token.contains(char::is_whitespace) {
        return None;
    }
    Some(token)
}

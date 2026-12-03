use axum::{extract::FromRequestParts, http::request::Parts};
use domain_auth::{AccessTokenClaims, AuthRepository, ClientContext, JwtService, SecurityEvent};

use crate::{error::HttpError, state::AppState};

const UNAUTHORIZED_MESSAGE: &str = "You are unauthorized";
const BEARER_PREFIX: &str = "Bearer ";

impl<R, J> FromRequestParts<AppState<R, J>> for AccessTokenClaims
where
    R: AuthRepository + 'static,
    J: JwtService + 'static,
{
    type Rejection = HttpError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState<R, J>,
    ) -> Result<Self, Self::Rejection> {
        let client = ClientContext::from_request_parts(parts, state)
            .await
            .unwrap();

        let auth_header = extract_auth_header(parts).inspect_err(|_| {
            SecurityEvent::Unauthorized { client: &client }.emit();
        })?;
        is_bearer_token(auth_header).inspect_err(|_| {
            SecurityEvent::Unauthorized { client: &client }.emit();
        })?;
        let token = extract_token(auth_header);
        let claims = state
            .jwt_service
            .validate_access(token)
            .await
            .inspect_err(|_| {
                SecurityEvent::TokenRejected {
                    reason: "invalid or expired access token",
                    client: &client,
                }
                .emit();
            })?;

        Ok(claims)
    }
}

fn extract_auth_header(parts: &Parts) -> Result<&str, HttpError> {
    parts
        .headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| HttpError::unauthorized(UNAUTHORIZED_MESSAGE))
}

fn is_bearer_token(auth_header: &str) -> Result<(), HttpError> {
    if !auth_header.starts_with(BEARER_PREFIX) {
        return Err(HttpError::unauthorized(UNAUTHORIZED_MESSAGE));
    }

    Ok(())
}

fn extract_token(auth_header: &str) -> &str {
    auth_header.strip_prefix(BEARER_PREFIX).unwrap()
}

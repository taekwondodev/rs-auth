use axum::{extract::FromRequestParts, http::request::Parts};
use domain_auth::{
    AdminApiKey, AuthRepository, ClientContext, ErasureLedger, SecurityEvent, SessionStore,
    TokenSigner, admin_scopes,
};

use crate::{error::HttpError, state::AppState};

const BEARER_PREFIX: &str = "Bearer ";

/// Authenticated private Admin API caller holding `clients:read` (or `*`).
pub struct AdminClientsRead(pub AdminApiKey);

/// Authenticated private Admin API caller holding `clients:write` (or `*`).
pub struct AdminClientsWrite(pub AdminApiKey);

/// Authenticated private Admin API caller holding `users:write` (or `*`).
pub struct AdminUsersWrite(pub AdminApiKey);

impl<R, T, S, E> FromRequestParts<AppState<R, T, S, E>> for AdminClientsRead
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    type Rejection = HttpError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState<R, T, S, E>,
    ) -> Result<Self, Self::Rejection> {
        let key = authenticate_admin_request(parts, state, admin_scopes::CLIENTS_READ).await?;
        Ok(Self(key))
    }
}

impl<R, T, S, E> FromRequestParts<AppState<R, T, S, E>> for AdminClientsWrite
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    type Rejection = HttpError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState<R, T, S, E>,
    ) -> Result<Self, Self::Rejection> {
        let key = authenticate_admin_request(parts, state, admin_scopes::CLIENTS_WRITE).await?;
        Ok(Self(key))
    }
}

impl<R, T, S, E> FromRequestParts<AppState<R, T, S, E>> for AdminUsersWrite
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    type Rejection = HttpError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState<R, T, S, E>,
    ) -> Result<Self, Self::Rejection> {
        let key = authenticate_admin_request(parts, state, admin_scopes::USERS_WRITE).await?;
        Ok(Self(key))
    }
}

async fn authenticate_admin_request<R, T, S, E>(
    parts: &mut Parts,
    state: &AppState<R, T, S, E>,
    required_scope: &str,
) -> Result<AdminApiKey, HttpError>
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
    E: ErasureLedger + 'static,
{
    let client = ClientContext::from_request_parts(parts, state)
        .await
        .unwrap();

    let Some(header_val) = parts.headers.get(axum::http::header::AUTHORIZATION) else {
        SecurityEvent::AdminAuthRejected {
            reason: "missing authorization header",
            client: &client,
        }
        .emit();
        return Err(HttpError::unauthorized("Unauthorized"));
    };

    let Ok(auth_header) = header_val.to_str() else {
        SecurityEvent::AdminAuthRejected {
            reason: "malformed authorization header",
            client: &client,
        }
        .emit();
        return Err(HttpError::unauthorized("Unauthorized"));
    };

    let Some(token) = auth_header.strip_prefix(BEARER_PREFIX) else {
        SecurityEvent::AdminAuthRejected {
            reason: "malformed authorization header",
            client: &client,
        }
        .emit();
        return Err(HttpError::unauthorized("Unauthorized"));
    };

    if token.is_empty()
        || token
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        SecurityEvent::AdminAuthRejected {
            reason: "malformed bearer api key",
            client: &client,
        }
        .emit();
        return Err(HttpError::unauthorized("Unauthorized"));
    }

    let key = state
        .auth_service
        .authenticate_admin_key(token, required_scope, &client)
        .await?;

    Ok(key)
}

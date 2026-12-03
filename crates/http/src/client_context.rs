use std::convert::Infallible;

use axum::extract::FromRequestParts;
use axum::http::{header, request::Parts};
use domain_auth::{AuthRepository, ClientContext, SessionStore, TokenSigner};

use crate::state::AppState;

/// Extracts client metadata (TCP peer address from `ConnectInfo` and
/// `User-Agent` header) for security audit events. Untrusted forwarded IP
/// headers (such as `x-real-ip`) are ignored.
impl<R, T, S> FromRequestParts<AppState<R, T, S>> for ClientContext
where
    R: AuthRepository + 'static,
    T: TokenSigner + 'static,
    S: SessionStore + 'static,
{
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &AppState<R, T, S>,
    ) -> Result<Self, Self::Rejection> {
        Ok(ClientContext {
            ip: extract_ip(parts),
            user_agent: extract_user_agent(parts),
        })
    }
}

pub(crate) fn extract_user_agent(parts: &Parts) -> Option<String> {
    parts
        .headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

pub(crate) fn extract_ip(parts: &Parts) -> Option<std::net::IpAddr> {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;

    parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip())
}

#[cfg(test)]
mod tests;

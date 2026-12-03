use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{HeaderMap, HeaderName, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use domain_auth::DomainError;

use crate::error::HttpError;

const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");
const ERR_CROSS_ORIGIN: &str = "Cross-origin request rejected";

/// Extracts at most one header value for `name`; returns `Err(())` when
/// duplicate headers are present (preventing header-smuggling ambiguity).
fn single_header<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Result<Option<&'a [u8]>, ()> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    Ok(Some(first.as_bytes()))
}

/// Fail-closed CSRF guard for cookie-authenticated state-changing POST
/// endpoints (`POST /v1/auth/refresh` and `POST /v1/auth/logout`).
///
/// Because the central SSO refresh cookie uses `SameSite=Lax` to support
/// top-level OAuth 2.1 redirects, a compromised sibling subdomain on the same
/// registrable site could otherwise issue a cross-origin POST with the cookie
/// attached. This middleware enforces:
/// - At least one of `Sec-Fetch-Site` or `Origin` must be present (fail-closed)
/// - No duplicate `Sec-Fetch-Site` or `Origin` headers
/// - If `Sec-Fetch-Site` is present, it must equal `same-origin` (rejecting `same-site`, `cross-site`, `none`)
/// - If `Origin` is present, it must match `AUTH_PUBLIC_URL`'s exact canonical origin
///
/// Zero heap allocations per request (`expected_origin` is pre-computed once at
/// router construction).
pub async fn require_same_origin(
    State(expected_origin): State<Arc<str>>,
    req: Request,
    next: Next,
) -> Response {
    let Ok(sec_fetch_site) = single_header(req.headers(), &SEC_FETCH_SITE) else {
        return HttpError::from(DomainError::Forbidden(ERR_CROSS_ORIGIN)).into_response();
    };
    let Ok(origin) = single_header(req.headers(), &header::ORIGIN) else {
        return HttpError::from(DomainError::Forbidden(ERR_CROSS_ORIGIN)).into_response();
    };

    if sec_fetch_site.is_none() && origin.is_none() {
        return HttpError::from(DomainError::Forbidden(ERR_CROSS_ORIGIN)).into_response();
    }
    if let Some(site) = sec_fetch_site
        && site != b"same-origin"
    {
        return HttpError::from(DomainError::Forbidden(ERR_CROSS_ORIGIN)).into_response();
    }
    if let Some(orig) = origin
        && orig != expected_origin.as_bytes()
    {
        return HttpError::from(DomainError::Forbidden(ERR_CROSS_ORIGIN)).into_response();
    }

    next.run(req).await
}

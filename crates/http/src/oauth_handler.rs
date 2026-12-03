use std::borrow::Cow;

use axum::{
    Form, Json,
    extract::{FromRequest, Query, Request, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use domain_auth::{
    AuthRepository, ClientContext, DomainError, ExchangeAuthorizationCodeCommand, JwtService,
    OAuthAuthorizeCommand, OAuthLogoutCommand, RefreshOAuthTokenCommand, RevokeOAuthTokenCommand,
    oauth::ERR_INVALID_CLIENT,
};
use serde::Deserialize;
use url::Url;

use crate::{
    dto::{MessageResponse, OAuthErrorResponse, OAuthTokenResponse},
    error::HttpError,
    middleware::metrics,
    state::AppState,
};

#[derive(Debug, Deserialize)]
pub struct OAuthAuthorizeQuery {
    pub response_type: Option<Box<str>>,
    pub client_id: Option<Box<str>>,
    pub redirect_uri: Option<Box<str>>,
    pub code_challenge: Option<Box<str>>,
    pub code_challenge_method: Option<Box<str>>,
    pub state: Option<Box<str>>,
    pub scope: Option<Box<str>>,
    pub nonce: Option<Box<str>>,
}

#[derive(Deserialize)]
pub struct OAuthTokenRequest {
    pub grant_type: Option<Box<str>>,
    pub code: Option<Box<str>>,
    pub redirect_uri: Option<Box<str>>,
    pub code_verifier: Option<Box<str>>,
    pub refresh_token: Option<Box<str>>,
    pub client_id: Option<Box<str>>,
    pub client_secret: Option<Box<str>>,
}

#[derive(Deserialize)]
pub struct OAuthRevokeRequest {
    pub token: Option<Box<str>>,
    #[serde(default)]
    pub token_type_hint: Option<Box<str>>,
    pub client_id: Option<Box<str>>,
    pub client_secret: Option<Box<str>>,
}

#[derive(Debug, Deserialize)]
pub struct OAuthLogoutQuery {
    pub post_logout_redirect_uri: Option<Box<str>>,
    pub client_id: Option<Box<str>>,
    pub id_token_hint: Option<Box<str>>,
    pub state: Option<Box<str>>,
}

struct BasicCredentials {
    client_id: Box<str>,
    client_secret: Box<str>,
}

struct ResolvedClientCredentials {
    client_id: Option<Box<str>>,
    client_secret: Option<Box<str>>,
}

/// OAuth 2.1 Authorization Endpoint (`GET /oauth/authorize`).
///
/// Validates `client_id`, exact-match `redirect_uri`, mandatory PKCE `S256`,
/// and `state`. For an authenticated central SSO session, enforces
/// `per-app-access` (`403 Forbidden` before minting any code for unlisted users
/// on `restricted` clients), stores a 60s single-use code in Redis, and
/// redirects (`302 Found`) to `redirect_uri?code=...&state=...`.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/oauth/authorize",
    tag = "OAuth 2.1",
    params(
        ("response_type" = String, Query, description = "Must be 'code'"),
        ("client_id" = String, Query, description = "Registered OAuth client identifier"),
        ("redirect_uri" = String, Query, description = "Exact-match registered callback URI"),
        ("code_challenge" = String, Query, description = "Base64url SHA-256 PKCE code challenge"),
        ("code_challenge_method" = String, Query, description = "Must be 'S256'"),
        ("state" = String, Query, description = "Opaque CSRF state value echoed on redirect"),
        ("scope" = Option<String>, Query, description = "Optional space-delimited OAuth/OIDC scopes"),
        ("nonce" = Option<String>, Query, description = "Optional OIDC nonce echoed in id_token"),
    ),
    responses(
        (status = 302, description = "Redirect to registered redirect_uri with code and state"),
        (status = 400, description = "Invalid client_id, redirect_uri, PKCE, or state", body = crate::error::ErrorResponse),
        (status = 401, description = "Central SSO session authentication required", body = crate::error::ErrorResponse),
        (status = 403, description = "User is not authorized for this restricted application", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn authorize<R, J>(
    jar: CookieJar,
    State(state): State<AppState<R, J>>,
    client: ClientContext,
    query: Result<Query<OAuthAuthorizeQuery>, QueryRejection>,
) -> Result<Response, HttpError>
where
    R: AuthRepository + 'static,
    J: JwtService + 'static,
{
    let Query(params) =
        query.map_err(|_| HttpError::bad_request("Malformed authorization query parameters"))?;

    let response_type = params
        .response_type
        .ok_or_else(|| HttpError::bad_request("response_type is required"))?;
    let client_id = params
        .client_id
        .ok_or_else(|| HttpError::bad_request("client_id is required"))?;
    let redirect_uri = params
        .redirect_uri
        .ok_or_else(|| HttpError::bad_request("redirect_uri is required"))?;
    let code_challenge = params
        .code_challenge
        .ok_or_else(|| HttpError::bad_request("code_challenge is required"))?;
    let code_challenge_method = params
        .code_challenge_method
        .ok_or_else(|| HttpError::bad_request("code_challenge_method is required"))?;
    let oauth_state = params
        .state
        .ok_or_else(|| HttpError::bad_request("state is required"))?;

    let sso_refresh_token = state.cookie_service.get_refresh_token_from_jar(&jar).ok();

    let cmd = OAuthAuthorizeCommand {
        response_type,
        client_id,
        redirect_uri,
        code_challenge,
        code_challenge_method,
        state: oauth_state,
        scope: params.scope,
        nonce: params.nonce,
        sso_refresh_token,
        client,
    };

    let result = state.auth_service.authorize_oauth(cmd).await;
    metrics::track_token_operation("oauth_authorize", result.is_ok());
    let result = result?;

    let mut target = Url::parse(&result.redirect_uri)
        .map_err(|_| HttpError::bad_request("Invalid redirect_uri"))?;
    target
        .query_pairs_mut()
        .append_pair("code", &result.code)
        .append_pair("state", &result.state);

    let location = HeaderValue::from_str(target.as_str())
        .map_err(|_| HttpError::bad_request("Invalid redirect_uri"))?;

    Ok((
        StatusCode::FOUND,
        [
            (header::LOCATION, location),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (header::PRAGMA, HeaderValue::from_static("no-cache")),
        ],
    )
        .into_response())
}

/// OAuth 2.1 Token Endpoint (`POST /oauth/token`).
///
/// Accepts `application/x-www-form-urlencoded` (RFC 6749 standard) or
/// `application/json`, with confidential client authentication via HTTP Basic
/// (`client_secret_basic`) or body (`client_secret_post`). Supports
/// `grant_type=authorization_code` (with mandatory `S256` PKCE) and
/// `grant_type=refresh_token` (with client-bound rotation and reuse detection).
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/oauth/token",
    tag = "OAuth 2.1",
    responses(
        (status = 200, description = "Client-bound access, ID, and refresh tokens", body = OAuthTokenResponse),
        (status = 400, description = "Invalid request, grant, or unsupported grant_type", body = OAuthErrorResponse),
        (status = 401, description = "Invalid confidential client credentials", body = OAuthErrorResponse),
        (status = 403, description = "User lacks access to restricted application or account is disabled", body = OAuthErrorResponse),
        (status = 500, description = "Internal server error", body = OAuthErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = OAuthErrorResponse)
    )
))]
pub async fn token<R, J>(
    State(state): State<AppState<R, J>>,
    client: ClientContext,
    req: Request,
) -> Response
where
    R: AuthRepository + 'static,
    J: JwtService + 'static,
{
    let basic = match parse_optional_basic_auth(req.headers()) {
        Ok(creds) => creds,
        Err((status, code, desc, challenge)) => {
            metrics::track_token_operation("oauth_token", false);
            return oauth_error_response(status, code, Cow::Borrowed(desc), challenge);
        }
    };
    let used_basic_auth = basic.is_some();

    let payload: OAuthTokenRequest = match extract_form_or_json(req, &state).await {
        Ok(p) => p,
        Err(desc) => {
            metrics::track_token_operation("oauth_token", false);
            return oauth_error_response(StatusCode::BAD_REQUEST, "invalid_request", desc, false);
        }
    };

    let ResolvedClientCredentials {
        client_id,
        client_secret,
    } = match resolve_client_credentials(basic, payload.client_id, payload.client_secret) {
        Ok(creds) => creds,
        Err(desc) => {
            metrics::track_token_operation("oauth_token", false);
            return oauth_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Cow::Borrowed(desc),
                false,
            );
        }
    };

    let Some(client_id) = client_id.filter(|id| !id.is_empty()) else {
        metrics::track_token_operation("oauth_token", false);
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Cow::Borrowed("client_id is required"),
            false,
        );
    };

    let Some(grant_type) = payload.grant_type else {
        metrics::track_token_operation("oauth_token", false);
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Cow::Borrowed("grant_type is required"),
            false,
        );
    };

    let result = match &*grant_type {
        "authorization_code" => {
            let Some(code) = payload.code else {
                metrics::track_token_operation("oauth_token", false);
                return oauth_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    Cow::Borrowed("code is required"),
                    false,
                );
            };
            let Some(redirect_uri) = payload.redirect_uri else {
                metrics::track_token_operation("oauth_token", false);
                return oauth_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    Cow::Borrowed("redirect_uri is required"),
                    false,
                );
            };
            let Some(code_verifier) = payload.code_verifier else {
                metrics::track_token_operation("oauth_token", false);
                return oauth_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    Cow::Borrowed("code_verifier is required"),
                    false,
                );
            };

            let cmd = ExchangeAuthorizationCodeCommand {
                code,
                client_id,
                redirect_uri,
                code_verifier,
                client_secret,
                client,
            };
            state.auth_service.exchange_authorization_code(cmd).await
        }
        "refresh_token" => {
            let Some(refresh_token) = payload.refresh_token else {
                metrics::track_token_operation("oauth_token", false);
                return oauth_error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    Cow::Borrowed("refresh_token is required"),
                    false,
                );
            };

            let cmd = RefreshOAuthTokenCommand {
                refresh_token,
                client_id,
                client_secret,
                client,
            };
            state.auth_service.refresh_oauth_token(cmd).await
        }
        _ => {
            metrics::track_token_operation("oauth_token", false);
            return oauth_error_response(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                Cow::Borrowed(
                    "Supported grant_type values are authorization_code and refresh_token",
                ),
                false,
            );
        }
    };

    metrics::track_token_operation("oauth_token", result.is_ok());

    match result {
        Ok(tokens) => (
            StatusCode::OK,
            [
                (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                (header::PRAGMA, HeaderValue::from_static("no-cache")),
            ],
            Json(OAuthTokenResponse::from(tokens)),
        )
            .into_response(),
        Err(err) => domain_error_to_oauth_response(err, used_basic_auth),
    }
}

/// OAuth 2.0 Token Revocation Endpoint (`POST /oauth/revoke`, RFC 7009).
///
/// Revokes the entire refresh `Family` associated with the presented refresh
/// token. Accepts `application/x-www-form-urlencoded` or `application/json`.
#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/oauth/revoke",
    tag = "OAuth 2.1",
    responses(
        (status = 200, description = "Token revoked (or unrecognized per RFC 7009 §2.2)"),
        (status = 400, description = "Malformed revocation request", body = OAuthErrorResponse),
        (status = 401, description = "Invalid confidential client credentials", body = OAuthErrorResponse),
        (status = 500, description = "Internal server error", body = OAuthErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = OAuthErrorResponse)
    )
))]
pub async fn revoke<R, J>(
    State(state): State<AppState<R, J>>,
    client: ClientContext,
    req: Request,
) -> Response
where
    R: AuthRepository + 'static,
    J: JwtService + 'static,
{
    let basic = match parse_optional_basic_auth(req.headers()) {
        Ok(creds) => creds,
        Err((status, code, desc, challenge)) => {
            metrics::track_token_operation("oauth_revoke", false);
            return oauth_error_response(status, code, Cow::Borrowed(desc), challenge);
        }
    };
    let used_basic_auth = basic.is_some();

    let payload: OAuthRevokeRequest = match extract_form_or_json(req, &state).await {
        Ok(p) => p,
        Err(desc) => {
            metrics::track_token_operation("oauth_revoke", false);
            return oauth_error_response(StatusCode::BAD_REQUEST, "invalid_request", desc, false);
        }
    };

    if let Some(hint) = payload.token_type_hint.as_deref()
        && hint != "refresh_token"
        && hint != "access_token"
    {
        metrics::track_token_operation("oauth_revoke", false);
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "unsupported_token_type",
            Cow::Borrowed("Unsupported token_type_hint"),
            false,
        );
    }

    let ResolvedClientCredentials {
        client_id,
        client_secret,
    } = match resolve_client_credentials(basic, payload.client_id, payload.client_secret) {
        Ok(creds) => creds,
        Err(desc) => {
            metrics::track_token_operation("oauth_revoke", false);
            return oauth_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Cow::Borrowed(desc),
                false,
            );
        }
    };

    let Some(token) = payload.token else {
        metrics::track_token_operation("oauth_revoke", false);
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Cow::Borrowed("token is required"),
            false,
        );
    };

    let cmd = RevokeOAuthTokenCommand {
        token,
        client_id,
        client_secret,
        client,
    };

    let result = state.auth_service.revoke_oauth_token(cmd).await;
    metrics::track_token_operation("oauth_revoke", result.is_ok());

    match result {
        Ok(()) => (
            StatusCode::OK,
            [
                (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                (header::PRAGMA, HeaderValue::from_static("no-cache")),
            ],
        )
            .into_response(),
        Err(err) => domain_error_to_oauth_response(err, used_basic_auth),
    }
}

/// OIDC RP-Initiated Logout Endpoint (`GET /oauth/logout`).
///
/// Clears the central SSO browser cookie, revokes its refresh `Family` when
/// present, and redirects (`302 Found`) only to an exact-match registered
/// `post_logout_redirect_uri`. Rejects unregistered redirect URIs with
/// `400 Bad Request` without redirecting.
#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/oauth/logout",
    tag = "OAuth 2.1",
    params(
        ("post_logout_redirect_uri" = Option<String>, Query, description = "Registered post-logout redirect URI"),
        ("client_id" = Option<String>, Query, description = "Registered OAuth client identifier"),
        ("id_token_hint" = Option<String>, Query, description = "Optional OIDC ID token hint"),
        ("state" = Option<String>, Query, description = "Opaque state echoed to post_logout_redirect_uri"),
    ),
    responses(
        (status = 200, description = "SSO session cleared (no post_logout_redirect_uri supplied)", body = MessageResponse),
        (status = 302, description = "SSO session cleared and redirected to registered post_logout_redirect_uri"),
        (status = 400, description = "Unregistered post_logout_redirect_uri or invalid parameters", body = crate::error::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::error::ErrorResponse),
        (status = 503, description = "Service temporarily unavailable", body = crate::error::ErrorResponse)
    )
))]
pub async fn logout<R, J>(
    jar: CookieJar,
    State(state): State<AppState<R, J>>,
    client: ClientContext,
    query: Result<Query<OAuthLogoutQuery>, QueryRejection>,
) -> Result<(CookieJar, Response), HttpError>
where
    R: AuthRepository + 'static,
    J: JwtService + 'static,
{
    let Query(params) =
        query.map_err(|_| HttpError::bad_request("Malformed logout query parameters"))?;

    let sso_refresh_token = state.cookie_service.get_refresh_token_from_jar(&jar).ok();

    let cmd = OAuthLogoutCommand {
        post_logout_redirect_uri: params.post_logout_redirect_uri,
        client_id: params.client_id,
        id_token_hint: params.id_token_hint,
        state: params.state,
        sso_refresh_token,
        client,
    };

    let result = state.auth_service.oauth_logout(cmd).await;
    metrics::track_token_operation("oauth_logout", result.is_ok());
    let result = result?;

    let clear_cookie = state.cookie_service.clear_refresh_token_cookie();
    let updated_jar = jar.add(clear_cookie);

    let response = if let Some(redirect_uri) = result.redirect_uri {
        let mut target = Url::parse(&redirect_uri)
            .map_err(|_| HttpError::bad_request("Invalid post_logout_redirect_uri"))?;
        if let Some(st) = result.state {
            target.query_pairs_mut().append_pair("state", &st);
        }
        let location = HeaderValue::from_str(target.as_str())
            .map_err(|_| HttpError::bad_request("Invalid post_logout_redirect_uri"))?;
        (
            StatusCode::FOUND,
            [
                (header::LOCATION, location),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                (header::PRAGMA, HeaderValue::from_static("no-cache")),
            ],
        )
            .into_response()
    } else {
        (
            StatusCode::OK,
            [
                (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                (header::PRAGMA, HeaderValue::from_static("no-cache")),
            ],
            MessageResponse {
                message: Cow::Borrowed("Logout completed successfully!"),
            },
        )
            .into_response()
    };

    Ok((updated_jar, response))
}

async fn extract_form_or_json<T, S>(req: Request, state: &S) -> Result<T, Cow<'static, str>>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        });

    match content_type.as_deref() {
        Some("application/x-www-form-urlencoded") => Form::<T>::from_request(req, state)
            .await
            .map(|Form(v)| v)
            .map_err(|_| Cow::Borrowed("Malformed form-urlencoded request body")),
        Some("application/json") => Json::<T>::from_request(req, state)
            .await
            .map(|Json(v)| v)
            .map_err(|_| Cow::Borrowed("Malformed JSON request body")),
        _ => Err(Cow::Borrowed(
            "Unsupported Content-Type; expected application/x-www-form-urlencoded or application/json",
        )),
    }
}

fn parse_optional_basic_auth(
    headers: &HeaderMap,
) -> Result<Option<BasicCredentials>, (StatusCode, &'static str, &'static str, bool)> {
    let Some(raw_header) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let header_str = raw_header.to_str().map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Malformed Authorization header",
            true,
        )
    })?;
    let Some((scheme, encoded)) = header_str.split_once(' ') else {
        return Err((
            StatusCode::UNAUTHORIZED,
            ERR_INVALID_CLIENT,
            "Unsupported Authorization scheme; expected Basic",
            true,
        ));
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return Err((
            StatusCode::UNAUTHORIZED,
            ERR_INVALID_CLIENT,
            "Unsupported Authorization scheme; expected Basic",
            true,
        ));
    }
    let decoded = BASE64_STANDARD.decode(encoded.trim()).map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            ERR_INVALID_CLIENT,
            "Malformed Basic Authorization credentials",
            true,
        )
    })?;
    let pair = String::from_utf8(decoded).map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            ERR_INVALID_CLIENT,
            "Malformed Basic Authorization credentials",
            true,
        )
    })?;
    let Some((raw_id, raw_secret)) = pair.split_once(':') else {
        return Err((
            StatusCode::UNAUTHORIZED,
            ERR_INVALID_CLIENT,
            "Malformed Basic Authorization credentials",
            true,
        ));
    };

    let client_id = decode_rfc6749_basic_component(raw_id).ok_or((
        StatusCode::UNAUTHORIZED,
        ERR_INVALID_CLIENT,
        "Malformed percent-encoding in Basic Authorization credentials",
        true,
    ))?;
    let client_secret = decode_rfc6749_basic_component(raw_secret).ok_or((
        StatusCode::UNAUTHORIZED,
        ERR_INVALID_CLIENT,
        "Malformed percent-encoding in Basic Authorization credentials",
        true,
    ))?;

    Ok(Some(BasicCredentials {
        client_id: client_id.into_boxed_str(),
        client_secret: client_secret.into_boxed_str(),
    }))
}

/// Decodes a single RFC 6749 §2.3.1 `application/x-www-form-urlencoded` Basic
/// credential component without splitting on `&` (preserving literal `&` in
/// operator-supplied secrets and strictly rejecting malformed `%XX` escapes).
fn decode_rfc6749_basic_component(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = (bytes[i + 1] as char).to_digit(16)?;
                let lo = (bytes[i + 2] as char).to_digit(16)?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn resolve_client_credentials(
    basic: Option<BasicCredentials>,
    body_client_id: Option<Box<str>>,
    body_client_secret: Option<Box<str>>,
) -> Result<ResolvedClientCredentials, &'static str> {
    match basic {
        Some(b) => {
            if body_client_secret.is_some() {
                return Err("Client must not use multiple authentication methods");
            }
            if let Some(body_id) = body_client_id
                && body_id != b.client_id
            {
                return Err("Conflicting client_id in Authorization header and request body");
            }
            Ok(ResolvedClientCredentials {
                client_id: Some(b.client_id),
                client_secret: Some(b.client_secret),
            })
        }
        None => Ok(ResolvedClientCredentials {
            client_id: body_client_id,
            client_secret: body_client_secret,
        }),
    }
}

fn domain_error_to_oauth_response(err: DomainError, used_basic_auth: bool) -> Response {
    match err {
        DomainError::Forbidden(msg) => oauth_error_response(
            StatusCode::FORBIDDEN,
            "access_denied",
            Cow::Borrowed(msg),
            false,
        ),
        DomainError::Unauthorized(ERR_INVALID_CLIENT) => oauth_error_response(
            StatusCode::UNAUTHORIZED,
            ERR_INVALID_CLIENT,
            Cow::Borrowed("Client authentication failed"),
            used_basic_auth,
        ),
        DomainError::Unauthorized(_) => oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            Cow::Borrowed("Invalid or expired grant"),
            false,
        ),
        DomainError::BadRequest(msg) => oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Cow::Owned(msg),
            false,
        ),
        DomainError::NotFound(msg) => oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Cow::Borrowed(msg),
            false,
        ),
        DomainError::Conflict(msg) => oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Cow::Borrowed(msg),
            false,
        ),
        DomainError::ServiceUnavailable(msg) => {
            tracing::warn!(error = %msg, "oauth service degraded");
            oauth_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                Cow::Borrowed("Service temporarily unavailable"),
                false,
            )
        }
        DomainError::Internal(e) => {
            tracing::error!(error = %e, "oauth internal error");
            oauth_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                Cow::Borrowed("Internal server error"),
                false,
            )
        }
    }
}

fn oauth_error_response(
    status: StatusCode,
    error: &'static str,
    error_description: Cow<'static, str>,
    www_authenticate_basic: bool,
) -> Response {
    let mut response = (
        status,
        [
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (header::PRAGMA, HeaderValue::from_static("no-cache")),
        ],
        Json(OAuthErrorResponse {
            error,
            error_description,
        }),
    )
        .into_response();

    if www_authenticate_basic {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static(r#"Basic realm="oauth""#),
        );
    }

    response
}
